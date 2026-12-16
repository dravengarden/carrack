//! Finite operator-controlled Phase 1 pipeline. Every write is bound to the
//! pre-signed complete plan, with Control as the sole admission authority.

use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use carrack_backup_pack::{
    FrozenPackManifest, carrenc1_encoded_bytes,
    recovery_v2::{
        ObjectPlanEntry, ObjectRole, REPLICA_MANIFEST_SCHEMA, ReplicaManifest,
        ReplicaManifestEntry, ReplicaVerificationMode, RestoreAuthority, sha256_bytes,
    },
    v2_dataset_ciphertext_attempt_key,
};
use carrack_cf_data_plane::{
    attempt_grant::{
        AttemptGrantPayload, ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX, SignedAttemptGrant,
        signed_attempt_grant_digest_hex, verify_attempt_grant,
    },
    crypto_seal_receipt::{SignedCryptoSealReceipt, verify_crypto_seal_receipt},
    sink_byte_movers::SinkProviderKind,
    sink_receipt::{
        SignedSinkVerificationReceipt, SinkProviderEvidence, SinkVerificationMode,
        verify_sink_verification_receipt_signature,
    },
};
use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::v2_generation::{
    DATA_BUNDLE, DataBundle, GENERATION_PLAN, PreparedGeneration, build_commit_request,
    file_sha256, read_frame_hashes, read_frozen_manifest, read_signing_key, write_canonical,
    write_new,
};
use crate::v2_operator::{
    ACCOUNT, Api, ApiStatusError, CANARY, CONTROL, ENDPOINT, GRANT, MAX_CLOCK_SKEW_MS,
    OperationIdentity, PREFIX, SINK, new_id, now_ms, owner_private_directory, validate_reason,
};
use crate::v2_pack::MIB;
use crate::v2_sink::ensure_sink_token;
use crate::v2_staging::{
    StageReceipt, StageTransportOptions, normalize_staging_etag, sanitize_diagnostic,
};
use crate::v2_work_gate::{HealthClient, V1Regression, WorkGate, YieldState};

#[derive(Debug, Args)]
pub(super) struct CanaryOptions {
    #[command(flatten)]
    transport: StageTransportOptions,
    /// Independently pinned generation-plan.json digest.
    #[arg(long)]
    prepared_plan_sha256: String,
    /// Independently pinned native data bundle digest.
    #[arg(long)]
    data_bundle_sha256: String,
    #[arg(long)]
    generation_id: String,
    #[arg(long)]
    expected_activation_seq: u64,
    /// Accepted C1 escrow receipt.
    #[arg(long)]
    key_backup_receipt_id: String,
    /// Exact attested active archive key ID.
    #[arg(long)]
    key_id: String,
    /// Owner-private prepared checkpoint signing seed file.
    #[arg(long)]
    signing_key: PathBuf,
    #[arg(long)]
    audit_reason: String,
    /// New local evidence directory (new run only; no automatic replacement).
    #[arg(long)]
    evidence: PathBuf,
    /// Resume the exact reserved generation from Control's read-only status:
    /// reuse only accepted winners and open fresh staging tasks only for
    /// objects without any live attempt or open task.
    #[arg(long, default_value_t = false)]
    resume: bool,
}

/// Ciphertext identity needed to copy one sealed object to the sink, taken
/// either from a just-verified seal receipt or from Control's accepted winner.
#[derive(Clone, Debug, PartialEq, Eq)]
struct SealedObject {
    key_id: String,
    ciphertext_bucket: String,
    ciphertext_key: String,
    ciphertext_etag: String,
    cipher_sha256_hex: String,
    encoded_bytes: u64,
}

impl From<&SignedCryptoSealReceipt> for SealedObject {
    fn from(receipt: &SignedCryptoSealReceipt) -> Self {
        Self {
            key_id: receipt.key_id.clone(),
            ciphertext_bucket: receipt.ciphertext_bucket.clone(),
            ciphertext_key: receipt.ciphertext_key.clone(),
            ciphertext_etag: receipt.ciphertext_etag.clone(),
            cipher_sha256_hex: receipt.cipher_sha256_hex.clone(),
            encoded_bytes: receipt.encoded_bytes,
        }
    }
}

/// Control's read-only `generations/{dataset}/{seq}/status` projection.
#[derive(Debug, Deserialize, Serialize)]
struct GenerationStatus {
    dataset_id: String,
    generation_seq: u64,
    generation: Option<StatusGeneration>,
    frozen_plan: Option<StatusFrozenPlan>,
    objects: Vec<StatusObject>,
}

#[derive(Debug, Deserialize, Serialize)]
struct StatusGeneration {
    dataset_id: String,
    generation_id: String,
    generation_seq: u64,
    activation_seq: u64,
    state: String,
    reserved_checkpoint_sha256: String,
    namespace_root_sha256: String,
    logical_membership_root_sha256: String,
    key_backup_receipt_id: Option<String>,
}

#[derive(Debug, Deserialize, Serialize)]
struct StatusFrozenPlan {
    frozen_plan_digest_hex: String,
    object_count: u64,
    estimated_cost_nano_usd: Option<u64>,
}

#[derive(Debug, Deserialize, Serialize)]
struct StatusLive {
    etag: String,
    bytes: u64,
}

#[derive(Debug, Deserialize, Serialize)]
struct StatusStagingWinner {
    attempt_id: String,
    bucket: String,
    physical_key: String,
    r2_etag: String,
    encoded_bytes: u64,
    sha256_hex: String,
    live: Option<StatusLive>,
}

#[derive(Debug, Deserialize, Serialize)]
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
    live: Option<StatusLive>,
}

#[derive(Debug, Deserialize, Serialize)]
struct StatusObject {
    ordinal: String,
    active_attempts: Vec<Value>,
    open_staging_tasks: Vec<Value>,
    failed_staging_task_count: u64,
    staging_winner: Option<StatusStagingWinner>,
    seal_winner: Option<StatusSealWinner>,
    sink_winner: Option<ReplicaManifestEntry>,
}

/// Where one frozen object resumes. Only Control-accepted winners skip work.
#[derive(Debug)]
enum Resume<O> {
    /// Stage through a fresh task; `staging_task` > 1 after failed tasks.
    Fresh {
        staging_task: u64,
    },
    Staged(StageReceipt),
    Sealed(SealedObject),
    Done(O),
}

fn live_matches(live: Option<&StatusLive>, etag: &str, bytes: u64) -> bool {
    live.is_some_and(|live| {
        live.bytes == bytes
            && normalize_staging_etag(&live.etag).is_ok_and(|bare| bare == etag)
            && normalize_staging_etag(etag).is_ok_and(|bare| bare == etag)
    })
}

/// Verify and map Control's status onto the exact local frozen plan. Every
/// mismatch or live attempt/task fails closed.
fn resume_plan(
    status: &GenerationStatus,
    plan: &[ObjectPlanEntry],
    key_id: &str,
) -> Result<Vec<Resume<ReplicaManifestEntry>>> {
    ensure!(
        status.dataset_id == CANARY && status.generation_seq == 1,
        "resume status is not the exact first canary generation"
    );
    if status.objects.is_empty() {
        return Ok(plan
            .iter()
            .map(|_| Resume::Fresh { staging_task: 1 })
            .collect());
    }
    ensure!(
        status.objects.len() == plan.len(),
        "Control status object set differs from the frozen plan"
    );
    plan.iter()
        .zip(&status.objects)
        .map(|(entry, object)| resume_object(entry, object, key_id))
        .collect()
}

fn resume_object(
    entry: &ObjectPlanEntry,
    object: &StatusObject,
    key_id: &str,
) -> Result<Resume<ReplicaManifestEntry>> {
    ensure!(
        object.ordinal == entry.ordinal(),
        "Control status ordinal order differs from the frozen plan"
    );
    ensure!(
        object.active_attempts.is_empty() && object.open_staging_tasks.is_empty(),
        "ordinal {} has a live attempt or open staging task; reconcile it in Control first",
        entry.ordinal()
    );
    let ciphertext_bytes = carrenc1_encoded_bytes(entry.plaintext_bytes())?;
    if let Some(sink) = &object.sink_winner {
        sink.validate()?;
        ensure!(
            sink.ordinal == entry.ordinal()
                && sink.role == entry.role()
                && sink.plaintext_sha256_hex == entry.plaintext_sha256_hex()
                && sink.plaintext_bytes == entry.plaintext_bytes()
                && sink.wire_version == entry.wire_version()
                && sink.frame_manifest_digest_hex == entry.frame_manifest_digest_hex()
                && sink.member_range_digest_hex
                    == entry
                        .member_range()
                        .map(carrack_backup_pack::recovery_v2::MemberRange::sha256)
                        .transpose()?
                && sink.key_id == key_id
                && sink.encoded_bytes == ciphertext_bytes
                && sink.remote_object_name.starts_with(PREFIX),
            "accepted sink winner differs from the frozen object {}",
            entry.ordinal()
        );
        return Ok(Resume::Done(sink.clone()));
    }
    if let Some(seal) = &object.seal_winner {
        ensure!(
            seal.key_id == key_id
                && seal.bucket == crate::v2_operator::ciphertext_bucket()?
                && seal.plaintext_sha256_hex == entry.plaintext_sha256_hex()
                && seal.plaintext_bytes == entry.plaintext_bytes()
                && seal.frame_manifest_digest_hex == entry.frame_manifest_digest_hex()
                && seal.encoded_bytes == ciphertext_bytes
                && live_matches(seal.live.as_ref(), &seal.r2_etag, seal.encoded_bytes),
            "accepted seal winner differs from the frozen object {} or its live R2 identity",
            entry.ordinal()
        );
        return Ok(Resume::Sealed(SealedObject {
            key_id: seal.key_id.clone(),
            ciphertext_bucket: seal.bucket.clone(),
            ciphertext_key: seal.physical_key.clone(),
            ciphertext_etag: seal.r2_etag.clone(),
            cipher_sha256_hex: seal.cipher_sha256_hex.clone(),
            encoded_bytes: seal.encoded_bytes,
        }));
    }
    if let Some(stage) = &object.staging_winner {
        ensure!(
            stage.bucket == crate::v2_operator::staging_bucket()?
                && stage.sha256_hex == entry.plaintext_sha256_hex()
                && stage.encoded_bytes == entry.plaintext_bytes()
                && live_matches(stage.live.as_ref(), &stage.r2_etag, stage.encoded_bytes),
            "accepted staging winner differs from the frozen object {} or its live R2 identity",
            entry.ordinal()
        );
        return Ok(Resume::Staged(StageReceipt {
            ordinal: entry.ordinal().to_owned(),
            attempt_id: stage.attempt_id.clone(),
            bucket: stage.bucket.clone(),
            key: stage.physical_key.clone(),
            etag: stage.r2_etag.clone(),
            pack_bytes: stage.encoded_bytes,
            pack_sha256: stage.sha256_hex.clone(),
            frame_manifest_digest_hex: entry.frame_manifest_digest_hex().to_owned(),
            r2_class_a_ops_attempted: 0,
        }));
    }
    Ok(Resume::Fresh {
        staging_task: object.failed_staging_task_count + 1,
    })
}

/// A distinct audited reason per staging task, so the content-derived
/// idempotency key opens a fresh task rather than replaying a failed one.
fn staging_reason(base: &str, staging_task: u64) -> String {
    if staging_task <= 1 {
        return base.to_owned();
    }
    let suffix = format!(" [staging task {staging_task}]");
    let mut head = base.to_owned();
    let limit = 512 - suffix.len();
    if head.len() > limit {
        let mut end = limit;
        while !head.is_char_boundary(end) {
            end -= 1;
        }
        head.truncate(end);
    }
    head + &suffix
}

/// Bounded, sanitized summary of a failed staging child's stderr.
fn child_failure_summary(stderr: &[u8]) -> (String, String) {
    let tail = &stderr[stderr.len().saturating_sub(4096)..];
    let text = sanitize_diagnostic(&String::from_utf8_lossy(tail), 4096);
    let last = text
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .map_or_else(
            || "no stderr".to_owned(),
            |line| sanitize_diagnostic(line, 512),
        );
    (text, last)
}

struct Pipeline<'a> {
    control: Api,
    crypto: Api,
    mover: Api,
    admin: Api,
    options: &'a CanaryOptions,
    generation: PreparedGeneration,
    grant_verifier: String,
    seal_verifier: String,
    sink_verifier: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct CanaryCapability {
    dataset_id: String,
    enabled: bool,
    enabled_at_ms: Option<u64>,
}

impl CanaryCapability {
    fn require_enabled(&self, now: u64) -> Result<()> {
        ensure!(
            self.dataset_id == CANARY
                && self.enabled
                && self
                    .enabled_at_ms
                    .is_some_and(|at| at > 0 && at <= now.saturating_add(MAX_CLOCK_SKEW_MS)),
            "the isolated canary capability is not enabled; use the separately approved M4 operator gate"
        );
        Ok(())
    }
}

impl Pipeline<'_> {
    fn generation_path(&self) -> String {
        format!(
            "{CONTROL}/generations/{CANARY}/{}",
            self.generation.generation_seq
        )
    }

    fn record(&self, name: &str, value: &impl serde::Serialize) -> Result<()> {
        write_canonical(&self.options.evidence.join(format!("{name}.json")), value)?;
        std::fs::File::open(&self.options.evidence)?.sync_all()?;
        Ok(())
    }

    async fn require_clear_health(&self) -> Result<()> {
        // Only operator orchestration needs to handle the recoverable hold.
        // The executor signs its health calls and never receives the operator token.
        let client = HealthClient::new(&self.options.transport.gate)?;
        wait_for_clear_health(&client).await
    }

    /// Recheck local roots and build the exact reservation request.
    async fn reservation(&self) -> Result<Value> {
        let signed = self.generation.checkpoint()?;
        let root = self.options.transport.data_bundle.clone();
        let gate_options = self.options.transport.gate.clone();
        let data = tokio::task::spawn_blocking(move || {
            let mut gate = WorkGate::new(&gate_options)?;
            DataBundle::read(&root, Some(&mut gate))
        })
        .await??;
        ensure!(
            data.dataset_id == CANARY
                && data.data_plan_sha256 == signed.checkpoint.physical_plan_root
                && data.inventory_sha256 == signed.checkpoint.namespace_root
                && data.source_manifest_sha256 == signed.checkpoint.logical_membership_root,
            "prepared data bundle roots mismatch the signed checkpoint"
        );
        Ok(json!({
            "dataset_id":CANARY,"generation_id":self.options.generation_id,
            "expected_activation_seq":self.options.expected_activation_seq,
            "expected_policy_digest_hex":self.generation.dataset_policy_digest_hex,
            "reserved_checkpoint_sha256":signed.reserved_checkpoint_sha256()?,
            "namespace_root_sha256":signed.checkpoint.namespace_root,
            "logical_membership_root_sha256":signed.checkpoint.logical_membership_root,
            "key_backup_receipt_id":self.options.key_backup_receipt_id, "audit_reason":self.options.audit_reason,
        }))
    }

    async fn reserve(&self, reservation: &Value) -> Result<()> {
        self.record("reserve-request", reservation)?;
        let reserved: Value = self
            .control
            .post(
                &format!("{CONTROL}/generations:reserve-canary"),
                reservation,
            )
            .await?;
        self.record("reserve-response", &reserved)?;
        ensure!(
            reserved["dataset_id"] == CANARY
                && reserved["generation_seq"] == 1
                && reserved["state"] == "reserved",
            "reservation differs from the first frozen canary generation"
        );
        Ok(())
    }

    async fn freeze(&self) -> Result<()> {
        let request = json!({
            "signed_checkpoint_b64":self.generation.signed_checkpoint_b64,
            "ed25519_verify_public_key_b64":self.generation.ed25519_verify_public_key_b64,
            "object_plan":self.generation.object_plan, "audit_reason":self.options.audit_reason,
        });
        let response: Value = self
            .control
            .post(&format!("{}:freeze-plan", self.generation_path()), &request)
            .await?;
        self.record("freeze-response", &response)?;
        ensure!(
            response["dataset_id"] == CANARY
                && response["generation_seq"] == 1
                && response["frozen_plan_digest_hex"] == self.generation.frozen_plan_digest_hex
                && response["object_count"].as_u64()
                    == Some(u64::try_from(self.generation.object_plan.len())?),
            "Control froze a different object plan"
        );
        Ok(())
    }

    /// Resume only the exact generation this local plan and these flags
    /// would have reserved; any binding mismatch fails closed.
    fn verify_reserved(&self, live: &StatusGeneration, reservation: &Value) -> Result<()> {
        ensure!(
            live.dataset_id == CANARY
                && live.generation_seq == 1
                && live.generation_id == self.options.generation_id
                && live.activation_seq == self.options.expected_activation_seq
                && reservation["reserved_checkpoint_sha256"] == live.reserved_checkpoint_sha256
                && reservation["namespace_root_sha256"] == live.namespace_root_sha256
                && reservation["logical_membership_root_sha256"]
                    == live.logical_membership_root_sha256
                && live.key_backup_receipt_id.as_deref()
                    == Some(self.options.key_backup_receipt_id.as_str())
                && matches!(live.state.as_str(), "reserved" | "committed"),
            "Control's existing generation differs from the local frozen plan or flags"
        );
        Ok(())
    }

    fn verify_frozen(&self, frozen: &StatusFrozenPlan) -> Result<()> {
        ensure!(
            frozen.frozen_plan_digest_hex == self.generation.frozen_plan_digest_hex
                && frozen.object_count == u64::try_from(self.generation.object_plan.len())?,
            "Control froze a different object plan"
        );
        Ok(())
    }

    async fn status(&self) -> Result<GenerationStatus> {
        let status: GenerationStatus = self
            .control
            .get(&format!("{}/status", self.generation_path()))
            .await?;
        self.record(&format!("resume-status-{}", now_ms()?), &status)?;
        Ok(status)
    }

    async fn open_and_stage_one(
        &self,
        entry: &ObjectPlanEntry,
        staging_task: u64,
    ) -> Result<StageReceipt> {
        // The publication deadline is per attempt. Admit only one ordinal,
        // not a multi-object batch whose early uploads could expire behind
        // a slow upload or seal/copy of another object.
        let request = single_stage_request(
            entry,
            &staging_reason(&self.options.audit_reason, staging_task),
        );
        let response: Value = self
            .control
            .post(
                &format!("{}:open-staging-task", self.generation_path()),
                &request,
            )
            .await?;
        self.record(&format!("staging-task-{}", entry.ordinal()), &response)?;
        ensure!(
            response["dataset_id"] == CANARY
                && response["generation_seq"] == 1
                && response["ordinals"] == request["ordinals"],
            "Control opened a different ordinal"
        );
        let task_id = response["task_id"]
            .as_str()
            .context("Control omitted staging task id")?;
        let receipts = stage_child(&self.options.transport, task_id).await?;
        let [receipt]: [StageReceipt; 1] = receipts
            .try_into()
            .map_err(|_| anyhow::anyhow!("expected exactly one staging receipt"))?;
        ensure!(
            receipt.ordinal == entry.ordinal()
                && receipt.bucket == crate::v2_operator::staging_bucket()?
                && receipt.pack_bytes == entry.plaintext_bytes()
                && receipt.pack_sha256 == entry.plaintext_sha256_hex()
                && receipt.frame_manifest_digest_hex == entry.frame_manifest_digest_hex()
                && normalize_staging_etag(&receipt.etag)? == receipt.etag,
            "staging result differs from the frozen object or bare R2 identity"
        );
        self.record(&format!("staging-receipt-{}", entry.ordinal()), &receipt)?;
        Ok(receipt)
    }

    async fn publish(
        &self,
        attempt_id: &str,
        body: &Value,
        ordinal: &str,
        role: &str,
    ) -> Result<()> {
        let response: Value = self
            .control
            .post(&format!("{CONTROL}/attempts/{attempt_id}:publish"), body)
            .await?;
        self.record(&format!("{ordinal}-{role}-publication"), &response)?;
        ensure!(
            response["attempt_id"] == attempt_id
                && response["state"] == "published"
                && response["cipher_sha256_hex"] == body["cipher_sha256_hex"]
                && response["encoded_bytes"] == body["encoded_bytes"],
            "Control did not accept the exact publication"
        );
        Ok(())
    }

    async fn create_attempt(&self, entry: &ObjectPlanEntry, sealed: bool) -> Result<Attempt> {
        let role = if sealed { "seal" } else { "sink" };
        let attempt_id = new_id(role)?;
        let upload_id = new_id("upload")?;
        let bucket = if sealed {
            crate::v2_operator::ciphertext_bucket()?
        } else {
            SINK.to_owned()
        };
        let scope = if sealed { "ciphertext" } else { SINK };
        let key = if sealed {
            v2_dataset_ciphertext_attempt_key(None, CANARY, &attempt_id, &upload_id)?
        } else {
            format!("{PREFIX}{attempt_id}.carrenc1")
        };
        let now = now_ms()?;
        let deadline = now + 1_800_000;
        let mut body = json!({
            "attempt_id":attempt_id, "attempt_kind":if sealed {"crypto_seal_encrypt"} else {"sink_copy_verify"},
            "dataset_id":CANARY, "generation_seq":1, "winner_scope_id":scope,
            "logical_object_id":entry.ordinal(), "plan_binding_digest_hex":entry.plan_binding_digest_hex()?,
            "bucket":bucket, "incarnation_id":new_id("inc")?, "upload_deadline_ms":deadline,
            "publication_deadline_ms":deadline+900_000,"late_write_window_ends_at_ms":deadline+1_200_000,
        });
        if sealed {
            body["physical_root_slug"] = json!(CANARY);
            body["physical_upload_id"] = json!(upload_id);
        } else {
            body["physical_key"] = json!(key);
        }
        self.record(
            &format!("{}-{role}-attempt-request", entry.ordinal()),
            &body,
        )?;
        let response: Value = self
            .control
            .post(&format!("{CONTROL}/attempts"), &body)
            .await?;
        self.record(&format!("{}-{role}-attempt", entry.ordinal()), &response)?;
        ensure!(
            response["attempt_id"] == attempt_id
                && response["bucket"] == bucket
                && response["state"] == "live_uploading"
                && response["physical_key"] == key,
            "operator attempt differs from the exact planned physical key"
        );
        Ok(Attempt {
            id: attempt_id,
            key,
        })
    }

    async fn issue(&self, body: &Value) -> Result<SignedAttemptGrant> {
        let grant: SignedAttemptGrant = self
            .control
            .post(&format!("{CONTROL}/grants"), body)
            .await?;
        verify_attempt_grant(&grant, &self.grant_verifier, now_ms()?)
            .map_err(anyhow::Error::msg)?;
        ensure!(
            grant.issued_at_ms.abs_diff(now_ms()?) <= 60_000,
            "stale or future grant issuance"
        );
        Ok(grant)
    }

    async fn mark_uploaded(&self, attempt: &Attempt, bytes: u64, wall_ms: u64) -> Result<()> {
        let response: Value = self
            .control
            .post(
                &format!("{CONTROL}/attempts/{}:mark-uploaded", attempt.id),
                &json!({
                    "bytes_in":bytes,"bytes_out":bytes,"wall_ms":wall_ms,
                }),
            )
            .await?;
        ensure!(
            response["attempt_id"] == attempt.id && response["state"] == "live_uploaded",
            "Control did not mark the exact operator attempt uploaded"
        );
        Ok(())
    }

    async fn seal(
        &self,
        entry: &ObjectPlanEntry,
        staged: &StageReceipt,
    ) -> Result<SignedCryptoSealReceipt> {
        // Validate/normalize the S3 identity before allocating the seal
        // attempt. Control signs the authoritative *bare* HEAD ETag.
        let bare_etag = normalize_staging_etag(&staged.etag)?;
        let attempt = self.create_attempt(entry, true).await?;
        let grant = self.issue(&json!({
            "operation":"crypto_seal_encrypt", "attempt_id":attempt.id,"archive_id":CANARY,"key_id":self.options.key_id,
            "staging_bucket":staged.bucket,"staging_key":staged.key,"staging_etag":bare_etag,
            "expected_plaintext_sha256_hex":entry.plaintext_sha256_hex(),"expected_plaintext_bytes":entry.plaintext_bytes(),
            "expected_frame_manifest_digest_hex":entry.frame_manifest_digest_hex(),"ttl_ms":1_800_000,
        })).await?;
        let AttemptGrantPayload::CryptoSealEncrypt {
            attempt_id,
            dataset_id,
            generation_seq,
            logical_object_id,
            archive_id,
            key_id,
            staging_bucket,
            staging_key,
            staging_etag,
            ciphertext_bucket,
            ciphertext_key,
            plan_binding_digest_hex,
            expected_plaintext_sha256_hex,
            expected_plaintext_bytes,
            expected_frame_manifest_digest_hex,
            expected_pack_wire_version,
            require_grant_digest_in_receipt,
            frozen_ciphertext_part_bytes,
            ..
        } = &grant.payload
        else {
            anyhow::bail!("Control did not return a seal grant")
        };
        ensure!(
            attempt_id == &attempt.id
                && dataset_id == CANARY
                && *generation_seq == 1
                && logical_object_id == entry.ordinal()
                && archive_id == CANARY
                && key_id == &self.options.key_id
                && staging_bucket == &staged.bucket
                && staging_key == &staged.key
                && staging_etag == bare_etag
                && *ciphertext_bucket == crate::v2_operator::ciphertext_bucket()?
                && ciphertext_key == &attempt.key
                && plan_binding_digest_hex == &entry.plan_binding_digest_hex()?
                && expected_plaintext_sha256_hex == entry.plaintext_sha256_hex()
                && *expected_plaintext_bytes == entry.plaintext_bytes()
                && expected_frame_manifest_digest_hex == entry.frame_manifest_digest_hex()
                && *expected_pack_wire_version == Some(4)
                && *require_grant_digest_in_receipt == Some(true)
                && *frozen_ciphertext_part_bytes == Some(256 * MIB),
            "unexpected tracked v4 seal grant"
        );
        let grant_digest = signed_attempt_grant_digest_hex(&grant).map_err(anyhow::Error::msg)?;
        self.record(
            &format!("{}-seal-grant-digest", entry.ordinal()),
            &grant_digest,
        )?;
        let root = if entry.role() == ObjectRole::Data {
            &self.options.transport.data_bundle
        } else {
            &self.options.transport.prepared_plan
        };
        let manifest = read_frozen_manifest(root, entry)?;
        let frame_sha256s_hex = read_frame_hashes(root, entry)?;
        let start = std::time::Instant::now();
        let request = TrackedSealRequest::new(&grant, &manifest, entry, &frame_sha256s_hex)?;
        let response: SealResponse = self
            .crypto
            .post("/api/v1/crypto/seal-encrypt", &request)
            .await?;
        let receipt = response.seal_receipt;
        verify_crypto_seal_receipt(&receipt, &self.seal_verifier).map_err(anyhow::Error::msg)?;
        ensure!(
            receipt.attempt_id == attempt.id
                && receipt.archive_id == CANARY
                && receipt.key_id == self.options.key_id
                && receipt.plan_binding_digest_hex == entry.plan_binding_digest_hex()?
                && receipt.ciphertext_bucket == crate::v2_operator::ciphertext_bucket()?
                && receipt.ciphertext_key == attempt.key
                && receipt.plaintext_sha256_hex == entry.plaintext_sha256_hex()
                && receipt.plaintext_bytes == entry.plaintext_bytes()
                && receipt.frame_manifest_digest_hex == entry.frame_manifest_digest_hex()
                && receipt.encoded_bytes == carrenc1_encoded_bytes(entry.plaintext_bytes())?
                && receipt.attempt_grant_digest_hex.as_deref() == Some(grant_digest.as_str())
                && (grant.issued_at_ms..=grant.expires_at_ms).contains(&receipt.sealed_at_ms),
            "seal receipt differs from the exact frozen grant"
        );
        self.record(&format!("{}-seal-receipt", entry.ordinal()), &receipt)?;
        self.mark_uploaded(
            &attempt,
            receipt.encoded_bytes,
            u64::try_from(start.elapsed().as_millis())?,
        )
        .await?;
        self.publish(&attempt.id,&json!({"cipher_sha256_hex":receipt.cipher_sha256_hex,"encoded_bytes":receipt.encoded_bytes,
            "crypto_seal_receipt":receipt}),entry.ordinal(),"seal").await?;
        Ok(receipt)
    }

    #[expect(
        clippy::too_many_lines,
        reason = "copy only the exact accepted sealed incarnation to the current pinned Google account"
    )]
    async fn copy(
        &self,
        entry: &ObjectPlanEntry,
        sealed: &SealedObject,
    ) -> Result<ReplicaManifestEntry> {
        let status = ensure_sink_token(&self.control, &self.admin).await?;
        let attempt = self.create_attempt(entry, false).await?;
        let grant = self.issue(&json!({
            "operation":"sink_copy_verify","attempt_id":attempt.id,"ciphertext_bucket":sealed.ciphertext_bucket,
            "ciphertext_key":sealed.ciphertext_key,"ciphertext_etag":sealed.ciphertext_etag,
            "cipher_sha256_hex":sealed.cipher_sha256_hex,"encoded_bytes":sealed.encoded_bytes,"ttl_ms":1_800_000,
        })).await?;
        let AttemptGrantPayload::SinkCopyVerify {
            attempt_id,
            dataset_id,
            generation_seq,
            logical_object_id,
            repair_seq,
            sink_id,
            provider_kind,
            account_id,
            grant_id,
            endpoint_generation,
            drive_id,
            root_folder_id,
            object_prefix,
            remote_object_name,
            ciphertext_bucket,
            ciphertext_key,
            ciphertext_etag,
            cipher_sha256_hex,
            encoded_bytes,
            require_grant_digest_in_receipt,
            grant_revision,
            frozen_gdrive_resumable_chunk_bytes,
            ..
        } = &grant.payload
        else {
            anyhow::bail!("Control did not return a sink copy grant")
        };
        ensure!(
            attempt_id == &attempt.id
                && dataset_id == CANARY
                && *generation_seq == 1
                && logical_object_id == entry.ordinal()
                && *repair_seq == 0
                && sink_id == SINK
                && *provider_kind == SinkProviderKind::GoogleDrive
                && account_id == ACCOUNT
                && grant_id == GRANT
                && endpoint_generation == ENDPOINT
                && drive_id == &status.drive_id
                && root_folder_id == &status.root_folder_id
                && object_prefix == PREFIX
                && remote_object_name == &attempt.key
                && *ciphertext_bucket == crate::v2_operator::ciphertext_bucket()?
                && ciphertext_key == &sealed.ciphertext_key
                && ciphertext_etag == &sealed.ciphertext_etag
                && cipher_sha256_hex == &sealed.cipher_sha256_hex
                && *encoded_bytes == sealed.encoded_bytes
                && *require_grant_digest_in_receipt == Some(true)
                && *grant_revision == Some(status.grant_revision)
                && *frozen_gdrive_resumable_chunk_bytes == Some(64 * MIB),
            "sink grant differs from the pinned canary account/geometry"
        );
        let grant_digest = signed_attempt_grant_digest_hex(&grant).map_err(anyhow::Error::msg)?;
        self.record(
            &format!("{}-sink-grant-digest", entry.ordinal()),
            &grant_digest,
        )?;
        let start = std::time::Instant::now();
        let response: CopyResponse = self
            .mover
            .post(
                "/api/v1/byte-mover/copy-and-verify",
                &json!({"grant":grant}),
            )
            .await?;
        let receipt = response.receipt;
        verify_sink_verification_receipt_signature(&receipt, &self.sink_verifier)
            .map_err(|(code, _, _)| anyhow::anyhow!("sink receipt verification failed: {code}"))?;
        let SinkProviderEvidence::GoogleDrive { identity } = &receipt.provider_evidence else {
            anyhow::bail!("non-Google sink receipt")
        };
        ensure!(
            receipt.attempt_id == attempt.id
                && receipt.dataset_id == CANARY
                && receipt.generation_seq == 1
                && receipt.logical_object_id == entry.ordinal()
                && receipt.repair_seq == 0
                && receipt.winner_scope_id == SINK
                && receipt.account_id == ACCOUNT
                && receipt.endpoint_generation == ENDPOINT
                && receipt.grant_id == GRANT
                && receipt.grant_revision == status.grant_revision
                && receipt.remote_parent_id == status.root_folder_id
                && receipt.remote_object_name == attempt.key
                && receipt.cipher_sha256_hex == sealed.cipher_sha256_hex
                && receipt.encoded_bytes == sealed.encoded_bytes
                && receipt.attempt_grant_digest_hex.as_deref() == Some(grant_digest.as_str())
                && (grant.issued_at_ms..=grant.expires_at_ms).contains(&receipt.verified_at_ms)
                && identity.drive_id == status.drive_id
                && identity.size_bytes == sealed.encoded_bytes
                && identity
                    .sha256_checksum
                    .as_ref()
                    .is_none_or(|digest| digest == &sealed.cipher_sha256_hex),
            "sink receipt does not bind the exact sealed ciphertext"
        );
        let version = identity
            .head_revision_id
            .clone()
            .context("Google verification omitted a restorable head revision")?;
        let manifest_entry = ReplicaManifestEntry {
            ordinal: entry.ordinal().to_owned(),
            role: entry.role(),
            plaintext_sha256_hex: entry.plaintext_sha256_hex().to_owned(),
            plaintext_bytes: entry.plaintext_bytes(),
            wire_version: entry.wire_version(),
            member_range_digest_hex: entry
                .member_range()
                .map(carrack_backup_pack::recovery_v2::MemberRange::sha256)
                .transpose()?,
            key_id: sealed.key_id.clone(),
            provider_file_id: identity.file_id.clone(),
            head_revision_id: version,
            remote_object_name: receipt.remote_object_name.clone(),
            encoded_bytes: receipt.encoded_bytes,
            cipher_sha256_hex: receipt.cipher_sha256_hex.clone(),
            frame_manifest_digest_hex: entry.frame_manifest_digest_hex().to_owned(),
            verification_mode: match receipt.verification_mode {
                SinkVerificationMode::LookupPlusEnvelopeRange => {
                    ReplicaVerificationMode::LookupEnvelope
                }
                SinkVerificationMode::FullByobReadback => ReplicaVerificationMode::FullReadback,
            },
            verified_at_ms: receipt.verified_at_ms,
        };
        manifest_entry.validate()?;
        self.record(&format!("{}-sink-receipt", entry.ordinal()), &receipt)?;
        self.mark_uploaded(
            &attempt,
            receipt.encoded_bytes,
            u64::try_from(start.elapsed().as_millis())?,
        )
        .await?;
        self.publish(&attempt.id,&json!({"cipher_sha256_hex":receipt.cipher_sha256_hex,"encoded_bytes":receipt.encoded_bytes,
            "sink_verification":receipt}),entry.ordinal(),"sink").await?;
        Ok(manifest_entry)
    }

    async fn commit_and_export(&self, replica: &ReplicaManifest) -> Result<()> {
        let signer = read_signing_key(&self.options.signing_key)?;
        self.record("replica-manifest", replica)?;
        for retry in 0..2 {
            let now = self.control.server_now_ms().await?;
            let now = replica
                .entries
                .iter()
                .map(|entry| entry.verified_at_ms)
                .max()
                .unwrap_or(0)
                .max(now);
            let request = build_commit_request(
                &self.generation,
                replica,
                &signer,
                now,
                self.options.audit_reason.clone(),
            )?;
            self.record(&format!("commit-request-{retry}"), &request)?;
            match self
                .control
                .post::<Value>(&format!("{}:commit", self.generation_path()), &request)
                .await
            {
                Ok(response) => {
                    self.record("commit-response", &response)?;
                    ensure!(
                        response["state"] == "committed"
                            && response["replica_root_sha256"] == replica.replica_root_sha256()?,
                        "Control committed a different replica set"
                    );
                    return self.export(replica).await;
                }
                Err(error)
                    if retry == 0
                        && error
                            .downcast_ref::<ApiStatusError>()
                            .is_some_and(|e| e.clock_rejected) =>
                {
                    // Retry only a definitive timestamp rejection, never an
                    // ambiguous transport or D1 result with a new signature.
                }
                Err(error) => return Err(error),
            }
        }
        anyhow::bail!("commit timestamp retry did not succeed")
    }

    async fn export(&self, replica: &ReplicaManifest) -> Result<()> {
        let authority = self
            .control
            .get_bytes(&format!("{}/restore-authority", self.generation_path()))
            .await?;
        let sha = sha256_bytes(&authority);
        let verified = RestoreAuthority::parse_and_verify(&authority, &sha)?;
        verified.verify_checkpoint(&self.generation.checkpoint()?)?;
        ensure!(
            verified.replica_manifest == *replica,
            "exported authority differs from accepted replica evidence"
        );
        write_new(
            &self.options.evidence.join("restore-authority.json"),
            &authority,
        )?;
        write_new(
            &self.options.evidence.join("restore-authority.sha256"),
            format!("{sha}\n").as_bytes(),
        )?;
        println!(
            "{}",
            json!({"status":"committed","restore_authority_sha256":sha,"evidence":self.options.evidence})
        );
        Ok(())
    }

    async fn execute(&self) -> Result<()> {
        // M4 owns the explicit one-time capability enablement. This M5
        // consumer only reads it; never enable a grant lane as a side
        // effect of starting an upload or generation reservation.
        let capability: CanaryCapability = self
            .control
            .get(&format!("{CONTROL}/canary-capabilities"))
            .await?;
        capability.require_enabled(now_ms()?)?;
        self.record("canary-capability", &capability)?;
        self.require_clear_health().await?;
        let reservation = self.reservation().await?;
        let fresh = || {
            self.generation
                .object_plan
                .iter()
                .map(|_| Resume::Fresh { staging_task: 1 })
                .collect::<Vec<_>>()
        };
        let resume = if self.options.resume {
            let status = self.status().await?;
            match &status.generation {
                Some(live) => self.verify_reserved(live, &reservation)?,
                None => self.reserve(&reservation).await?,
            }
            match &status.frozen_plan {
                Some(frozen) => self.verify_frozen(frozen)?,
                None => self.freeze().await?,
            }
            let status = if status.frozen_plan.is_some() {
                status
            } else {
                self.status().await?
            };
            let resume = resume_plan(&status, &self.generation.object_plan, &self.options.key_id)?;
            if status
                .generation
                .as_ref()
                .is_some_and(|g| g.state == "committed")
            {
                let entries = resume
                    .into_iter()
                    .map(|state| match state {
                        Resume::Done(entry) => Ok(entry),
                        _ => anyhow::bail!("committed generation lacks an accepted sink winner"),
                    })
                    .collect::<Result<Vec<_>>>()?;
                return self
                    .export(&ReplicaManifest {
                        schema: REPLICA_MANIFEST_SCHEMA.to_owned(),
                        entries,
                    })
                    .await;
            }
            resume
        } else {
            self.reserve(&reservation).await?;
            self.freeze().await?;
            fresh()
        };
        let replicas = run_per_object(self, &self.generation.object_plan, resume).await?;
        self.require_clear_health().await?;
        self.commit_and_export(&ReplicaManifest {
            schema: REPLICA_MANIFEST_SCHEMA.to_owned(),
            entries: replicas,
        })
        .await
    }
}

fn single_stage_request(entry: &ObjectPlanEntry, reason: &str) -> Value {
    json!({"ordinals":[entry.ordinal()], "audit_reason":reason})
}

// Keep the ordering explicit and testable independently of the production
// operator credentials and the child executor. Publication is evidence-only:
// do it immediately after the single upload result, before any health wait,
// seal/copy, or subsequent task. Control still owns verification/acceptance.
trait PerObjectPipeline {
    type Output;

    async fn stage(&self, entry: &ObjectPlanEntry, staging_task: u64) -> Result<StageReceipt>;
    async fn publish_staged(&self, entry: &ObjectPlanEntry, receipt: &StageReceipt) -> Result<()>;
    async fn finish_published(
        &self,
        entry: &ObjectPlanEntry,
        receipt: &StageReceipt,
    ) -> Result<Self::Output>;
    async fn finish_sealed(
        &self,
        entry: &ObjectPlanEntry,
        sealed: &SealedObject,
    ) -> Result<Self::Output>;
}

async fn run_per_object<P: PerObjectPipeline>(
    pipeline: &P,
    entries: &[ObjectPlanEntry],
    resume: Vec<Resume<P::Output>>,
) -> Result<Vec<P::Output>> {
    ensure!(
        resume.len() == entries.len(),
        "resume state differs from the frozen plan"
    );
    let mut replicas = Vec::with_capacity(entries.len());
    for (entry, state) in entries.iter().zip(resume) {
        replicas.push(match state {
            Resume::Done(output) => output,
            Resume::Sealed(sealed) => pipeline.finish_sealed(entry, &sealed).await?,
            Resume::Staged(receipt) => pipeline.finish_published(entry, &receipt).await?,
            Resume::Fresh { staging_task } => {
                let receipt = pipeline.stage(entry, staging_task).await?;
                pipeline.publish_staged(entry, &receipt).await?;
                pipeline.finish_published(entry, &receipt).await?
            }
        });
    }
    Ok(replicas)
}

impl PerObjectPipeline for Pipeline<'_> {
    type Output = ReplicaManifestEntry;

    async fn stage(&self, entry: &ObjectPlanEntry, staging_task: u64) -> Result<StageReceipt> {
        self.require_clear_health().await?;
        self.open_and_stage_one(entry, staging_task).await
    }

    async fn publish_staged(&self, entry: &ObjectPlanEntry, receipt: &StageReceipt) -> Result<()> {
        self.publish(
            &receipt.attempt_id,
            &json!({"cipher_sha256_hex":receipt.pack_sha256,"encoded_bytes":receipt.pack_bytes}),
            entry.ordinal(),
            "stage",
        )
        .await
    }

    async fn finish_published(
        &self,
        entry: &ObjectPlanEntry,
        receipt: &StageReceipt,
    ) -> Result<Self::Output> {
        self.require_clear_health().await?;
        let sealed = self.seal(entry, receipt).await?;
        self.finish_sealed(entry, &SealedObject::from(&sealed))
            .await
    }

    async fn finish_sealed(
        &self,
        entry: &ObjectPlanEntry,
        sealed: &SealedObject,
    ) -> Result<Self::Output> {
        self.require_clear_health().await?;
        self.copy(entry, sealed).await
    }
}

struct Attempt {
    id: String,
    key: String,
}
#[derive(Serialize)]
struct TrackedSealRequest<'a> {
    grant: &'a SignedAttemptGrant,
    frozen_manifest: &'a FrozenPackManifest,
    object_plan_entry: &'a ObjectPlanEntry,
    frame_sha256s_hex: &'a [String],
    part_size_bytes: u64,
}

impl<'a> TrackedSealRequest<'a> {
    fn new(
        grant: &'a SignedAttemptGrant,
        manifest: &'a FrozenPackManifest,
        entry: &'a ObjectPlanEntry,
        frame_sha256s_hex: &'a [String],
    ) -> Result<Self> {
        entry.verify_manifest(manifest)?;
        let AttemptGrantPayload::CryptoSealEncrypt {
            logical_object_id,
            plan_binding_digest_hex,
            expected_frame_manifest_digest_hex,
            ..
        } = &grant.payload
        else {
            anyhow::bail!("tracked seal request requires a seal grant");
        };
        ensure!(
            logical_object_id == entry.ordinal()
                && plan_binding_digest_hex == &entry.plan_binding_digest_hex()?
                && expected_frame_manifest_digest_hex == entry.frame_manifest_digest_hex(),
            "seal request does not bind the exact role-tagged object plan"
        );
        Ok(Self {
            grant,
            frozen_manifest: manifest,
            object_plan_entry: entry,
            frame_sha256s_hex,
            part_size_bytes: 256 * MIB,
        })
    }
}

#[derive(Deserialize)]
struct SealResponse {
    seal_receipt: SignedCryptoSealReceipt,
}
#[derive(Deserialize)]
struct CopyResponse {
    receipt: SignedSinkVerificationReceipt,
}

async fn stage_child(options: &StageTransportOptions, task_id: &str) -> Result<Vec<StageReceipt>> {
    let gate = &options.gate;
    let mut command = tokio::process::Command::new(std::env::current_exe()?);
    // The child sees only its executor binding, never an operator, Crypto,
    // mover, keyring, or Google credential environment.
    command
        .env_clear()
        .env(
            "CARRACK_V2_STAGING_R2_BUCKET_NAME",
            crate::v2_operator::staging_bucket()?,
        )
        .env(
            "CREDENTIALS_DIRECTORY",
            std::env::var_os("CREDENTIALS_DIRECTORY")
                .context("missing executor credential binding")?,
        )
        .kill_on_drop(true)
        .arg("v2-stage")
        .arg("--task-id")
        .arg(task_id)
        .arg("--prepared-plan")
        .arg(&options.prepared_plan)
        .arg("--data-bundle")
        .arg(&options.data_bundle)
        .arg("--control-url")
        .arg(gate.control_url.as_str())
        .arg("--executor-id")
        .arg(&gate.executor_id)
        .arg("--executor-generation")
        .arg(gate.executor_generation.to_string())
        .arg("--max-read-bps")
        .arg(gate.max_read_bps.to_string())
        .arg("--nvme0-root")
        .arg(&gate.nvme0_root)
        .arg("--fast0-root")
        .arg(&gate.fast0_root)
        .arg("--r2-host")
        .arg(&options.r2_host)
        .arg("--r2-address")
        .arg(options.r2_address.to_string())
        .arg("--interface")
        .arg(&options.interface)
        .arg("--source-ip")
        .arg(options.source_ip.to_string())
        .arg("--uplink-p25-bps")
        .arg(options.uplink_p25_bps.to_string())
        .arg("--max-upload-bps")
        .arg(options.max_upload_bps.to_string())
        .arg("--state-dir")
        .arg(&options.state_dir)
        .stderr(std::process::Stdio::inherit());
    if let Some(goodput) = options.r2_goodput_p25_bps {
        command.arg("--r2-goodput-p25-bps").arg(goodput.to_string());
    }
    let result = command
        .output()
        .await
        .context("launch isolated executor credential environment")?;
    ensure!(
        result.stdout.len() <= 1024 * 1024,
        "oversized staging child report"
    );
    // tokio's `output()` always pipes stderr, overriding `inherit`; relay a
    // bounded, sanitized copy so the exact staging failure is never lost.
    let (stderr, last) = child_failure_summary(&result.stderr);
    if !stderr.is_empty() {
        eprintln!("staging child stderr (sanitized, last 4 KiB):\n{stderr}");
    }
    if !result.status.success() {
        if serde_json::from_slice::<Value>(&result.stdout)
            .is_ok_and(|value| value["status"] == "v1_regression")
        {
            return Err(V1Regression.into());
        }
        anyhow::bail!(
            "staging child failed ({last}); reconcile the exact task and attempts before replacement"
        );
    }
    Ok(serde_json::from_slice(&result.stdout)?)
}

pub(super) async fn run(options: &CanaryOptions) -> Result<()> {
    ensure!(
        crate::v2_operator::staging_bucket()? != crate::v2_operator::ciphertext_bucket()?,
        "V2 staging and ciphertext buckets must differ"
    );
    validate_reason(&options.audit_reason)?;
    let transport = &options.transport;
    ensure!(
        file_sha256(&transport.prepared_plan.join(GENERATION_PLAN))?
            == options.prepared_plan_sha256
            && file_sha256(&transport.data_bundle.join(DATA_BUNDLE))? == options.data_bundle_sha256,
        "independent frozen plan or data bundle pin mismatch"
    );
    let generation = PreparedGeneration::read(&transport.prepared_plan)?;
    let checkpoint = generation.checkpoint()?;
    ensure!(
        generation.dataset_id == CANARY
            && generation.generation_seq == 1
            && checkpoint.checkpoint.archive_id == CANARY
            && transport.gate.executor_id == "hawk"
            && checkpoint.checkpoint.key_ids.contains(&options.key_id)
            && read_signing_key(&options.signing_key)?.verifying_key_b64()
                == generation.ed25519_verify_public_key_b64,
        "local plan, authority or signing key differs from the exact first-generation canary"
    );
    owner_private_directory(&transport.state_dir)?;
    let parent = options
        .evidence
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    owner_private_directory(parent)?;
    let control = Api::control()?;
    ensure!(
        control.endpoint() == &transport.gate.control_url,
        "executor and operator Control origins differ"
    );
    let pipeline = Pipeline {
        control,
        crypto: Api::crypto()?,
        mover: Api::mover()?,
        admin: Api::sink_admin()?,
        options,
        generation,
        grant_verifier: std::env::var(ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX)?,
        seal_verifier: std::env::var("CARRACK_V2_CRYPTO_SEAL_VERIFIER_PUBKEY_HEX")?,
        sink_verifier: std::env::var("CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX")?,
    };
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&options.evidence)?;
    let result = pipeline.execute().await;
    finish_canary_run(
        &pipeline.control,
        &options.evidence,
        &options.audit_reason,
        result,
    )
    .await
}

async fn wait_for_clear_health(client: &HealthClient) -> Result<()> {
    let mut gate = YieldState::default();
    loop {
        if gate.update(client.sample().await, std::time::Instant::now())? {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn record_regression_evidence(
    evidence: &Path,
    identity: &OperationIdentity,
    hold: Option<&Value>,
) -> Result<()> {
    owner_private_directory(evidence)?;
    write_canonical(&evidence.join("v1-regression-hold-request.json"), identity)?;
    if let Some(hold) = hold {
        write_canonical(&evidence.join("v1-regression-hold.json"), hold)?;
    }
    std::fs::File::open(evidence)?.sync_all()?;
    Ok(())
}

async fn finish_canary_run(
    control: &Api,
    evidence: &Path,
    audit_reason: &str,
    result: Result<()>,
) -> Result<()> {
    if result
        .as_ref()
        .err()
        .is_some_and(anyhow::Error::is::<V1Regression>)
    {
        let route = format!("{CONTROL}/admission-holds:open");
        let body = json!({
            "kind":"v1_regression","scope":"dataset","dataset_id":CANARY,
            "reason":"Executor observed V1 automation regression; all V2 staging cancelled",
            "audit_reason":audit_reason,
        });
        // Control's durable hold is safety authority, not the Hawk journal.
        // An observed regression must reach Control before ANY local evidence
        // I/O. Use a fresh execution identity even if the filesystem became
        // full, read-only or inaccessible during the failing run.
        let identity = OperationIdentity::new(&route, &body)?;
        let hold: Result<Value> =
            control
                .post_event(&route, &body, &identity)
                .await
                .and_then(|hold: Value| {
                    ensure!(
                        hold["state"] == "active"
                            && hold["hold_id"].as_str().is_some_and(|id| !id.is_empty())
                            && hold["observation_id"]
                                .as_str()
                                .is_some_and(|id| !id.is_empty()),
                        "V1 regression hold observation was not confirmed by Control"
                    );
                    Ok(hold)
                });
        if let Ok(confirmed) = &hold {
            eprintln!(
                "V1 regression hold confirmed by Control: {}",
                confirmed["observation_id"]
            );
        }
        // Journal the exact identity even after a lost response, if possible.
        // A local evidence failure cannot undo the hold or mask V1Regression.
        if record_regression_evidence(evidence, &identity, hold.as_ref().ok()).is_err() {
            eprintln!(
                "V1 regression local evidence unavailable; reconcile Control execution {}",
                identity.key
            );
        }
        hold.context("V1 regression: stop and reconcile the regression hold")?;
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v2_operator::{CIPHERTEXT, STAGING};
    use carrack_backup_pack::recovery_v2::RecoveryObjectPlanEntry;
    use std::cell::RefCell;
    use std::os::unix::fs::PermissionsExt as _;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    struct LocalRequest {
        request_line: String,
        idempotency_key: Option<String>,
        body: Vec<u8>,
    }

    async fn read_local_request(socket: &mut tokio::net::TcpStream) -> Result<LocalRequest> {
        let mut input = Vec::new();
        let mut buffer = [0_u8; 4096];
        let body_offset = loop {
            let count = socket.read(&mut buffer).await?;
            ensure!(count != 0, "local request ended before its headers");
            input.extend_from_slice(&buffer[..count]);
            ensure!(input.len() <= 64 * 1024, "oversized synthetic request");
            if let Some(index) = input.windows(4).position(|part| part == b"\r\n\r\n") {
                break index + 4;
            }
        };
        let headers = String::from_utf8(input[..body_offset].to_vec())?;
        let header = |name: &str| {
            headers.lines().find_map(|line| {
                let (field, value) = line.split_once(':')?;
                field.eq_ignore_ascii_case(name).then(|| value.trim())
            })
        };
        let length = header("content-length")
            .map(str::parse::<usize>)
            .transpose()?
            .unwrap_or(0);
        ensure!(
            length <= 64 * 1024 - body_offset,
            "oversized synthetic body"
        );
        while input.len() < body_offset + length {
            let count = socket.read(&mut buffer).await?;
            ensure!(count != 0, "local request ended before its body");
            input.extend_from_slice(&buffer[..count]);
        }
        Ok(LocalRequest {
            request_line: headers
                .lines()
                .next()
                .context("local request line")?
                .to_owned(),
            idempotency_key: header("idempotency-key").map(str::to_owned),
            body: input[body_offset..body_offset + length].to_vec(),
        })
    }

    async fn send_local_json(socket: &mut tokio::net::TcpStream, value: &Value) -> Result<()> {
        let body = value.to_string();
        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await?;
        Ok(())
    }

    #[derive(Clone, Copy)]
    enum LocalEvidence {
        Writable,
        JournalBlocked,
        DirectoryUnavailable,
    }

    async fn regression_hold_case(local: LocalEvidence) -> Result<String> {
        let root = tempfile::tempdir()?;
        std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700))?;
        let evidence = root.path().join("evidence");
        std::fs::DirBuilder::new().mode(0o700).create(&evidence)?;
        let journal = evidence.join("v1-regression-hold-request.json");
        let server_journal = journal.clone();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base: reqwest::Url = format!("http://{}/", listener.local_addr()?).parse()?;
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await?;
            let request = read_local_request(&mut socket).await?;
            assert_eq!(
                request.request_line,
                "GET /api/v1/executors/hawk/v1-health HTTP/1.1"
            );
            send_local_json(
                &mut socket,
                &json!({
                    "server_now_ms":1,"reconcile_telemetry_age_ms":0,
                    "v1_automation_failures_2h":1,"oldest_queued_v1_task_age_ms":0,
                    "v1_deadline_at_risk_count":0
                }),
            )
            .await?;
            drop(socket);
            let (mut socket, _) = listener.accept().await?;
            let request = read_local_request(&mut socket).await?;
            assert_eq!(
                request.request_line,
                format!("POST {CONTROL}/admission-holds:open HTTP/1.1")
            );
            let body: Value = serde_json::from_slice(&request.body)?;
            assert_eq!(body["kind"], "v1_regression");
            assert_eq!(body["scope"], "dataset");
            assert_eq!(body["dataset_id"], CANARY);
            assert_eq!(body["audit_reason"], "Synthetic local regression hold");
            let key = request
                .idempotency_key
                .context("missing fresh hold execution identity")?;
            // Even a healthy local filesystem is not a prerequisite for
            // sending the hold. The exact identity is journaled only after
            // the server responds.
            if matches!(local, LocalEvidence::Writable) {
                assert!(!server_journal.exists());
            }
            send_local_json(
                &mut socket,
                &json!({
                    "state":"active","hold_id":"synthetic-regression-hold",
                    "observation_id":"synthetic-regression-observation"
                }),
            )
            .await?;
            Ok::<_, anyhow::Error>(key)
        });
        let health = HealthClient::local_http_test(base.clone(), root.path())?;
        let control = Api::local_http_test(base)?;
        // Exercise the actual signed health request and production yield
        // gate, rather than constructing an artificial V1Regression error.
        let result =
            tokio::time::timeout(Duration::from_secs(5), wait_for_clear_health(&health)).await?;
        assert!(
            result
                .as_ref()
                .is_err_and(anyhow::Error::is::<V1Regression>)
        );
        // Make the journal write fail after that regression. These failures
        // are deterministic even when the tests run as root.
        match local {
            LocalEvidence::Writable => {}
            LocalEvidence::JournalBlocked => std::fs::create_dir(&journal)?,
            LocalEvidence::DirectoryUnavailable => {
                std::fs::rename(&evidence, root.path().join("displaced-evidence"))?;
                std::fs::write(&evidence, b"not a directory")?;
            }
        }
        if !matches!(local, LocalEvidence::Writable) {
            assert!(write_canonical(&journal, &json!({"synthetic":"journal probe"})).is_err());
        }
        let finished = finish_canary_run(
            &control,
            &evidence,
            "Synthetic local regression hold",
            result,
        )
        .await;
        assert!(finished.unwrap_err().is::<V1Regression>());
        let key = tokio::time::timeout(Duration::from_secs(5), server).await???;
        assert!(key.starts_with("v2-execution-"));
        if matches!(local, LocalEvidence::Writable) {
            let saved: OperationIdentity = crate::v2_generation::read_canonical(&journal, 4096)?;
            assert_eq!(saved.key, key);
            let saved_hold: Value = crate::v2_generation::read_canonical(
                &evidence.join("v1-regression-hold.json"),
                4096,
            )?;
            assert_eq!(saved_hold["state"], "active");
        }
        Ok(key)
    }

    #[tokio::test]
    async fn actual_regression_opens_control_hold_even_after_journal_write_failure() -> Result<()> {
        let normal = regression_hold_case(LocalEvidence::Writable).await?;
        let blocked = regression_hold_case(LocalEvidence::JournalBlocked).await?;
        let unavailable = regression_hold_case(LocalEvidence::DirectoryUnavailable).await?;
        assert_ne!(normal, blocked);
        assert_ne!(normal, unavailable);
        assert_ne!(blocked, unavailable);
        Ok(())
    }

    fn object(index: usize) -> ObjectPlanEntry {
        ObjectPlanEntry::Recovery(RecoveryObjectPlanEntry {
            ordinal: format!("R{index}"),
            plaintext_sha256_hex: "a".repeat(64),
            plaintext_bytes: 1024,
            wire_version: 4,
            frozen_manifest_sha256_hex: "b".repeat(64),
            frame_manifest_digest_hex: "c".repeat(64),
        })
    }

    #[test]
    fn canary_preflight_requires_the_separately_enabled_dataset_capability() -> Result<()> {
        let mut capability = CanaryCapability {
            dataset_id: CANARY.to_owned(),
            enabled: true,
            enabled_at_ms: Some(1000),
        };
        capability.require_enabled(2000)?;
        capability.enabled = false;
        assert!(capability.require_enabled(2000).is_err());
        capability.enabled = true;
        capability.enabled_at_ms = None;
        assert!(capability.require_enabled(2000).is_err());
        capability.enabled_at_ms = Some(1000);
        capability.dataset_id = "other-dataset".to_owned();
        assert!(capability.require_enabled(2000).is_err());
        Ok(())
    }

    #[test]
    fn tracked_seal_wire_contains_exact_role_tagged_plan_and_rejects_changed_manifest() -> Result<()>
    {
        use carrack_backup_pack::recovery_v2::canonical_sha256;
        let manifest = FrozenPackManifest {
            wire_version: Some(4),
            expected_pack_bytes: 1024,
            expected_pack_sha256: "a".repeat(64),
            members: Vec::new(),
        };
        let mut entry = object(0);
        if let ObjectPlanEntry::Recovery(recovery) = &mut entry {
            recovery.frozen_manifest_sha256_hex = canonical_sha256(&manifest)?;
        }
        // This test checks the outgoing DTO binding, not signature validity;
        // the real Pipeline verifies the signed grant before constructing it.
        let grant: SignedAttemptGrant = serde_json::from_value(json!({
            "payload":{
                "operation":"crypto_seal_encrypt","attempt_id":"fixture-seal",
                "dataset_id":CANARY,"generation_seq":1,"logical_object_id":entry.ordinal(),
                "archive_id":CANARY,"key_id":"1".repeat(16),"cutover_epoch":1,
                "staging_bucket":STAGING,"staging_key":"synthetic-stage","staging_etag":"a".repeat(32),
                "ciphertext_bucket":CIPHERTEXT,"ciphertext_key":"synthetic-cipher",
                "plan_binding_digest_hex":entry.plan_binding_digest_hex()?,
                "expected_plaintext_sha256_hex":entry.plaintext_sha256_hex(),
                "expected_plaintext_bytes":entry.plaintext_bytes(),
                "expected_frame_manifest_digest_hex":entry.frame_manifest_digest_hex(),
                "expected_pack_wire_version":4,"require_grant_digest_in_receipt":true,
                "frozen_ciphertext_part_bytes":256*MIB,
            },"issued_at_ms":1,"expires_at_ms":1000,"issuer_pubkey_hex":"synthetic","signature_hex":"synthetic"
        }))?;
        let frames = vec!["c".repeat(64)];
        let wire =
            serde_json::to_value(TrackedSealRequest::new(&grant, &manifest, &entry, &frames)?)?;
        let wire_entry: ObjectPlanEntry =
            serde_json::from_value(wire["object_plan_entry"].clone())?;
        assert_eq!(wire_entry, entry);
        assert_eq!(
            wire_entry.plan_binding_digest_hex()?,
            wire["grant"]["payload"]["plan_binding_digest_hex"]
        );
        let mut changed = manifest;
        changed.expected_pack_sha256 = "d".repeat(64);
        assert!(TrackedSealRequest::new(&grant, &changed, &entry, &frames).is_err());
        Ok(())
    }

    struct MockPipeline {
        steps: RefCell<Vec<String>>,
        fail_publish: bool,
    }

    impl PerObjectPipeline for MockPipeline {
        type Output = String;
        async fn stage(&self, entry: &ObjectPlanEntry, staging_task: u64) -> Result<StageReceipt> {
            self.steps.borrow_mut().push(if staging_task == 1 {
                format!("stage:{}", entry.ordinal())
            } else {
                format!("stage:{}#{staging_task}", entry.ordinal())
            });
            assert_eq!(
                single_stage_request(entry, "synthetic test")["ordinals"],
                json!([entry.ordinal()])
            );
            Ok(StageReceipt {
                ordinal: entry.ordinal().to_owned(),
                attempt_id: format!("stage-{}", entry.ordinal()),
                bucket: STAGING.to_owned(),
                key: "test".to_owned(),
                etag: "a".repeat(32),
                pack_sha256: entry.plaintext_sha256_hex().to_owned(),
                pack_bytes: entry.plaintext_bytes(),
                frame_manifest_digest_hex: entry.frame_manifest_digest_hex().to_owned(),
                r2_class_a_ops_attempted: 1,
            })
        }
        async fn publish_staged(
            &self,
            entry: &ObjectPlanEntry,
            receipt: &StageReceipt,
        ) -> Result<()> {
            assert_eq!(entry.ordinal(), receipt.ordinal);
            self.steps
                .borrow_mut()
                .push(format!("publish:{}", entry.ordinal()));
            ensure!(!self.fail_publish, "synthetic publish failure");
            Ok(())
        }
        async fn finish_published(
            &self,
            entry: &ObjectPlanEntry,
            _receipt: &StageReceipt,
        ) -> Result<String> {
            self.steps
                .borrow_mut()
                .push(format!("seal-copy:{}", entry.ordinal()));
            Ok(entry.ordinal().to_owned())
        }
        async fn finish_sealed(
            &self,
            entry: &ObjectPlanEntry,
            _sealed: &SealedObject,
        ) -> Result<String> {
            self.steps
                .borrow_mut()
                .push(format!("copy:{}", entry.ordinal()));
            Ok(entry.ordinal().to_owned())
        }
    }

    fn fresh(count: usize) -> Vec<Resume<String>> {
        (0..count)
            .map(|_| Resume::Fresh { staging_task: 1 })
            .collect()
    }

    #[tokio::test]
    async fn each_object_is_published_before_any_seal_copy_or_next_slow_upload() -> Result<()> {
        let plan = [object(0), object(1), object(2)];
        let mock = MockPipeline {
            steps: RefCell::new(Vec::new()),
            fail_publish: false,
        };
        assert_eq!(
            run_per_object(&mock, &plan, fresh(3)).await?,
            ["R0", "R1", "R2"]
        );
        assert_eq!(
            mock.steps.into_inner(),
            [
                "stage:R0",
                "publish:R0",
                "seal-copy:R0",
                "stage:R1",
                "publish:R1",
                "seal-copy:R1",
                "stage:R2",
                "publish:R2",
                "seal-copy:R2",
            ]
        );
        let failing = MockPipeline {
            steps: RefCell::new(Vec::new()),
            fail_publish: true,
        };
        assert!(run_per_object(&failing, &plan, fresh(3)).await.is_err());
        assert_eq!(failing.steps.into_inner(), ["stage:R0", "publish:R0"]);
        Ok(())
    }

    fn sealed() -> SealedObject {
        SealedObject {
            key_id: "1".repeat(16),
            ciphertext_bucket: CIPHERTEXT.to_owned(),
            ciphertext_key: "cipher".to_owned(),
            ciphertext_etag: "a".repeat(32),
            cipher_sha256_hex: "b".repeat(64),
            encoded_bytes: 2048,
        }
    }

    fn staged(entry: &ObjectPlanEntry) -> StageReceipt {
        StageReceipt {
            ordinal: entry.ordinal().to_owned(),
            attempt_id: "stage-old".to_owned(),
            bucket: STAGING.to_owned(),
            key: "stage-key".to_owned(),
            etag: "a".repeat(32),
            pack_sha256: entry.plaintext_sha256_hex().to_owned(),
            pack_bytes: entry.plaintext_bytes(),
            frame_manifest_digest_hex: entry.frame_manifest_digest_hex().to_owned(),
            r2_class_a_ops_attempted: 0,
        }
    }

    #[tokio::test]
    async fn resume_reuses_accepted_winners_and_restages_only_failed_objects() -> Result<()> {
        let plan = [object(0), object(1), object(2), object(3)];
        let mock = MockPipeline {
            steps: RefCell::new(Vec::new()),
            fail_publish: false,
        };
        let resume = vec![
            Resume::Done("R0".to_owned()),
            Resume::Sealed(sealed()),
            Resume::Staged(staged(&plan[2])),
            Resume::Fresh { staging_task: 2 },
        ];
        assert_eq!(
            run_per_object(&mock, &plan, resume).await?,
            ["R0", "R1", "R2", "R3"]
        );
        assert_eq!(
            mock.steps.into_inner(),
            [
                "copy:R1",
                "seal-copy:R2",
                "stage:R3#2",
                "publish:R3",
                "seal-copy:R3"
            ]
        );
        assert!(
            run_per_object(&mock_pipeline(), &plan, fresh(3))
                .await
                .is_err()
        );
        Ok(())
    }

    fn mock_pipeline() -> MockPipeline {
        MockPipeline {
            steps: RefCell::new(Vec::new()),
            fail_publish: false,
        }
    }

    fn status_object(entry: &ObjectPlanEntry) -> StatusObject {
        StatusObject {
            ordinal: entry.ordinal().to_owned(),
            active_attempts: Vec::new(),
            open_staging_tasks: Vec::new(),
            failed_staging_task_count: 0,
            staging_winner: None,
            seal_winner: None,
            sink_winner: None,
        }
    }

    fn status(objects: Vec<StatusObject>) -> GenerationStatus {
        GenerationStatus {
            dataset_id: CANARY.to_owned(),
            generation_seq: 1,
            generation: None,
            frozen_plan: None,
            objects,
        }
    }

    #[test]
    fn resume_plan_fails_closed_and_maps_only_exact_accepted_winners() -> Result<()> {
        let key = "1".repeat(16);
        let plan = [object(0), object(1)];
        let mapped = resume_plan(&status(Vec::new()), &plan, &key)?;
        assert!(matches!(
            mapped[..],
            [
                Resume::Fresh { staging_task: 1 },
                Resume::Fresh { staging_task: 1 }
            ]
        ));
        // A failed task means a fresh, distinctly reasoned task.
        let mut failed = status_object(&plan[0]);
        failed.failed_staging_task_count = 1;
        let mapped = resume_plan(&status(vec![failed, status_object(&plan[1])]), &plan, &key)?;
        assert!(matches!(mapped[0], Resume::Fresh { staging_task: 2 }));
        // Any live attempt or open task requires reconciliation first.
        let mut live = status_object(&plan[0]);
        live.active_attempts
            .push(json!({"attempt_id":"stage-x","state":"live_uploading"}));
        assert!(resume_plan(&status(vec![live, status_object(&plan[1])]), &plan, &key).is_err());
        let mut open = status_object(&plan[0]);
        open.open_staging_tasks
            .push(json!({"task_id":"task-x","state":"pending"}));
        assert!(resume_plan(&status(vec![open, status_object(&plan[1])]), &plan, &key).is_err());
        assert!(resume_plan(&status(vec![status_object(&plan[0])]), &plan, &key).is_err());
        assert!(
            resume_plan(
                &status(vec![status_object(&plan[1]), status_object(&plan[0])]),
                &plan,
                &key
            )
            .is_err()
        );
        // A staging winner is reused only with a matching live bare ETag.
        let winner = |live_etag: &str| StatusStagingWinner {
            attempt_id: "stage-old".to_owned(),
            bucket: STAGING.to_owned(),
            physical_key: "stage-key".to_owned(),
            r2_etag: "a".repeat(32),
            encoded_bytes: 1024,
            sha256_hex: "a".repeat(64),
            live: Some(StatusLive {
                etag: live_etag.to_owned(),
                bytes: 1024,
            }),
        };
        let mut staged_object = status_object(&plan[0]);
        staged_object.staging_winner = Some(winner(&format!("\"{}\"", "a".repeat(32))));
        let mapped = resume_plan(
            &status(vec![staged_object, status_object(&plan[1])]),
            &plan,
            &key,
        )?;
        let Resume::Staged(receipt) = &mapped[0] else {
            anyhow::bail!("expected staged resume")
        };
        assert_eq!(receipt.etag, "a".repeat(32));
        let mut drifted = status_object(&plan[0]);
        drifted.staging_winner = Some(winner(&"c".repeat(32)));
        assert!(resume_plan(&status(vec![drifted, status_object(&plan[1])]), &plan, &key).is_err());
        // A seal winner under another key is refused.
        let mut sealed_object = status_object(&plan[0]);
        sealed_object.seal_winner = Some(StatusSealWinner {
            attempt_id: "seal-old".to_owned(),
            staging_attempt_id: "stage-old".to_owned(),
            key_id: "2".repeat(16),
            bucket: CIPHERTEXT.to_owned(),
            physical_key: "cipher".to_owned(),
            r2_etag: "a".repeat(32),
            cipher_sha256_hex: "b".repeat(64),
            encoded_bytes: carrenc1_encoded_bytes(1024)?,
            plaintext_sha256_hex: "a".repeat(64),
            plaintext_bytes: 1024,
            frame_manifest_digest_hex: "c".repeat(64),
            live: Some(StatusLive {
                etag: "a".repeat(32),
                bytes: carrenc1_encoded_bytes(1024)?,
            }),
        });
        assert!(
            resume_plan(
                &status(vec![sealed_object, status_object(&plan[1])]),
                &plan,
                &key
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn staging_retry_reason_is_distinct_and_bounded() -> Result<()> {
        assert_eq!(staging_reason("M5 canary run", 1), "M5 canary run");
        let retry = staging_reason("M5 canary run", 2);
        assert_eq!(retry, "M5 canary run [staging task 2]");
        validate_reason(&retry)?;
        let long = staging_reason(&"x".repeat(512), 3);
        assert_eq!(long.len(), 512);
        validate_reason(&long)?;
        assert_ne!(
            single_stage_request(&object(0), &retry),
            single_stage_request(&object(0), "M5 canary run")
        );
        Ok(())
    }

    #[test]
    fn failed_child_stderr_is_relayed_bounded_and_sanitized() {
        let mut stderr = b"noise\n".repeat(2000);
        stderr.extend_from_slice(b"Error: R2 operation returned HTTP 400 (InvalidRequest: bad) at https://acct.r2.cloudflarestorage.com/k?X-Amz-Signature=s Bearer abc\n");
        let (text, last) = child_failure_summary(&stderr);
        assert!(text.len() <= 4096);
        assert!(last.contains("InvalidRequest: bad"));
        assert!(!last.contains("https://") && !last.contains("Signature") && !last.contains("abc"));
        assert_eq!(child_failure_summary(b"").1, "no stderr");
    }
}

/// Separate finite marker PUT validation for the assigned-work runner.
/// This is not a canary operation or a reusable sink/admin capability.
pub(crate) mod shadow_marker {
    use anyhow::{Result, ensure};
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use carrack_cf_data_plane::attempt_grant::shadow::R2Target;
    use serde::Deserialize;
    use std::collections::BTreeMap;

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct Presign {
        method: String,
        url: String,
        bucket: String,
        object_key: String,
        required_headers: Vec<Header>,
        expires_at_ms: u64,
    }
    impl Presign {
        pub(crate) const fn expires_at_ms(&self) -> u64 {
            self.expires_at_ms
        }
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Header {
        name: String,
        value: String,
    }

    /// Reject a changed method, target, query or checksum before any R2
    /// payload is dispatched. The caller uses only the pinned direct
    /// client and never logs or persists the returned signed URL.
    #[expect(
        clippy::too_many_arguments,
        reason = "exact target, payload checksum and finite grant deadline"
    )]
    pub(crate) fn request(
        signed: &Presign,
        client: &reqwest::Client,
        host: &str,
        target: &R2Target,
        bytes: u64,
        digest: &str,
        deadline_ms: u64,
        now: u64,
    ) -> Result<reqwest::RequestBuilder> {
        let url = reqwest::Url::parse(&signed.url)
            .map_err(|_| anyhow::anyhow!("invalid marker write authorization"))?;
        ensure!(
            signed.method == "PUT"
                && signed.bucket == target.bucket
                && signed.object_key == target.key
                && signed.expires_at_ms > now
                && signed.expires_at_ms <= deadline_ms
                && url.scheme() == "https"
                && url.host_str() == Some(host)
                && url.port().is_none()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
                && url.path() == format!("/{}/{}", target.bucket, target.key),
            "marker write authorization changed target or expiry"
        );
        let mut query = BTreeMap::new();
        for (key, value) in url.query_pairs() {
            ensure!(
                matches!(
                    key.as_ref(),
                    "X-Amz-SignedHeaders"
                        | "X-Amz-Algorithm"
                        | "X-Amz-Credential"
                        | "X-Amz-Date"
                        | "X-Amz-Expires"
                        | "X-Amz-Signature"
                ) && query.insert(key.into_owned(), value.into_owned()).is_none(),
                "unexpected marker authorization query"
            );
        }
        ensure!(query.len()==6&&query.get("X-Amz-SignedHeaders").is_some_and(|v|v=="content-length;host;if-none-match;x-amz-checksum-sha256"),
            "marker authorization lacks exact create-only checksum binding");
        let expected = [
            ("content-length", bytes.to_string()),
            ("if-none-match", "*".to_owned()),
            (
                "x-amz-checksum-sha256",
                STANDARD.encode(hex::decode(digest)?),
            ),
        ];
        ensure!(
            signed.required_headers.len() == expected.len(),
            "unexpected marker authorization headers"
        );
        let mut req = client.put(url);
        for (name, value) in expected {
            ensure!(
                signed
                    .required_headers
                    .iter()
                    .any(|header| header.name.eq_ignore_ascii_case(name) && header.value == value),
                "marker authorization header changed"
            );
            req = req.header(name, value);
        }
        Ok(req)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn finite_marker_put_rejects_changed_scope_and_missing_create_only_binding() {
            let target = R2Target {
                bucket: "staging-fixture".into(),
                key: "v2/datasets/test/ingest/attempt/a.marker.json".into(),
                incarnation_id: "inc".into(),
            };
            let host = "example.invalid";
            let digest = "a".repeat(64);
            let mut presign = Presign {
                method: "PUT".into(),
                url: format!(
                    "https://{host}/{}/{}?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=fixture&X-Amz-Date=fixture&X-Amz-Expires=20&X-Amz-Signature=fixture&X-Amz-SignedHeaders=content-length%3Bhost%3Bif-none-match%3Bx-amz-checksum-sha256",
                    target.bucket, target.key
                ),
                bucket: target.bucket.clone(),
                object_key: target.key.clone(),
                required_headers: vec![
                    Header {
                        name: "content-length".into(),
                        value: "1".into(),
                    },
                    Header {
                        name: "if-none-match".into(),
                        value: "*".into(),
                    },
                    Header {
                        name: "x-amz-checksum-sha256".into(),
                        value: STANDARD.encode(hex::decode(&digest).unwrap()),
                    },
                ],
                expires_at_ms: 20,
            };
            let client = reqwest::Client::new();
            assert!(request(&presign, &client, host, &target, 1, &digest, 30, 10).is_ok());
            assert!(
                request(
                    &presign,
                    &client,
                    "other.invalid",
                    &target,
                    1,
                    &digest,
                    30,
                    10
                )
                .is_err()
            );
            assert!(request(&presign, &client, host, &target, 2, &digest, 30, 10).is_err());
            presign.required_headers[1].value = "changed".into();
            assert!(request(&presign, &client, host, &target, 1, &digest, 30, 10).is_err());
        }
    }
}
