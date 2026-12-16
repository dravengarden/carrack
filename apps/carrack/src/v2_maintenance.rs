//! Metadata-only custody, reconciliation and retirement/scrub operator tools.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context as _, Result, ensure};
use carrack_backup_pack::{
    ArchiveKeyStatus, KeyringDriftReport, key_id_set_digest_from_parts,
    recovery_v2::{
        KeyringAnchor, MAX_D1_SAFE_INTEGER, ReplicaManifestEntry, VerifiedRestoreAuthority,
        ZERO_SHA256, parse_canonical_json, sha256_bytes,
    },
};
use carrack_cf_data_plane::{
    attempt_grant::{
        AttemptGrantPayload, ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX, SignedAttemptGrant,
        SinkScrubMode, signed_attempt_grant_digest_hex, verify_attempt_grant,
    },
    sink_scrub_receipt::{SignedSinkScrubReceipt, SinkScrubOutcome, verify_sink_scrub_receipt},
};
use clap::{Args, ValueEnum};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::v2_generation::{read_bytes, read_canonical, valid_digest};
use crate::v2_operator::{
    ACCOUNT, Api, CANARY, CONTROL, ENDPOINT, GRANT, MAX_CLOCK_SKEW_MS, OperationIdentity, SINK,
    new_id, now_ms, owner_private_directory, validate_reason,
};
use crate::v2_restore::load_authority;
use crate::v2_sink::{ensure_sink_token, read_sink};

#[derive(Debug, Args)]
pub(super) struct AuditOptions {
    /// Local independently escrowed metadata-only anchor.
    #[arg(long)]
    anchor: PathBuf,
    /// Owner-private state directory for monotonic anchor history.
    #[arg(long)]
    state_dir: PathBuf,
    #[arg(long)]
    audit_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestedKeys {
    archive_id: String,
    mode: String,
    cutover_epoch: u64,
    keys: Vec<AttestedKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestedKey {
    key_id: String,
    status: ArchiveKeyStatus,
    created_at_ms: u64,
    attested_at_ms: u64,
    issuer_pubkey_hex: String,
}

impl AttestedKeys {
    fn digest(&self, anchor: &KeyringAnchor, issuer: &str, now: u64) -> Result<String> {
        ensure!(
            self.archive_id == CANARY
                && self.mode == "crypto_attested_only"
                && self.cutover_epoch > 0
                && self.keys.len() <= 128
                && self.keys.iter().all(|key| key.issuer_pubkey_hex == issuer
                    && key.created_at_ms > 0
                    && key.created_at_ms <= key.attested_at_ms
                    && key.attested_at_ms <= now.saturating_add(MAX_CLOCK_SKEW_MS)),
            "Control attested key metadata does not match the pinned issuer"
        );
        ensure!(
            self.keys
                .iter()
                .filter(|key| key.status == ArchiveKeyStatus::Active)
                .count()
                == 1,
            "canary does not have one exact active key"
        );
        let ids: Vec<_> = self.keys.iter().map(|key| key.key_id.as_str()).collect();
        Ok(key_id_set_digest_from_parts(
            CANARY,
            &anchor.ed25519_verify_public_key_b64,
            &ids,
        )?)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AnchorHead {
    anchor_seq: u64,
    anchor_sha256: String,
}

fn monotonic_head(previous: Option<&AnchorHead>, current: &AnchorHead) -> bool {
    previous.map_or(current.anchor_seq == 1, |head| {
        (current.anchor_seq == head.anchor_seq && current.anchor_sha256 == head.anchor_sha256)
            || head.anchor_seq.checked_add(1) == Some(current.anchor_seq)
    })
}

async fn fetch_falcon_anchor() -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt as _;
    let mut command = tokio::process::Command::new("ssh");
    command
        .env_clear()
        .env(
            "PATH",
            std::env::var_os("PATH").context("SSH path binding")?,
        )
        .env(
            "HOME",
            std::env::var_os("HOME").context("SSH home binding")?,
        )
        .args([
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=10",
            "falcon",
            "cat",
            "--",
            "~/.config/carrack/production/v2-checkpoint/anchor.json",
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    if let Some(socket) = std::env::var_os("SSH_AUTH_SOCK") {
        command.env("SSH_AUTH_SOCK", socket);
    }
    let mut child = command.spawn()?;
    let mut output = child
        .stdout
        .take()
        .context("Falcon anchor pipe")?
        .take(64 * 1024 + 1);
    let mut bytes = Vec::new();
    tokio::time::timeout(Duration::from_secs(30), async {
        output.read_to_end(&mut bytes).await?;
        ensure!(
            bytes.len() <= 64 * 1024 && child.wait().await?.success(),
            "Falcon anchor read failed"
        );
        Ok::<_, anyhow::Error>(())
    })
    .await??;
    Ok(bytes)
}

fn clean_drift(result: &KeyringDriftReport, anchor: &KeyringAnchor) -> bool {
    result.is_clean
        && result.archive_id == CANARY
        && result.missing_key_ids.is_empty()
        && result.unexpected_key_ids.is_empty()
        && result.corrupted_key_ids.is_empty()
        && result.expected_key_id_set_digest_hex == anchor.key_id_set_digest
        && result.observed_key_id_set_digest_hex.as_deref()
            == Some(anchor.key_id_set_digest.as_str())
}

pub(super) async fn audit(options: &AuditOptions) -> Result<()> {
    validate_reason(&options.audit_reason)?;
    // Local failures are new negative custody observations, not a reason to
    // leave the preceding clean audit authoritative for another 36 hours.
    audit_with_control(options, &Api::control()?).await
}

fn audit_lock(state: &Path) -> Result<File> {
    owner_private_directory(state)?;
    Ok(fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(state.join("audit.lock"))?)
}

async fn record_audit_failure(control: &Api, options: &AuditOptions) -> Result<()> {
    let route = format!("{CONTROL}/admission-holds:open");
    // Never include untrusted anchor bytes, local paths or provider errors in
    // the reported reason. Every failed invocation has its own observation.
    let body = json!({
        "kind":"keyring_audit", "scope":"dataset", "dataset_id":CANARY,
        "reason":"Keyring custody audit or local audit evidence failed",
        "audit_reason":options.audit_reason,
    });
    let journal = options
        .state_dir
        .join(format!("{}.json", new_id("audit-failure")?));
    let identity = OperationIdentity::open(&journal, &route, &body)
        .or_else(|_| OperationIdentity::new(&route, &body))?;
    let reply: Value = control.post_event(&route, &body, &identity).await?;
    ensure!(
        reply["state"] == "active"
            && reply["hold_id"].as_str().is_some_and(|id| !id.is_empty())
            && reply["observation_id"]
                .as_str()
                .is_some_and(|id| !id.is_empty()),
        "Control did not confirm a fresh durable keyring audit failure"
    );
    // The server observation is authoritative even if the failed local
    // state directory cannot store its evidence.
    let _ = persist_evidence(&evidence_path(&journal, ".result.json"), &reply);
    println!("{reply}");
    Ok(())
}

async fn audit_with_control(options: &AuditOptions, control: &Api) -> Result<()> {
    let lock = match audit_lock(&options.state_dir) {
        Ok(lock) => lock,
        Err(error) => {
            record_audit_failure(control, options)
                .await
                .context("local audit state failed and Control hold could not be confirmed")?;
            return Err(error);
        }
    };
    match lock.try_lock() {
        Ok(()) => {}
        Err(std::fs::TryLockError::WouldBlock) => anyhow::bail!("another keyring audit is running"),
        Err(error) => {
            record_audit_failure(control, options)
                .await
                .context("local audit lock failed and Control hold could not be confirmed")?;
            return Err(anyhow::anyhow!("local audit lock failed: {error}"));
        }
    }
    // Keep the lock through the failure observation as well as a clean head
    // write, so another local invocation cannot race the failure.
    let result = audit_locked(options, control).await;
    if result.is_err() {
        record_audit_failure(control, options)
            .await
            .context("keyring audit failed and Control hold could not be confirmed")?;
    }
    result
}

async fn audit_locked(options: &AuditOptions, control: &Api) -> Result<()> {
    let bytes = read_bytes(&options.anchor, 64 * 1024)?;
    let anchor: KeyringAnchor = parse_canonical_json(&bytes)?;
    anchor.validate()?;
    ensure!(
        anchor.archive_id == CANARY,
        "audit is restricted to the canary keyring"
    );
    let head_path = options.state_dir.join("last-anchor.json");
    let previous = if head_path.try_exists()? {
        let head = read_canonical::<AnchorHead>(&head_path, 4096)?;
        ensure!(
            head.anchor_seq > 0 && valid_digest(&head.anchor_sha256),
            "invalid persisted anchor head"
        );
        Some(head)
    } else {
        None
    };
    let head = AnchorHead {
        anchor_seq: anchor.anchor_seq,
        anchor_sha256: sha256_bytes(&bytes),
    };
    ensure!(
        monotonic_head(previous.as_ref(), &head),
        "local anchor is not a monotonic extension of the persisted head"
    );
    let custody_matches = fetch_falcon_anchor()
        .await
        .is_ok_and(|remote| remote == bytes);
    let crypto = Api::from_env("CARRACK_CRYPTO_URL", "CRYPTO_WORKER_ADMIN_TOKEN")?;
    let issuer = std::env::var("CARRACK_V2_CRYPTO_SEAL_VERIFIER_PUBKEY_HEX")?;
    let control_now = control.server_now_ms().await?;
    let control_digest = control
        .get::<AttestedKeys>(&format!(
            "{CONTROL}/keyring-cutover/attested-keys?archive_id={CANARY}"
        ))
        .await
        .and_then(|keys| keys.digest(&anchor, &issuer, control_now))
        .unwrap_or_else(|_| ZERO_SHA256.to_owned());
    // Never feed an uncorroborated anchor to the Crypto drift-fence route.
    let drift = if custody_matches {
        crypto.crypto_drift(&json!({
            "archive_id":CANARY,"ed25519_verify_public_key_b64":anchor.ed25519_verify_public_key_b64,
            "anchored_key_ids":anchor.key_ids,"anchored_key_id_set_digest_hex":anchor.key_id_set_digest,
        })).await.ok()
    } else {
        None
    };
    let clean = custody_matches
        && control_digest == anchor.key_id_set_digest
        && drift
            .as_ref()
            .is_some_and(|report| clean_drift(report, &anchor));
    // HTTP Date is second-resolution; obtain the Control clock after the
    // probes and allow only the bounded attestation skew above.
    let observed_at = control.server_now_ms().await?;
    let reply: Value = control.post(&format!("{CONTROL}/keyring-audits"),&json!({
        "archive_id":CANARY,"anchor":anchor,"anchor_sha256_hex":head.anchor_sha256,
        "control_key_id_set_digest_hex":control_digest,"crypto_drift_result":drift,
        "status":if clean {"clean"} else {"failed"},"observed_at_ms":observed_at,"audit_reason":options.audit_reason,
    })).await?;
    ensure!(
        clean
            && reply["status"] == "clean"
            && reply["anchor_seq"] == head.anchor_seq
            && reply["observed_at_ms"] == observed_at
            && reply["export_sha256_hex"] == anchor.export_sha256_hex
            && reply["key_backup_receipt_id"]
                .as_str()
                .is_some_and(|id| !id.is_empty()),
        "keyring audit failed; Control holds new admission and retirement"
    );
    let mut pending = tempfile::NamedTempFile::new_in(&options.state_dir)?;
    serde_json::to_writer(&mut pending, &head)?;
    pending.as_file().sync_all()?;
    pending.persist(head_path)?;
    File::open(&options.state_dir)?.sync_all()?;
    println!("{reply}");
    Ok(())
}

#[derive(Debug, Args)]
pub(super) struct ScrubOptions {
    #[arg(long)]
    authority: PathBuf,
    #[arg(long)]
    authority_sha256: String,
    /// Exact committed ordinal to reverify.
    #[arg(long)]
    ordinal: String,
    #[arg(long, value_enum)]
    mode: ScrubMode,
    #[arg(long)]
    audit_reason: String,
    #[arg(long)]
    evidence: PathBuf,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum ScrubMode {
    Lookup,
    Full,
}

impl ScrubMode {
    const fn wire(self) -> SinkScrubMode {
        match self {
            Self::Lookup => SinkScrubMode::Lookup,
            Self::Full => SinkScrubMode::Full,
        }
    }
}

#[derive(Deserialize)]
struct ScrubIssuance {
    scrub_id: String,
    grant: SignedAttemptGrant,
    expires_at_ms: u64,
}

#[derive(Deserialize)]
struct ScrubReply {
    receipt: SignedSinkScrubReceipt,
}

fn evidence_path(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn evidence_parent(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

fn persist_evidence(path: &Path, evidence: &impl Serialize) -> Result<()> {
    // A crash must not expose a truncated issuer/result journal. Never
    // replace an observation, including one recovered after a lost reply.
    let parent = evidence_parent(path);
    owner_private_directory(parent)?;
    let mut pending = tempfile::NamedTempFile::new_in(parent)?;
    serde_json::to_writer(&mut pending, evidence)?;
    pending.as_file().sync_all()?;
    match pending.persist_noclobber(path) {
        Ok(_) => File::open(parent)?.sync_all()?,
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            ensure!(
                read_bytes(path, 4 * 1024 * 1024)? == serde_json::to_vec(evidence)?,
                "existing scrub evidence differs; never replace an observation"
            );
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ScrubIssueRecord {
    schema: String,
    execution_key: String,
    authority_sha256_hex: String,
    scrub_id: String,
    grant_digest: Option<String>,
    ordinal: String,
    mode: SinkScrubMode,
    expires_at_ms: u64,
}

fn safe_scrub_id(id: &str) -> bool {
    id.strip_prefix("scrub_").is_some_and(valid_digest)
}

impl ScrubIssueRecord {
    fn matches(&self, operation: &ScrubOperation<'_>) -> bool {
        self.schema == "carrack-v2-scrub-issuance/v1"
            && self.execution_key == operation.identity.key
            && self.authority_sha256_hex == operation.verified.authority_sha256
            && self.ordinal == operation.entry.ordinal
            && self.mode == operation.options.mode.wire()
            && safe_scrub_id(&self.scrub_id)
            && self.grant_digest.as_deref().is_none_or(valid_digest)
    }
}

struct ScrubOperation<'a> {
    options: &'a ScrubOptions,
    verified: &'a VerifiedRestoreAuthority,
    entry: &'a ReplicaManifestEntry,
    identity: OperationIdentity,
}

fn validate_scrub_grant(
    operation: &ScrubOperation<'_>,
    issuance: &ScrubIssuance,
    grant_revision: u64,
    control_key: &str,
) -> Result<()> {
    let grant = &issuance.grant;
    let root = &operation.verified.authority.sink.root_folder_id;
    let entry = operation.entry;
    verify_attempt_grant(
        grant,
        control_key,
        now_ms()?.saturating_add(MAX_CLOCK_SKEW_MS),
    )
    .map_err(anyhow::Error::msg)?;
    let AttemptGrantPayload::SinkScrubVerify {
        scrub_id,
        dataset_id,
        generation_seq,
        ordinal,
        account_id,
        sink_id,
        endpoint_generation,
        grant_id,
        grant_revision: revision,
        provider_file_id,
        head_revision_id,
        remote_parent_id,
        encoded_bytes,
        cipher_sha256_hex,
        mode,
    } = &grant.payload
    else {
        anyhow::bail!("Control did not return a scrub grant")
    };
    ensure!(
        *scrub_id == issuance.scrub_id
            && grant.expires_at_ms == issuance.expires_at_ms
            && dataset_id == CANARY
            && *generation_seq == 1
            && ordinal == &entry.ordinal
            && account_id == ACCOUNT
            && sink_id == SINK
            && endpoint_generation == ENDPOINT
            && grant_id == GRANT
            && *revision == grant_revision
            && provider_file_id == &entry.provider_file_id
            && head_revision_id == &entry.head_revision_id
            && remote_parent_id == root
            && *encoded_bytes == entry.encoded_bytes
            && cipher_sha256_hex == &entry.cipher_sha256_hex
            && *mode == operation.options.mode.wire(),
        "scrub grant differs from immutable replica authority"
    );
    Ok(())
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ScrubDisposition {
    scrub_id: String,
    outcome: SinkScrubOutcome,
    verified_at_ms: u64,
    result_receipt_sha256_hex: String,
    result_origin: String,
}

impl ScrubDisposition {
    fn validate(&self, id: &str) -> Result<()> {
        ensure!(
            self.scrub_id == id
                && self.verified_at_ms > 0
                && valid_digest(&self.result_receipt_sha256_hex)
                && (self.result_origin == "signed_receipt"
                    || (self.result_origin == "control_inconclusive"
                        && self.outcome == SinkScrubOutcome::Inconclusive)),
            "Control did not confirm an exact terminal scrub disposition"
        );
        Ok(())
    }

    fn verify_receipt(&self, receipt: &SignedSinkScrubReceipt) -> Result<()> {
        self.validate(&receipt.scrub_id)?;
        ensure!(
            self.result_origin == "signed_receipt"
                && self.outcome == receipt.outcome
                && self.verified_at_ms == receipt.verified_at_ms
                && self.result_receipt_sha256_hex == sha256_bytes(&serde_json::to_vec(receipt)?),
            "Control scrub disposition is not bound to the exact signed receipt"
        );
        Ok(())
    }
}

async fn submit_scrub_receipt(
    control: &Api,
    receipt: &SignedSinkScrubReceipt,
) -> Result<ScrubDisposition> {
    ensure!(
        safe_scrub_id(&receipt.scrub_id),
        "invalid scrub execution ID"
    );
    let response: ScrubDisposition = control
        .post(
            &format!("{CONTROL}/scrubs/{}:result", receipt.scrub_id),
            &json!({"receipt":receipt}),
        )
        .await?;
    response.verify_receipt(receipt)?;
    Ok(response)
}

async fn record_scrub_inconclusive(
    control: &Api,
    id: &str,
    evidence: &Path,
) -> Result<ScrubDisposition> {
    ensure!(safe_scrub_id(id), "invalid scrub execution ID");
    // This is also the reconciliation route for an ambiguous result POST:
    // Control returns an existing immutable terminal result, if any. It
    // never overwrites a committed positive or negative signed receipt.
    let disposition: ScrubDisposition = control
        .post(
            &format!("{CONTROL}/scrubs/{id}:inconclusive"),
            &json!({"audit_reason":"Issued scrub failed or its terminal result is ambiguous"}),
        )
        .await?;
    disposition.validate(id)?;
    persist_evidence(&evidence_path(evidence, ".result.json"), &disposition)?;
    Ok(disposition)
}

async fn finish_issued_scrub<T>(
    control: &Api,
    id: &str,
    evidence: &Path,
    result: Result<T>,
) -> Result<T> {
    if result.is_err() {
        record_scrub_inconclusive(control, id, evidence)
            .await
            .context(
                "issued scrub failed; Control inconclusive observation could not be confirmed",
            )?;
    }
    result
}

async fn execute_issued_scrub(
    operation: &ScrubOperation<'_>,
    control: &Api,
    mover: &Api,
    issuance: &ScrubIssuance,
    grant_revision: u64,
    pins: &ScrubVerifierPins,
) -> Result<ScrubDisposition> {
    let grant = &issuance.grant;
    let evidence = &operation.options.evidence;
    // Persist the known execution even when its grant is malformed. Only a
    // validated grant may reach the mover; an invalid journal is still
    // sufficient to close this exact execution as inconclusive.
    persist_evidence(
        evidence,
        &ScrubIssueRecord {
            schema: "carrack-v2-scrub-issuance/v1".to_owned(),
            execution_key: operation.identity.key.clone(),
            authority_sha256_hex: operation.verified.authority_sha256.clone(),
            scrub_id: issuance.scrub_id.clone(),
            grant_digest: signed_attempt_grant_digest_hex(grant).ok(),
            ordinal: operation.entry.ordinal.clone(),
            mode: operation.options.mode.wire(),
            expires_at_ms: issuance.expires_at_ms,
        },
    )?;
    validate_scrub_grant(operation, issuance, grant_revision, &pins.control)?;
    let reply: ScrubReply = mover
        .post("/api/v1/byte-mover/scrub-verify", &json!({"grant":grant}))
        .await?;
    verify_sink_scrub_receipt(&reply.receipt, &pins.sink, grant).map_err(anyhow::Error::msg)?;
    // The signed receipt is metadata, not a capability. Retain it before
    // sending a potentially ambiguous result request.
    persist_evidence(&evidence_path(evidence, ".receipt.json"), &reply.receipt)?;
    let disposition = submit_scrub_receipt(control, &reply.receipt).await?;
    persist_evidence(&evidence_path(evidence, ".result.json"), &disposition)?;
    Ok(disposition)
}

struct ScrubVerifierPins {
    control: String,
    sink: String,
}

async fn reconcile_issued_scrub(
    operation: &ScrubOperation<'_>,
    control: &Api,
) -> Result<ScrubDisposition> {
    let evidence = &operation.options.evidence;
    let issued: ScrubIssueRecord = read_canonical(evidence, 4096)?;
    ensure!(
        issued.matches(operation),
        "scrub journal does not match this execution"
    );
    // Reusing a journal is only recovery of this execution, never another
    // provider fetch or a replacement grant. If a verified receipt exists,
    // let Control validate it against its permanently stored exact grant.
    let receipt_path = evidence_path(evidence, ".receipt.json");
    if receipt_path.try_exists()? {
        let result = async {
            let receipt: SignedSinkScrubReceipt = read_canonical(&receipt_path, 4096)?;
            ensure!(
                receipt.scrub_id == issued.scrub_id
                    && issued.grant_digest.as_deref()
                        == Some(receipt.attempt_grant_digest_hex.as_str())
                    && receipt.mode == issued.mode
                    && receipt.verified_at_ms <= issued.expires_at_ms,
                "saved receipt does not match the issued execution"
            );
            let disposition = submit_scrub_receipt(control, &receipt).await?;
            persist_evidence(&evidence_path(evidence, ".result.json"), &disposition)?;
            Ok(disposition)
        }
        .await;
        if let Ok(disposition) = result {
            return Ok(disposition);
        }
    }
    record_scrub_inconclusive(control, &issued.scrub_id, evidence).await
}

#[expect(
    clippy::too_many_lines,
    reason = "exact proof, durable per-execution request, credential preflight and reconciliation ordering"
)]
pub(super) async fn scrub(options: &ScrubOptions) -> Result<()> {
    validate_reason(&options.audit_reason)?;
    let verified = load_authority(&options.authority, &options.authority_sha256)?;
    let authority = &verified.authority;
    ensure!(
        authority.generation.dataset_id == CANARY
            && authority.generation.generation_seq == 1
            && authority.sink.sink_id == SINK
            && authority.sink.account_id == ACCOUNT
            && authority.sink.endpoint_generation == ENDPOINT,
        "scrub authority outside the canary scope"
    );
    let entry = verified
        .replica_manifest
        .entries
        .iter()
        .find(|e| e.ordinal == options.ordinal)
        .context("unknown committed ordinal")?;
    let route = format!("{CONTROL}/scrubs:issue");
    let body = json!({
        "dataset_id":CANARY,"generation_seq":1,"ordinal":entry.ordinal,
        "mode":options.mode.wire(),"ttl_ms":3_600_000,"audit_reason":options.audit_reason,
    });
    let evidence = &options.evidence;
    owner_private_directory(evidence_parent(evidence))?;
    let lock = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(evidence_path(evidence, ".lock"))?;
    lock.try_lock()
        .context("scrub execution journal is in use")?;
    let request_path = evidence_path(evidence, ".request.json");
    let replay = request_path.try_exists()?;
    ensure!(
        replay || !evidence.try_exists()?,
        "issued scrub is missing its original execution identity"
    );
    persist_evidence(
        &evidence_path(evidence, ".authority.json"),
        &json!({
            "authority_sha256_hex":verified.authority_sha256,"ordinal":entry.ordinal,
        }),
    )?;
    let operation = ScrubOperation {
        options,
        verified: &verified,
        entry,
        identity: OperationIdentity::open(&request_path, &route, &body)?,
    };
    let control = Api::control()?;
    let disposition = if evidence.try_exists()? {
        let result = reconcile_issued_scrub(&operation, &control).await?;
        println!(
            "{}",
            json!({"status":"reconciled_execution","control":result})
        );
        result
    } else {
        let admin = Api::sink_admin()?;
        let mover = Api::mover()?;
        let pins = ScrubVerifierPins {
            control: std::env::var(ENV_CONTROL_GRANT_VERIFIER_PUBKEY_HEX)?,
            sink: std::env::var("CARRACK_V2_SINK_VERIFIER_PUBKEY_HEX")?,
        };
        let status = if replay {
            // A lost issuance response might already bind the current
            // credential revision. Do not rotate it while reconciling.
            read_sink(&admin).await?
        } else {
            ensure_sink_token(&control, &admin).await?
        };
        ensure!(
            status.root_folder_id == authority.sink.root_folder_id,
            "live Google root does not match restore authority"
        );
        // The request identity is durable before even attempting issuance.
        // If the issuance reply is lost, reusing this journal can only
        // recover that exact execution; Control blocks new unresolved work.
        let issuance: ScrubIssuance = control
            .post_event(&route, &body, &operation.identity)
            .await?;
        ensure!(
            safe_scrub_id(&issuance.scrub_id),
            "invalid scrub execution ID"
        );
        let result = execute_issued_scrub(
            &operation,
            &control,
            &mover,
            &issuance,
            status.grant_revision,
            &pins,
        )
        .await;
        let disposition =
            finish_issued_scrub(&control, &issuance.scrub_id, evidence, result).await?;
        println!("{}", serde_json::to_string(&disposition)?);
        disposition
    };
    ensure!(
        disposition.outcome == SinkScrubOutcome::Ok,
        "scrub was not successful; preserve every copy and reconcile the Control hold"
    );
    Ok(())
}

const R2_METERS: &[&str] = &[
    "r2_class_a_ops",
    "r2_class_b_ops",
    "r2_standard_daily_peak_byte_days",
    "r2_egress_bytes",
];
const WORKER_METERS: &[&str] = &[
    "worker_cpu_ms",
    "worker_requests",
    "log_ingested_bytes",
    "log_retained_byte_days",
    "queue_ops",
];
const DO_METERS: &[&str] = &[
    "do_requests",
    "do_duration_gb_ms",
    "do_rows_read",
    "do_rows_written",
    "do_storage_byte_months",
];

#[derive(Debug, Args)]
pub(super) struct ReconcileOptions {
    /// Canonical per-resource meter observation from Cloudflare GraphQL.
    #[arg(long)]
    sample: PathBuf,
    /// Independent digest of the exact attributed sample.
    #[arg(long)]
    sample_sha256: String,
    /// Exact raw GraphQL response artifact used to derive the sample.
    #[arg(long)]
    graphql_response: PathBuf,
    #[arg(long)]
    audit_reason: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct MeterSample {
    schema: String,
    utc_day: String,
    observed_at_ms: u64,
    graphql_response_sha256_hex: String,
    baseline_sha256_hex: String,
    resources: Vec<ResourceObservation>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResourceObservation {
    resource: String,
    /// Missing is unknown, not zero. Only the exact named resource's
    /// attributable measured counters may enter this map.
    meters: BTreeMap<String, u64>,
}

impl MeterSample {
    fn aggregate(&self, now: u64) -> Result<BTreeMap<String, u64>> {
        ensure!(
            self.schema == "carrack-v2-attributed-graphql-sample/v1"
                && valid_digest(&self.graphql_response_sha256_hex)
                && valid_digest(&self.baseline_sha256_hex)
                && self.observed_at_ms <= now
                && now - self.observed_at_ms <= 86_400_000
                && self.observed_at_ms > 0,
            "invalid or stale attributable GraphQL sample"
        );
        let day = chrono::NaiveDate::parse_from_str(&self.utc_day, "%Y-%m-%d")?;
        ensure!(
            day.to_string() == self.utc_day
                && day
                    <= chrono::DateTime::from_timestamp_millis(i64::try_from(self.observed_at_ms)?)
                        .context("observation timestamp")?
                        .date_naive(),
            "invalid sample UTC day"
        );
        let mut seen = HashSet::new();
        let staging = crate::v2_operator::staging_bucket()?;
        let ciphertext = crate::v2_operator::ciphertext_bucket()?;
        let mut grouped: BTreeMap<String, u64> = BTreeMap::new();
        for resource in &self.resources {
            ensure!(
                seen.insert(resource.resource.as_str()),
                "duplicate GraphQL resource"
            );
            let allowed = match resource.resource.as_str() {
                bucket if bucket == staging || bucket == ciphertext => R2_METERS,
                "carrack-v2-bench-tmp" => R2_METERS,
                "carrack-crypto-worker"
                | "carrack-byte-mover-worker"
                | "carrack-v2-placement-bench" => WORKER_METERS,
                "CryptoKeyringDO" | "SinkAccountDO" => DO_METERS,
                _ => anyhow::bail!("unattributable/shared GraphQL resource"),
            };
            for (meter, value) in &resource.meters {
                ensure!(
                    allowed.contains(&meter.as_str()) && *value <= MAX_D1_SAFE_INTEGER,
                    "invalid or shared meter"
                );
                let total = grouped.entry(meter.clone()).or_default();
                *total = total
                    .checked_add(*value)
                    .filter(|v| *v <= MAX_D1_SAFE_INTEGER)
                    .context("meter overflow")?;
            }
        }
        ensure!(
            !grouped.is_empty(),
            "no attributable actual meter measurements"
        );
        Ok(grouped)
    }
}

pub(super) async fn reconcile(options: &ReconcileOptions) -> Result<()> {
    validate_reason(&options.audit_reason)?;
    let bytes = read_bytes(&options.sample, 4 * 1024 * 1024)?;
    ensure!(
        sha256_bytes(&bytes) == options.sample_sha256,
        "independent sample pin mismatch"
    );
    let sample: MeterSample = parse_canonical_json(&bytes)?;
    let raw = read_bytes(&options.graphql_response, 64 * 1024 * 1024)?;
    ensure!(
        sha256_bytes(&raw) == sample.graphql_response_sha256_hex,
        "raw GraphQL response evidence mismatch"
    );
    let response: Value = serde_json::from_slice(&raw)?;
    ensure!(
        response.get("data").is_some_and(|value| !value.is_null())
            && response.get("errors").is_none_or(
                |errors| errors.is_null() || errors.as_array().is_some_and(Vec::is_empty)
            ),
        "GraphQL observations contain errors or no measurements"
    );
    let meters = sample.aggregate(now_ms()?)?;
    let reply:Value=Api::control()?.post(&format!("{CONTROL}/rollout-budget:reconcile"),&json!({
        "utc_day":sample.utc_day,"observed_at_ms":sample.observed_at_ms,"source_sample_sha256_hex":options.sample_sha256,
        "baseline_sha256_hex":sample.baseline_sha256_hex,"actual_meters":meters,"audit_reason":options.audit_reason,
    })).await?;
    println!("{reply}");
    Ok(())
}

#[derive(Debug, Args)]
pub(super) struct DisarmOptions {
    #[arg(long)]
    expected_epoch: u64,
    #[arg(long)]
    expected_fence_seq: u64,
    #[arg(long)]
    expected_chain_hash: String,
    #[arg(long)]
    audit_reason: String,
    /// Owner-private journal for this exact disarm/reconciliation execution.
    /// Use a new path for a later absence reconciliation.
    #[arg(long)]
    evidence: PathBuf,
    /// After the separately approved configuration disable, reconcile
    /// started absences and verify the complete rollback status gate.
    #[arg(long)]
    verify_only: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct FenceHead {
    state: String,
    epoch: u64,
    fence_seq: u64,
    chain_hash: String,
}

#[derive(Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent closed configuration and fence dispositions from Control"
)]
struct FenceStatus {
    fence: Option<FenceHead>,
    d1_epoch: Option<u64>,
    d1_fence_seq: u64,
    d1_chain_hash: String,
    fence_log_match: bool,
    one_pending_append: bool,
    enabled_datasets: Vec<String>,
    configured_epoch: Option<u64>,
    nonce_configured: bool,
    legacy_external_gc_disabled: bool,
    #[serde(default)]
    shadow_retirement_rollback_safe: bool,
    lock_free_for_ms: u64,
    state_counts: Vec<FenceCount>,
    delete_started_count: u64,
    #[serde(deserialize_with = "required_pending_transition")]
    pending_transition: Option<PendingFenceTransition>,
}

#[derive(Deserialize)]
struct FenceCount {
    state: String,
    count: u64,
}

#[derive(Deserialize)]
struct PendingFenceTransition {
    transition_id: String,
    kind: String,
    from_epoch: u64,
    to_epoch: u64,
}

fn required_pending_transition<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<PendingFenceTransition>, D::Error> {
    Option::deserialize(deserializer)
}

impl FenceStatus {
    fn live_matches(&self, options: &DisarmOptions) -> bool {
        self.fence.as_ref().is_some_and(|head| {
            head.epoch == options.expected_epoch
                && head.fence_seq == options.expected_fence_seq
                && head.chain_hash == options.expected_chain_hash
                && matches!(head.state.as_str(), "armed" | "disarmed")
        })
    }

    fn exact(&self, options: &DisarmOptions) -> bool {
        self.live_matches(options)
            && self.fence_log_match
            && !self.one_pending_append
            && self.pending_transition.is_none()
            && self.d1_epoch == Some(options.expected_epoch)
            && self.d1_fence_seq == options.expected_fence_seq
            && self.d1_chain_hash == options.expected_chain_hash
    }

    fn disarm_admissible(&self, options: &DisarmOptions) -> bool {
        self.pending_transition.is_none()
            && (self.exact(options)
                || (self.live_matches(options)
                    && self.one_pending_append
                    && !self.fence_log_match
                    && self.d1_epoch == Some(options.expected_epoch)
                    && options.expected_fence_seq.checked_add(1) == Some(self.d1_fence_seq)
                    && valid_digest(&self.d1_chain_hash)
                    && self.d1_chain_hash != options.expected_chain_hash))
    }

    fn pending_same_epoch(&self, options: &DisarmOptions, kind: &str) -> bool {
        self.pending_transition.as_ref().is_some_and(|transition| {
            transition.kind == kind
                && valid_digest(&transition.transition_id)
                && transition.from_epoch == options.expected_epoch
                && transition.to_epoch == options.expected_epoch
                && self.d1_epoch == Some(options.expected_epoch)
        })
    }

    fn pending_disarm(&self, options: &DisarmOptions) -> bool {
        self.pending_same_epoch(options, "disarm")
    }

    fn pending_abandonment(&self, options: &DisarmOptions) -> bool {
        // Control has already recorded this audited retain-object intent.
        // Only reconcile its exact disarmed predecessor or acknowledged
        // target, never authorize a new abandonment or a forward rearm.
        self.pending_same_epoch(options, "abandon_started")
            && self.live_matches(options)
            && self
                .fence
                .as_ref()
                .is_some_and(|head| head.state == "disarmed")
            && !self.fence_log_match
            && ((!self.one_pending_append
                && self.d1_fence_seq == options.expected_fence_seq
                && self.d1_chain_hash == options.expected_chain_hash)
                || (self.one_pending_append
                    && options.expected_fence_seq.checked_add(1) == Some(self.d1_fence_seq)
                    && valid_digest(&self.d1_chain_hash)
                    && self.d1_chain_hash != options.expected_chain_hash))
    }

    fn at_disarmed_extension(&self, options: &DisarmOptions) -> bool {
        self.fence.as_ref().is_some_and(|head| {
            head.state == "disarmed"
                && head.epoch == options.expected_epoch
                && options.expected_fence_seq.checked_add(1) == Some(head.fence_seq)
                && valid_digest(&head.chain_hash)
                && head.chain_hash != options.expected_chain_hash
                && self.d1_epoch == Some(head.epoch)
                && self.d1_fence_seq == head.fence_seq
                && self.d1_chain_hash == head.chain_hash
                && !self.one_pending_append
        })
    }

    fn disarm_resume_admissible(&self, options: &DisarmOptions) -> bool {
        // Only a pre-existing exact request journal may replay an interrupted
        // transition. Control checks the durable transition ID and request
        // hash before doing any further CAS.
        if self.pending_disarm(options) {
            return self.live_matches(options) || self.at_disarmed_extension(options);
        }
        self.pending_transition.is_none()
            && self.fence_log_match
            && self.at_disarmed_extension(options)
    }

    fn disarmed(&self, options: &DisarmOptions) -> bool {
        self.exact(options)
            && self
                .fence
                .as_ref()
                .is_some_and(|head| head.state == "disarmed")
    }

    fn confirms_disarm(
        &self,
        prior: &Self,
        options: &DisarmOptions,
        confirmed: &FenceHead,
    ) -> bool {
        if self.fence.as_ref() != Some(confirmed)
            || confirmed.state != "disarmed"
            || confirmed.epoch != options.expected_epoch
            || self.pending_transition.is_some()
            || !self.fence_log_match
            || self.one_pending_append
        {
            return false;
        }
        // The durable transition acknowledges an exact irreversible
        // one-row D1 append while preserving disarmed state. Require the
        // returned target and a completed, exact Control log relation.
        if confirmed.fence_seq == options.expected_fence_seq {
            return self.disarmed(options);
        }
        self.at_disarmed_extension(options)
            && (!prior.one_pending_append || prior.d1_chain_hash == confirmed.chain_hash)
    }

    fn config_disabled(&self) -> bool {
        self.enabled_datasets.is_empty()
            && self.configured_epoch == Some(0)
            && !self.nonce_configured
            && self.legacy_external_gc_disabled
    }

    fn absence_reconcile_admissible(&self, options: &DisarmOptions) -> bool {
        self.config_disabled()
            && (self.disarmed(options)
                || (self.live_matches(options) && self.pending_disarm(options))
                || self.pending_abandonment(options)
                || (self.disarm_admissible(options)
                    && self.one_pending_append
                    && self
                        .fence
                        .as_ref()
                        .is_some_and(|head| head.state == "disarmed")))
    }

    fn rollback_safe(&self, options: &DisarmOptions) -> bool {
        self.disarmed(options)
            && self.config_disabled()
            && self.shadow_retirement_rollback_safe
            && self.lock_free_for_ms >= 120_000
            && self.delete_started_count == 0
            && self
                .state_counts
                .iter()
                .any(|row| row.state == "delete_started")
            && self
                .state_counts
                .iter()
                .map(|row| &row.state)
                .collect::<HashSet<_>>()
                .len()
                == self.state_counts.len()
            && self
                .state_counts
                .iter()
                .all(|row| match row.state.as_str() {
                    "delete_started" => row.count == 0,
                    "candidate" | "retire_committed" | "quarantined" | "absent_confirmed" => true,
                    _ => false,
                })
    }
}

pub(super) async fn disarm(options: &DisarmOptions) -> Result<()> {
    validate_reason(&options.audit_reason)?;
    ensure!(
        options.expected_epoch > 0
            && valid_digest(&options.expected_chain_hash)
            && (options.expected_fence_seq != 0 || options.expected_chain_hash == ZERO_SHA256),
        "invalid expected fence head"
    );
    let control = Api::control()?;
    let path = format!("{CONTROL}/temp-retirement/status");
    let status: FenceStatus = control.get(&path).await?;
    if !options.verify_only {
        ensure!(
            status.disarm_admissible(options)
                || (options.evidence.try_exists()? && status.disarm_resume_admissible(options)),
            "external/D1 retirement fence does not match the pinned head or one verified pending append"
        );
        let route = format!("{CONTROL}/temp-retirement:disarm");
        let body = json!({
            "expected_epoch":options.expected_epoch,"expected_fence_seq":options.expected_fence_seq,
            "expected_chain_hash":options.expected_chain_hash,"audit_reason":options.audit_reason,
        });
        let identity = OperationIdentity::open(&options.evidence, &route, &body)?;
        let result: Value = control.post_event(&route, &body, &identity).await?;
        let preceding: FenceHead = serde_json::from_value(result["prior"].clone())
            .context("Control omitted the pinned disarm predecessor")?;
        ensure!(
            preceding.epoch == options.expected_epoch
                && preceding.fence_seq == options.expected_fence_seq
                && preceding.chain_hash == options.expected_chain_hash
                && result["transition_id"].as_str().is_some_and(valid_digest),
            "Control disarm transition differs from the recorded request"
        );
        let confirmed: FenceHead = serde_json::from_value(result["fence"].clone())
            .context("Control omitted its conditional disarm head")?;
        let state: FenceStatus = control.get(&path).await?;
        ensure!(
            state.confirms_disarm(&status, options, &confirmed),
            "Control did not confirm the pinned disarmed fence or its exact pending extension"
        );
        println!(
            "{}",
            json!({"status":"disarmed_config_disable_required","control":result})
        );
        return Ok(());
    }
    ensure!(
        status.absence_reconcile_admissible(options),
        "require the pinned disarmed fence or recorded non-destructive transition recovery, empty allowlist, zero epoch, removed nonce and disabled legacy external GC"
    );
    let route = format!("{path}:reconcile");
    let body = json!({"audit_reason":options.audit_reason});
    // The server's reconciliation body is just the audited reason. Bind
    // the local execution to the independently pinned head so a later
    // epoch/head cannot accidentally replay a prior reconciliation.
    persist_evidence(
        &evidence_path(&options.evidence, ".fence.json"),
        &json!({
            "epoch":options.expected_epoch,"fence_seq":options.expected_fence_seq,
            "chain_hash":options.expected_chain_hash,
        }),
    )?;
    let identity = OperationIdentity::open(&options.evidence, &route, &body)?;
    let reconciled: Value = control.post_event(&route, &body, &identity).await?;
    ensure!(
        reconciled["deleted"] == 0 && reconciled["confirmed"].as_u64().is_some(),
        "Control did not confirm non-destructive absence reconciliation"
    );
    let until = tokio::time::Instant::now() + Duration::from_mins(3);
    loop {
        let status: FenceStatus = control.get(&path).await?;
        if status.config_disabled()
            && status.fence_log_match
            && status.pending_transition.is_none()
            && status.at_disarmed_extension(options)
        {
            // The caller pinned the preceding head. Acknowledge the safe
            // reconciliation but do not authorize rollback until the new
            // exact head is independently checked and pinned.
            println!(
                "{}",
                json!({"status":"reconciled_head_requires_new_pin","fence":status.fence})
            );
            anyhow::bail!(
                "disarmed head advanced; verify rollback against the new independently pinned head"
            );
        }
        ensure!(
            status.disarmed(options) && status.config_disabled(),
            "retirement fence or required disabled configuration changed during rollback verification"
        );
        if status.rollback_safe(options) {
            println!(
                "{}",
                json!({"status":"rollback_gate_passed","epoch":options.expected_epoch,"fence_seq":options.expected_fence_seq,"chain_hash":options.expected_chain_hash})
            );
            return Ok(());
        }
        ensure!(
            tokio::time::Instant::now() < until,
            "retirement is not yet quiescent; never roll back"
        );
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    use carrack_backup_pack::{ArchiveMasterKey, recovery_v2::CheckpointSigningKey};
    use carrack_cf_data_plane::{
        attempt_grant::sign_attempt_grant, auth::decode_p256_signing_key_hex,
        sink_scrub_receipt::sign_sink_scrub_receipt,
    };
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn disarm_options() -> DisarmOptions {
        DisarmOptions {
            expected_epoch: 7,
            expected_fence_seq: 10,
            expected_chain_hash: "a".repeat(64),
            audit_reason: "Synthetic rollback gate verification".to_owned(),
            evidence: PathBuf::from("/unused-synthetic-journal"),
            verify_only: true,
        }
    }

    fn fence_status() -> Value {
        json!({
            "fence":{"state":"disarmed","epoch":7,"fence_seq":10,"chain_hash":"a".repeat(64)},
            "d1_epoch":7,"d1_fence_seq":10,"d1_chain_hash":"a".repeat(64),
            "fence_log_match":true,"one_pending_append":false,
            "enabled_datasets":[],"configured_epoch":0,"nonce_configured":false,
            "legacy_external_gc_disabled":true,"shadow_retirement_rollback_safe":true,"lock_free_for_ms":120_000,
            "state_counts":[{"state":"candidate","count":0},{"state":"retire_committed","count":0},
                {"state":"delete_started","count":0},{"state":"absent_confirmed","count":1},
                {"state":"quarantined","count":0}],"delete_started_count":0,
            "pending_transition":null,
        })
    }

    #[test]
    fn rollback_requires_all_disarm_configuration_and_exact_quiescent_fence() -> Result<()> {
        let options = disarm_options();
        let status: FenceStatus = serde_json::from_value(fence_status())?;
        assert!(status.rollback_safe(&options));
        for (field, unsafe_value) in [
            ("configured_epoch", json!(7)),
            ("configured_epoch", Value::Null),
            ("nonce_configured", json!(true)),
            ("legacy_external_gc_disabled", json!(false)),
            ("shadow_retirement_rollback_safe", json!(false)),
            ("enabled_datasets", json!([CANARY])),
            ("lock_free_for_ms", json!(119_999)),
            ("delete_started_count", json!(1)),
            ("d1_fence_seq", json!(11)),
            ("fence_log_match", json!(false)),
            ("one_pending_append", json!(true)),
            (
                "pending_transition",
                json!({"transition_id":"b".repeat(64),"kind":"disarm","from_epoch":7,"to_epoch":7}),
            ),
            ("state_counts", json!([])),
            (
                "state_counts",
                json!([{"state":"delete_started","count":1}]),
            ),
        ] {
            let mut document = fence_status();
            document[field] = unsafe_value;
            let unsafe_status: FenceStatus = serde_json::from_value(document)?;
            assert!(!unsafe_status.rollback_safe(&options), "{field}");
        }
        for field in [
            "configured_epoch",
            "nonce_configured",
            "legacy_external_gc_disabled",
            "shadow_retirement_rollback_safe",
            "pending_transition",
        ] {
            let mut document = fence_status();
            document.as_object_mut().unwrap().remove(field);
            assert!(
                !serde_json::from_value::<FenceStatus>(document)
                    .is_ok_and(|value| value.rollback_safe(&options))
            );
        }
        Ok(())
    }

    #[test]
    fn one_verified_pending_append_permits_disarm_but_never_rollback() -> Result<()> {
        let options = disarm_options();
        let mut document = fence_status();
        document["fence"]["state"] = json!("armed");
        document["fence_log_match"] = json!(false);
        document["one_pending_append"] = json!(true);
        document["d1_fence_seq"] = json!(11);
        document["d1_chain_hash"] = json!("b".repeat(64));
        document["delete_started_count"] = json!(1);
        let prior: FenceStatus = serde_json::from_value(document.clone())?;
        assert!(prior.disarm_admissible(&options));
        assert!(!prior.rollback_safe(&options));
        document["fence"]["state"] = json!("disarmed");
        let pending: FenceStatus = serde_json::from_value(document.clone())?;
        assert!(!pending.confirms_disarm(&prior, &options, pending.fence.as_ref().unwrap()));
        assert!(pending.absence_reconcile_admissible(&options));
        assert!(!pending.rollback_safe(&options));
        document["pending_transition"] =
            json!({"transition_id":"f".repeat(64),"kind":"disarm","from_epoch":7,"to_epoch":7});
        let interrupted: FenceStatus = serde_json::from_value(document.clone())?;
        assert!(!interrupted.disarm_admissible(&options));
        assert!(interrupted.disarm_resume_admissible(&options));
        assert!(interrupted.absence_reconcile_admissible(&options));
        assert!(!interrupted.rollback_safe(&options));
        document["fence"]["fence_seq"] = json!(11);
        document["fence"]["chain_hash"] = json!("b".repeat(64));
        document["one_pending_append"] = json!(false);
        let after_cas: FenceStatus = serde_json::from_value(document.clone())?;
        assert!(after_cas.disarm_resume_admissible(&options));
        assert!(!after_cas.confirms_disarm(&prior, &options, after_cas.fence.as_ref().unwrap()));
        document["pending_transition"] = Value::Null;
        document["fence_log_match"] = json!(true);
        let exact: FenceStatus = serde_json::from_value(document.clone())?;
        assert!(exact.confirms_disarm(&prior, &options, exact.fence.as_ref().unwrap()));
        assert!(exact.disarm_resume_admissible(&options));
        let mut updated_pin = options;
        updated_pin.expected_fence_seq = 11;
        updated_pin.expected_chain_hash = "b".repeat(64);
        assert!(!exact.rollback_safe(&updated_pin));
        // An arbitrary head extension or unverified relation is no
        // authority to disarm or pass the rollback gate.
        document["fence"]["chain_hash"] = json!("c".repeat(64));
        document["d1_chain_hash"] = json!("c".repeat(64));
        let mismatch: FenceStatus = serde_json::from_value(document)?;
        assert!(!mismatch.confirms_disarm(
            &prior,
            &disarm_options(),
            mismatch.fence.as_ref().unwrap()
        ));
        Ok(())
    }

    #[test]
    fn pending_abandonment_can_reconcile_exact_disarmed_head_but_cannot_pass_rollback() -> Result<()>
    {
        let old_pin = disarm_options();
        let mut document = fence_status();
        document["fence_log_match"] = json!(false);
        document["one_pending_append"] = json!(true);
        document["d1_fence_seq"] = json!(11);
        document["d1_chain_hash"] = json!("b".repeat(64));
        document["delete_started_count"] = json!(1);
        document["state_counts"][2]["count"] = json!(1);
        document["pending_transition"] = json!({
            "kind":"abandon_started","transition_id":"c".repeat(64),"from_epoch":7,"to_epoch":7
        });
        let before_cas: FenceStatus = serde_json::from_value(document.clone())?;
        assert!(before_cas.absence_reconcile_admissible(&old_pin));
        assert!(!before_cas.disarm_admissible(&old_pin));
        assert!(!before_cas.rollback_safe(&old_pin));
        for (field, value) in [
            ("kind", json!("rearm")),
            ("from_epoch", json!(6)),
            ("to_epoch", json!(8)),
            ("transition_id", json!("invalid")),
        ] {
            let mut changed = document.clone();
            changed["pending_transition"][field] = value;
            let status: FenceStatus = serde_json::from_value(changed)?;
            assert!(!status.absence_reconcile_admissible(&old_pin));
        }
        let mut changed = document.clone();
        changed["fence"]["state"] = json!("armed");
        let armed: FenceStatus = serde_json::from_value(changed)?;
        assert!(!armed.absence_reconcile_admissible(&old_pin));
        changed = document.clone();
        changed["d1_fence_seq"] = json!(12);
        let unknown_extension: FenceStatus = serde_json::from_value(changed)?;
        assert!(!unknown_extension.absence_reconcile_admissible(&old_pin));
        changed = document.clone();
        changed["enabled_datasets"] = json!([CANARY]);
        let enabled: FenceStatus = serde_json::from_value(changed)?;
        assert!(!enabled.absence_reconcile_admissible(&old_pin));

        // The external CAS may have succeeded before the durable completion.
        // Only a current independent pin can reconcile that exact target;
        // a pending abandonment still cannot approve rollback.
        document["fence"]["fence_seq"] = json!(11);
        document["fence"]["chain_hash"] = json!("b".repeat(64));
        document["one_pending_append"] = json!(false);
        let after_cas: FenceStatus = serde_json::from_value(document.clone())?;
        let mut new_pin = disarm_options();
        new_pin.expected_fence_seq = 11;
        new_pin.expected_chain_hash = "b".repeat(64);
        assert!(after_cas.absence_reconcile_admissible(&new_pin));
        assert!(!after_cas.absence_reconcile_admissible(&old_pin));
        assert!(!after_cas.rollback_safe(&new_pin));

        // Only after completion is the surviving copy a fresh candidate.
        // The prior log remains in the chain, and rollback requires the
        // new pin plus the existing zero-started and lock/config gates.
        document["pending_transition"] = Value::Null;
        document["fence_log_match"] = json!(true);
        document["delete_started_count"] = json!(0);
        document["state_counts"][2]["count"] = json!(0);
        document["state_counts"][0]["count"] = json!(1);
        let completed: FenceStatus = serde_json::from_value(document)?;
        assert!(completed.at_disarmed_extension(&old_pin));
        assert!(!completed.rollback_safe(&old_pin));
        assert!(completed.rollback_safe(&new_pin));
        Ok(())
    }

    struct RecordedRequest {
        path: String,
        key: String,
        body: Value,
    }

    async fn mock_control(
        responses: Vec<(u16, Value)>,
    ) -> Result<(Api, tokio::task::JoinHandle<Vec<RecordedRequest>>)> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let api = Api::local_http_test(format!("http://{}/", listener.local_addr()?).parse()?)?;
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for (code, response) in responses {
                let (mut stream, _) = listener.accept().await.unwrap();
                let mut input = Vec::new();
                let mut buffer = [0; 4096];
                let body_offset = loop {
                    let count = stream.read(&mut buffer).await.unwrap();
                    assert!(count > 0);
                    input.extend_from_slice(&buffer[..count]);
                    assert!(input.len() <= 64 * 1024);
                    if let Some(offset) = input.windows(4).position(|s| s == b"\r\n\r\n") {
                        break offset + 4;
                    }
                };
                let headers = String::from_utf8(input[..body_offset].to_vec()).unwrap();
                let header = |name: &str| -> String {
                    headers
                        .lines()
                        .find_map(|line| {
                            let (field, value) = line.split_once(':')?;
                            field
                                .eq_ignore_ascii_case(name)
                                .then(|| value.trim().to_owned())
                        })
                        .unwrap()
                };
                let content_length: usize = header("content-length").parse().unwrap();
                while input.len() < body_offset + content_length {
                    let count = stream.read(&mut buffer).await.unwrap();
                    assert!(count > 0);
                    input.extend_from_slice(&buffer[..count]);
                }
                requests.push(RecordedRequest {
                    path: headers
                        .lines()
                        .next()
                        .unwrap()
                        .split_ascii_whitespace()
                        .nth(1)
                        .unwrap()
                        .to_owned(),
                    key: header("idempotency-key"),
                    body: serde_json::from_slice(&input[body_offset..body_offset + content_length])
                        .unwrap(),
                });
                if code == 0 {
                    // The request reached the peer, but no result reply was
                    // delivered. This is a truly ambiguous transport failure.
                    continue;
                }
                let body = response.to_string();
                stream.write_all(format!("HTTP/1.1 {code} Mock\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await.unwrap();
            }
            requests
        });
        Ok((api, server))
    }

    fn test_anchor() -> Result<KeyringAnchor> {
        let signer = CheckpointSigningKey::from_bytes(&[17; 32]);
        let key = ArchiveMasterKey::from_bytes([23; 32]).key_id_hex();
        let verify_key = signer.verifying_key_b64();
        Ok(KeyringAnchor {
            archive_id: CANARY.to_owned(),
            key_id_set_digest: key_id_set_digest_from_parts(CANARY, &verify_key, &[&key])?,
            key_ids: vec![key],
            ed25519_verify_public_key_b64: verify_key,
            export_sha256_hex: "1".repeat(64),
            anchor_seq: 1,
        })
    }

    #[tokio::test]
    async fn missing_corrupt_or_unreadable_local_audit_state_records_fresh_control_holds()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))?;
        let anchor_path = root.path().join("anchor.json");
        let mut options = AuditOptions {
            anchor: anchor_path.clone(),
            state_dir: root.path().to_owned(),
            audit_reason: "Synthetic local custody audit failure".to_owned(),
        };
        let (control, server) = mock_control((0..5).map(|i| (200,json!({
            "hold_id":"keyring-hold","observation_id":format!("fresh-{i}"),"state":"active"
        }))).collect()).await?;
        // Missing anchor, malformed canonical bytes, invalid key-set digest,
        // corrupt persisted head, and inaccessible local journal directory
        // must all contact only Control, never Crypto or the remote custodian.
        assert!(audit_with_control(&options, &control).await.is_err());
        fs::write(&anchor_path, b"not canonical JSON")?;
        assert!(audit_with_control(&options, &control).await.is_err());
        let mut anchor = test_anchor()?;
        anchor.key_id_set_digest = "2".repeat(64);
        fs::write(&anchor_path, serde_json::to_vec(&anchor)?)?;
        assert!(audit_with_control(&options, &control).await.is_err());
        fs::write(&anchor_path, serde_json::to_vec(&test_anchor()?)?)?;
        fs::write(root.path().join("last-anchor.json"), b"{")?;
        assert!(audit_with_control(&options, &control).await.is_err());
        options.state_dir = root.path().join("unavailable");
        assert!(audit_with_control(&options, &control).await.is_err());
        let requests = tokio::time::timeout(Duration::from_secs(5), server).await??;
        assert_eq!(requests.len(), 5);
        assert_eq!(
            requests
                .iter()
                .map(|r| &r.key)
                .collect::<HashSet<_>>()
                .len(),
            5
        );
        for request in requests {
            assert_eq!(request.path, format!("{CONTROL}/admission-holds:open"));
            assert_eq!(request.body["kind"], "keyring_audit");
            assert_eq!(request.body["scope"], "dataset");
            assert_eq!(request.body["dataset_id"], CANARY);
        }
        Ok(())
    }

    #[test]
    fn attested_key_audit_allows_bounded_clock_skew_but_not_future_metadata() -> Result<()> {
        let anchor = test_anchor()?;
        let mut keys = AttestedKeys {
            archive_id: CANARY.to_owned(),
            mode: "crypto_attested_only".to_owned(),
            cutover_epoch: 1,
            keys: vec![AttestedKey {
                key_id: anchor.key_ids[0].clone(),
                status: ArchiveKeyStatus::Active,
                created_at_ms: 1,
                attested_at_ms: 10_001,
                issuer_pubkey_hex: "test-pinned-issuer".to_owned(),
            }],
        };
        assert_eq!(
            keys.digest(&anchor, "test-pinned-issuer", 10_000)?,
            anchor.key_id_set_digest
        );
        keys.keys[0].attested_at_ms = 10_000 + MAX_CLOCK_SKEW_MS;
        assert!(keys.digest(&anchor, "test-pinned-issuer", 10_000).is_ok());
        keys.keys[0].attested_at_ms += 1;
        assert!(keys.digest(&anchor, "test-pinned-issuer", 10_000).is_err());
        Ok(())
    }

    #[derive(Clone, Copy)]
    enum ScrubFailure {
        MoverTransport,
        InvalidReceipt,
        ResultSubmission,
    }

    #[expect(
        clippy::too_many_lines,
        reason = "synthetic signed grant and three actual local HTTP failure/reconciliation traces"
    )]
    async fn scrub_failure_case(failure: ScrubFailure) -> Result<()> {
        let root = tempfile::tempdir()?;
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700))?;
        let verified = crate::v2_drill_evidence::tests::authority()?;
        let entry = &verified.replica_manifest.entries[0];
        let options = ScrubOptions {
            authority: root.path().join("unused-authority.json"),
            authority_sha256: verified.authority_sha256.clone(),
            ordinal: entry.ordinal.clone(),
            mode: ScrubMode::Full,
            audit_reason: "Synthetic read-only scrub execution".to_owned(),
            evidence: root.path().join("scrub"),
        };
        let id = format!("scrub_{}", "3".repeat(64));
        let issued_at = now_ms()?.saturating_sub(1_000);
        let expiry = issued_at + 120_000;
        let control_key =
            decode_p256_signing_key_hex(&"31".repeat(32)).map_err(anyhow::Error::msg)?;
        let sink_key = decode_p256_signing_key_hex(&"32".repeat(32)).map_err(anyhow::Error::msg)?;
        let grant = sign_attempt_grant(
            &control_key,
            AttemptGrantPayload::SinkScrubVerify {
                scrub_id: id.clone(),
                dataset_id: CANARY.to_owned(),
                generation_seq: 1,
                ordinal: entry.ordinal.clone(),
                account_id: ACCOUNT.to_owned(),
                sink_id: SINK.to_owned(),
                endpoint_generation: ENDPOINT.to_owned(),
                grant_id: GRANT.to_owned(),
                grant_revision: 1,
                provider_file_id: entry.provider_file_id.clone(),
                head_revision_id: entry.head_revision_id.clone(),
                remote_parent_id: verified.authority.sink.root_folder_id.clone(),
                encoded_bytes: entry.encoded_bytes,
                cipher_sha256_hex: entry.cipher_sha256_hex.clone(),
                mode: SinkScrubMode::Full,
            },
            issued_at,
            expiry,
        )
        .map_err(anyhow::Error::msg)?;
        let mut receipt = sign_sink_scrub_receipt(
            &sink_key,
            SignedSinkScrubReceipt {
                scrub_id: id.clone(),
                attempt_grant_digest_hex: signed_attempt_grant_digest_hex(&grant)
                    .map_err(anyhow::Error::msg)?,
                mode: SinkScrubMode::Full,
                outcome: SinkScrubOutcome::Ok,
                verified_at_ms: issued_at + 1,
                issuer_pubkey_hex: String::new(),
                signature_hex: String::new(),
            },
        )
        .map_err(anyhow::Error::msg)?;
        let pins = ScrubVerifierPins {
            control: grant.issuer_pubkey_hex.clone(),
            sink: receipt.issuer_pubkey_hex.clone(),
        };
        let issuance = ScrubIssuance {
            scrub_id: id.clone(),
            grant,
            expires_at_ms: expiry,
        };
        let operation = ScrubOperation {
            options: &options,
            verified: &verified,
            entry,
            identity: OperationIdentity::open(
                &root.path().join("request"),
                &format!("{CONTROL}/scrubs:issue"),
                &json!({}),
            )?,
        };
        let mover_response = match failure {
            ScrubFailure::MoverTransport => (0, json!({})),
            ScrubFailure::InvalidReceipt => {
                receipt.signature_hex = "0".repeat(128);
                (200, json!({"receipt":receipt}))
            }
            ScrubFailure::ResultSubmission => (200, json!({"receipt":receipt})),
        };
        let (mover, mover_server) = mock_control(vec![mover_response]).await?;
        let mut responses = Vec::new();
        if matches!(failure, ScrubFailure::ResultSubmission) {
            responses.push((0, json!({})));
        }
        let terminal = json!({"scrub_id":id,"outcome":"inconclusive","verified_at_ms":issued_at+1,
            "result_receipt_sha256_hex":"4".repeat(64),"result_origin":"control_inconclusive"});
        responses.push((200, terminal.clone()));
        let (control, server) = mock_control(responses).await?;
        let result = execute_issued_scrub(&operation, &control, &mover, &issuance, 1, &pins).await;
        assert!(
            finish_issued_scrub(&control, &id, &options.evidence, result)
                .await
                .is_err()
        );
        let requests = tokio::time::timeout(Duration::from_secs(5), server).await??;
        assert_eq!(
            requests.last().unwrap().path,
            format!("{CONTROL}/scrubs/{id}:inconclusive")
        );
        if matches!(failure, ScrubFailure::ResultSubmission) {
            assert_eq!(requests[0].path, format!("{CONTROL}/scrubs/{id}:result"));
        }
        let mover_requests = tokio::time::timeout(Duration::from_secs(5), mover_server).await??;
        assert_eq!(mover_requests[0].path, "/api/v1/byte-mover/scrub-verify");
        let saved: ScrubDisposition =
            read_canonical(&evidence_path(&options.evidence, ".result.json"), 4096)?;
        assert_eq!(saved.outcome, SinkScrubOutcome::Inconclusive);

        // Recovery of this exact execution can never issue another grant
        // or fetch any payload, even when its original receipt was valid.
        let mut responses = Vec::new();
        if matches!(failure, ScrubFailure::ResultSubmission) {
            responses.push((409, json!({})));
        }
        responses.push((200, terminal));
        let (control, server) = mock_control(responses).await?;
        assert_eq!(
            reconcile_issued_scrub(&operation, &control).await?.outcome,
            SinkScrubOutcome::Inconclusive
        );
        let requests = tokio::time::timeout(Duration::from_secs(5), server).await??;
        assert!(
            requests
                .iter()
                .all(|request| request.path.ends_with(":result")
                    || request.path.ends_with(":inconclusive"))
        );
        Ok(())
    }

    #[tokio::test]
    async fn failed_or_ambiguous_scrubs_record_inconclusive_instead_of_reusing_old_health()
    -> Result<()> {
        for failure in [
            ScrubFailure::MoverTransport,
            ScrubFailure::InvalidReceipt,
            ScrubFailure::ResultSubmission,
        ] {
            scrub_failure_case(failure).await?;
        }
        Ok(())
    }

    #[test]
    fn actual_meters_exclude_shared_usage_and_preserve_missing_values() {
        let mut sample = MeterSample {
            schema: "carrack-v2-attributed-graphql-sample/v1".to_owned(),
            utc_day: "2026-01-01".to_owned(),
            observed_at_ms: 1_767_225_600_000,
            graphql_response_sha256_hex: "1".repeat(64),
            baseline_sha256_hex: "2".repeat(64),
            resources: vec![ResourceObservation {
                resource: "carrack-v2-staging-example".to_owned(),
                meters: BTreeMap::from([("r2_class_a_ops".to_owned(), 5)]),
            }],
        };
        assert_eq!(
            sample.aggregate(sample.observed_at_ms).unwrap(),
            BTreeMap::from([("r2_class_a_ops".to_owned(), 5)])
        );
        sample.resources[0]
            .meters
            .insert("d1_rows_read".to_owned(), 0);
        assert!(sample.aggregate(sample.observed_at_ms).is_err());
    }

    #[test]
    fn anchor_head_never_rewinds_or_changes_same_sequence() {
        let prior = AnchorHead {
            anchor_seq: 2,
            anchor_sha256: "a".repeat(64),
        };
        assert!(monotonic_head(Some(&prior), &prior));
        assert!(!monotonic_head(
            Some(&prior),
            &AnchorHead {
                anchor_seq: 1,
                anchor_sha256: "b".repeat(64)
            }
        ));
        assert!(!monotonic_head(
            Some(&prior),
            &AnchorHead {
                anchor_seq: 2,
                anchor_sha256: "b".repeat(64)
            }
        ));
    }
}

/// Assigned shadow maintenance work. In contrast with the canary operator
/// command, this lane cannot select an object, issue a capability, refresh
/// an account, or decide to retry a verification. The finite Control runner
/// supplies one exact assignment and returns its signed evidence.
#[allow(dead_code, reason = "P2-08 integrates the assigned shadow runner")]
pub(crate) mod shadow {
    use super::*;
    use carrack_cf_data_plane::{
        attempt_grant::shadow::Work,
        sink_scrub_receipt::{ShadowVerificationPurpose, SignedShadowVerificationReceipt},
    };

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ReadAssignment {
        pub(crate) enrollment_id: String,
        pub(crate) reservation_id: String,
        pub(crate) generation_seq: u64,
        pub(crate) activation_seq: u64,
        pub(crate) ordinal: String,
        pub(crate) attempt_set_revision: u64,
        pub(crate) verification_id: String,
        pub(crate) grant_sha256_hex: String,
        pub(crate) credential_revision: u64,
        pub(crate) provider_file_id: String,
        pub(crate) head_revision_id: String,
        pub(crate) purpose: ShadowVerificationPurpose,
        pub(crate) mode: SinkScrubMode,
        pub(crate) expires_at_ms: u64,
    }

    impl ReadAssignment {
        /// The assignment comes from the immutable finite task spec, not
        /// from remote listing or local configuration. The grant digest
        /// commits the entire plan, key scope, source pin and destination.
        pub(crate) fn validate(
            &self,
            signed: &SignedAttemptGrant,
            control_key: &str,
            sink_key: &str,
            now: u64,
        ) -> Result<()> {
            ensure!(
                self.expires_at_ms == signed.expires_at_ms
                    && self.expires_at_ms > now
                    && valid_digest(&self.grant_sha256_hex)
                    && signed_attempt_grant_digest_hex(signed).map_err(anyhow::Error::msg)?
                        == self.grant_sha256_hex,
                "shadow assignment has a different or expired capability"
            );
            verify_attempt_grant(signed, control_key, now).map_err(anyhow::Error::msg)?;
            let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
                anyhow::bail!("assigned maintenance is not a shadow capability");
            };
            let (pin, purpose, mode) = match &grant.work {
                Work::Scrub { pin, mode, .. } => (pin, ShadowVerificationPurpose::Scrub, *mode),
                Work::Precommit { pin, .. } => (
                    pin,
                    ShadowVerificationPurpose::Precommit,
                    SinkScrubMode::Full,
                ),
                _ => anyhow::bail!(
                    "only exact read-only shadow verification is assigned maintenance"
                ),
            };
            ensure!(
                grant.scope.enrollment_id == self.enrollment_id
                    && grant.scope.reservation_id == self.reservation_id
                    && grant.scope.generation_seq == self.generation_seq
                    && grant.scope.activation_seq == self.activation_seq
                    && grant.plan.ordinal == self.ordinal
                    && grant.attempt.attempt_set_revision == self.attempt_set_revision
                    && grant.attempt.grant_id == self.verification_id
                    && grant.google.credential_revision == self.credential_revision
                    && grant.google.verifier_pubkey_hex == sink_key
                    && pin.provider_file_id == self.provider_file_id
                    && pin.head_revision_id == self.head_revision_id
                    && purpose == self.purpose
                    && mode == self.mode,
                "shadow read grant differs from its exact assigned work"
            );
            Ok(())
        }

        fn route(&self) -> &'static str {
            match self.purpose {
                ShadowVerificationPurpose::Scrub => "/api/v1/byte-mover/scrub-verify",
                ShadowVerificationPurpose::Precommit => "/api/v1/byte-mover/precommit-verify",
            }
        }
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ReadReply {
        receipt: SignedShadowVerificationReceipt,
    }

    /// Never persist the bearer or the signed capability in a dataset or
    /// receipt journal. A response timeout returns an error; Control owns
    /// inconclusive/expired reconciliation for that permanent execution.
    pub(crate) async fn execute(
        assignment: &ReadAssignment,
        signed: &SignedAttemptGrant,
        control_key: &str,
        sink_key: &str,
    ) -> Result<SignedShadowVerificationReceipt> {
        let now = now_ms()?;
        assignment.validate(signed, control_key, sink_key, now)?;
        let mover = Api::mover()?;
        let deadline = Duration::from_millis(assignment.expires_at_ms - now);
        let response: ReadReply = tokio::time::timeout(
            deadline,
            mover.post(assignment.route(), &json!({"grant":signed})),
        )
        .await
        .context("Assigned shadow read expired")??;
        let receipt = response.receipt;
        receipt.verify(signed).map_err(anyhow::Error::msg)?;
        ensure!(
            receipt.verified_at_ms <= now_ms()? && now_ms()? < assignment.expires_at_ms,
            "Shadow read response is outside its live verification interval"
        );
        Ok(receipt)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use carrack_cf_data_plane::{
            attempt_grant::{
                shadow::{Attempt, Content, GoogleScope, Grant, KeyScope, Plan, RemotePin, Scope},
                sign_attempt_grant,
            },
            auth::decode_p256_signing_key_hex,
            crypto_keyring_attestation::encode_issuer_pubkey_hex,
        };

        #[expect(
            clippy::too_many_lines,
            reason = "complete signed finite shadow read fixture"
        )]
        fn fixture(
            purpose: ShadowVerificationPurpose,
        ) -> (ReadAssignment, SignedAttemptGrant, String) {
            let signing = decode_p256_signing_key_hex(&"01".repeat(32)).unwrap();
            let pubkey = encode_issuer_pubkey_hex(signing.verifying_key());
            let hash = "a".repeat(64);
            let pin = RemotePin {
                provider_file_id: "provider-file".into(),
                head_revision_id: "revision".into(),
                object_name: "carrack-v2-shadow-a-D0-att-copy-a.enc".into(),
                cipher_sha256_hex: hash.clone(),
                receipt_sha256_hex: hash.clone(),
            };
            let archive = "shadow-a".to_string();
            let expiry = 6000;
            let work = match purpose {
                ShadowVerificationPurpose::Scrub => Work::Scrub {
                    pin: pin.clone(),
                    schedule_revision: 0,
                    mode: SinkScrubMode::Full,
                },
                ShadowVerificationPurpose::Precommit => Work::Precommit {
                    pin: pin.clone(),
                    source_pin_sha256_hex: hash.clone(),
                    source_retained_until_ms: 10000,
                },
            };
            let grant = Grant {
                scope: Scope {
                    enrollment_id: "enrollment-a".into(),
                    activation_seq: 1,
                    policy_content_digest_hex: hash.clone(),
                    allowed_envelope_digest_hex: hash.clone(),
                    approved_destinations_digest_hex: hash.clone(),
                    dataset_id: archive.clone(),
                    archive_id: archive.clone(),
                    physical_root_slug: carrack_backup_pack::canonical_physical_root_slug(&archive)
                        .unwrap(),
                    source_dataset_id: "original-a".into(),
                    stream_id: "stream-a".into(),
                    reservation_id: "reservation-a".into(),
                    generation_seq: 2,
                    source_manifest_sha256_hex: hash.clone(),
                    source_pin_sha256_hex: hash.clone(),
                    frozen_plan_digest_hex: hash.clone(),
                    checkpoint_sha256_hex: hash.clone(),
                    planned_object_count: 2,
                    planned_stored_bytes: 4096,
                    max_ordinal_bytes: 4096,
                },
                attempt: Attempt {
                    attempt_id: "copy-a".into(),
                    attempt_set_revision: 1,
                    grant_id: "scrub-a".into(),
                    grant_revision: 1,
                    deadline_ms: expiry,
                    late_write_ends_at_ms: expiry,
                },
                key: KeyScope {
                    audit_id: "audit-a".into(),
                    key_id_set_digest_hex: hash.clone(),
                    issuer_pubkey_hex: pubkey.clone(),
                    key_id: "a".repeat(16),
                    cutover_epoch: 1,
                },
                google: GoogleScope {
                    sink_id: "shadow-sink-a".into(),
                    account_id: "account-a".into(),
                    credential_grant_id: "grant-a".into(),
                    credential_revision: 1,
                    endpoint_generation: "endpoint-a".into(),
                    drive_id: "my_drive".into(),
                    root_folder_id: "root-a".into(),
                    object_prefix: "carrack-v2-shadow-a-".into(),
                    verifier_pubkey_hex: pubkey.clone(),
                },
                plan: Plan {
                    ordinal: "D0".into(),
                    plaintext_bytes: 1024,
                    ciphertext_bytes: carrack_backup_pack::carrenc1_encoded_bytes(1024).unwrap(),
                    plaintext_sha256_hex: hash.clone(),
                    plan_binding_digest_hex: hash.clone(),
                    content: Content::Pack {
                        wire_version: 4,
                        zstd_level: 3,
                        extent_bytes: 512 << 20,
                        frozen_manifest_sha256_hex: hash.clone(),
                        frame_manifest_digest_hex: hash,
                    },
                },
                work,
            };
            let signed = sign_attempt_grant(
                &signing,
                AttemptGrantPayload::Shadow {
                    grant: Box::new(grant),
                },
                1000,
                expiry,
            )
            .unwrap();
            let assignment = ReadAssignment {
                enrollment_id: "enrollment-a".into(),
                reservation_id: "reservation-a".into(),
                generation_seq: 2,
                activation_seq: 1,
                ordinal: "D0".into(),
                attempt_set_revision: 1,
                verification_id: "scrub-a".into(),
                grant_sha256_hex: signed_attempt_grant_digest_hex(&signed).unwrap(),
                credential_revision: 1,
                provider_file_id: pin.provider_file_id,
                head_revision_id: pin.head_revision_id,
                purpose,
                mode: SinkScrubMode::Full,
                expires_at_ms: expiry,
            };
            (assignment, signed, pubkey)
        }

        #[test]
        fn exact_assignment_cannot_cross_reservation_revision_or_purpose() {
            let (a, signed, key) = fixture(ShadowVerificationPurpose::Scrub);
            assert!(a.validate(&signed, &key, &key, 1000).is_ok());
            assert!(a.validate(&signed, &key, &key, 6000).is_err());
            for changed in [
                ReadAssignment {
                    reservation_id: "other".into(),
                    ..a.clone()
                },
                ReadAssignment {
                    head_revision_id: "other".into(),
                    ..a.clone()
                },
                ReadAssignment {
                    credential_revision: 2,
                    ..a.clone()
                },
                ReadAssignment {
                    ordinal: "marker".into(),
                    ..a.clone()
                },
                ReadAssignment {
                    purpose: ShadowVerificationPurpose::Precommit,
                    ..a.clone()
                },
                ReadAssignment {
                    mode: SinkScrubMode::Lookup,
                    ..a.clone()
                },
            ] {
                assert!(changed.validate(&signed, &key, &key, 1000).is_err());
            }
            assert_eq!(a.route(), "/api/v1/byte-mover/scrub-verify");
            let (a, signed, key) = fixture(ShadowVerificationPurpose::Precommit);
            assert!(a.validate(&signed, &key, &key, 1000).is_ok());
            assert_eq!(a.route(), "/api/v1/byte-mover/precommit-verify");
        }
    }
}
