//! Clean-machine drill tools. Secret material is decrypted only in the
//! dedicated unit's private state directory, never on the host command line.

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context as _, Result, ensure};
use clap::{Args, ValueEnum};
use serde::Serialize;
use serde_json::json;
use tempfile::{NamedTempFile, TempDir};
use zeroize::Zeroizing;

use crate::v2_drill_evidence::{
    ApiFetchEvidence, ControlFetchEvidence, Custodian, CustodyEvidence, EscrowCopy,
    OnlineRestoreCredential, ProofBinding, RECEIPT_VALIDITY_MS, RESTORE_EVIDENCE_SCHEMA,
    canonical_evidence_bytes,
};
use crate::v2_drill_isolation::{
    DrillEnvironment, DrillMode, INPUT_ROOT, ONLINE_CREDENTIAL, TRANSFER_CONFIG_NAME,
};
use crate::v2_generation::{file_sha256, read_bytes, write_canonical, write_new};
use crate::v2_operator::{
    MAX_CLOCK_SKEW_MS, new_id, now_ms, owner_private_directory, validate_reason,
};
use crate::v2_pack::{MIB, publish_directory, stage_directory, sync_tree};
use crate::v2_restore::{RestoreOptions, VerifiedRestoreResult, load_authority, restore};

#[derive(Debug, Args)]
pub(super) struct AuthorityEscrowOptions {
    #[arg(long)]
    authority: PathBuf,
    #[arg(long)]
    authority_sha256: String,
    /// Exact approved four public age recipients (no private material).
    #[arg(long)]
    recipients_file: PathBuf,
    /// New age ciphertext path; a .sha256 sidecar pins the plaintext authority.
    #[arg(long)]
    output: PathBuf,
}

fn age_command(program: &Path) -> Command {
    let mut command = Command::new(program);
    command.env_clear();
    if let Some(path) = std::env::var_os("PATH") {
        command.env("PATH", path);
    }
    command
}

pub(super) fn escrow(options: &AuthorityEscrowOptions) -> Result<()> {
    load_authority(&options.authority, &options.authority_sha256)?;
    let bytes = read_bytes(&options.authority, 64 * MIB)?;
    ensure!(
        carrack_backup_pack::recovery_v2::sha256_bytes(&bytes) == options.authority_sha256,
        "authority changed before escrow"
    );
    let recipients = crate::backup_keyring::load_recipients(&options.recipients_file)?;
    let sidecar = options.output.with_extension("sha256");
    ensure!(
        !options.output.exists() && !sidecar.exists(),
        "authority escrow destination already exists"
    );
    let parent = options
        .output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    owner_private_directory(parent)?;
    let pending = NamedTempFile::new_in(parent)?;
    let mut child = age_command(Path::new("age"))
        .arg("--encrypt")
        .args(recipients.iter().flat_map(|r| ["--recipient", r]))
        .stdin(Stdio::piped())
        .stdout(Stdio::from(pending.reopen()?))
        .stderr(Stdio::null())
        .spawn()
        .context("start age authority escrow")?;
    let result = child
        .stdin
        .take()
        .context("age escrow input")?
        .write_all(&bytes);
    if result.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    result?;
    ensure!(status.success(), "age authority escrow failed");
    pending.as_file().sync_all()?;
    pending.persist_noclobber(&options.output)?;
    write_new(
        &sidecar,
        format!("{}\n", options.authority_sha256).as_bytes(),
    )?;
    std::fs::File::open(parent)?.sync_all()?;
    Ok(())
}

#[derive(Debug, Args)]
pub(super) struct DrillInputs {
    /// Public path to the age binary, accessible from the system unit.
    #[arg(long)]
    age_program: PathBuf,
    /// Bound authority ciphertext (not a plaintext export).
    #[arg(long)]
    authority_age: PathBuf,
    #[arg(long)]
    authority_sha256: String,
}

struct DrillUnit {
    environment: DrillEnvironment,
    scratch: TempDir,
}

impl DrillUnit {
    fn open(mode: DrillMode) -> Result<Self> {
        // Verify the actual filesystem and network boundary before the
        // first age decrypt or access-token read.
        let environment = DrillEnvironment::check(mode)?;
        ensure!(
            fs::read_dir(&environment.state)?.next().is_none(),
            "drill StateDirectory must be new; use a distinct drill execution"
        );
        let scratch = tempfile::tempdir_in(&environment.runtime)?;
        Ok(Self {
            environment,
            scratch,
        })
    }

    fn decrypt(&self, program: &Path, input: &Path, name: &str, ceiling: u64) -> Result<PathBuf> {
        let destination = self.scratch.path().join(name);
        let mut file = NamedTempFile::new_in(self.scratch.path())?;
        let identity = self.environment.credentials.join("drill-age-identity");
        let mut child = age_command(program)
            .args(["--decrypt", "--identity"])
            .arg(identity)
            .arg("--")
            .arg(input)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()?;
        let result = io::copy(
            &mut child
                .stdout
                .take()
                .context("age decrypt pipe")?
                .take(ceiling + 1),
            &mut file,
        );
        if result.as_ref().map_or(true, |bytes| *bytes > ceiling) {
            let _ = child.kill();
        }
        let status = child.wait()?;
        ensure!(
            result? <= ceiling && status.success(),
            "bounded drill age decryption failed"
        );
        file.as_file().sync_all()?;
        file.persist_noclobber(&destination)?;
        Ok(destination)
    }

    fn authority(&self, inputs: &DrillInputs) -> Result<PathBuf> {
        ensure!(
            inputs.age_program == Path::new(INPUT_ROOT).join("age")
                && inputs.authority_age == Path::new(INPUT_ROOT).join("authority.age"),
            "age program and authority must be exact bound drill inputs"
        );
        let authority = self.decrypt(
            &inputs.age_program,
            &inputs.authority_age,
            "authority.json",
            64 * MIB,
        )?;
        load_authority(&authority, &inputs.authority_sha256)?;
        Ok(authority)
    }
}

/// Atomically publish a non-secret, read-only handoff. The next `DynamicUser`
/// binds this exact subdirectory from the previous fetch unit, not an
/// operator-selected local ciphertext directory.
fn publish_fetch_bundle(pending: &TempDir, output: &Path) -> Result<()> {
    let objects = pending.path().join("objects");
    for entry in fs::read_dir(&objects)? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_file(),
            "fetch output contains unexpected object"
        );
        fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o444))?;
        fs::File::open(entry.path())?.sync_all()?;
    }
    for name in ["fetch-evidence.json", "fetch-provenance.json"] {
        let path = pending.path().join(name);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o444))?;
        fs::File::open(path)?.sync_all()?;
    }
    fs::set_permissions(&objects, fs::Permissions::from_mode(0o555))?;
    fs::set_permissions(pending.path(), fs::Permissions::from_mode(0o555))?;
    sync_tree(pending.path())?;
    publish_directory(pending, output)
}

#[derive(Debug, Args)]
pub(super) struct DrillFetchOptions {
    #[command(flatten)]
    pub(super) inputs: DrillInputs,
    /// Optional read-only bound `carrack-transfer-profile/v1` JSONC config (`INPUT_ROOT/transfer-config.jsonc`).
    #[arg(long)]
    pub(super) transfer_config: Option<PathBuf>,
    /// Named Google Drive transfer profile (compiled-in preset or `--transfer-config` entry).
    #[arg(long, default_value = "default")]
    pub(super) transfer_profile: String,
}

pub(super) async fn fetch(options: &DrillFetchOptions) -> Result<()> {
    let unit = DrillUnit::open(DrillMode::Fetch)?;
    if let Some(cfg) = options.transfer_config.as_deref() {
        ensure!(
            cfg == Path::new(INPUT_ROOT).join(TRANSFER_CONFIG_NAME),
            "drill transfer config must be the exact bound read-only input"
        );
    }
    // Validate transfer profile fail-closed BEFORE decrypting secrets or opening network sockets.
    let resolved = crate::v2_restore::load_google_transfer_profile(
        options.transfer_config.as_deref(),
        &options.transfer_profile,
        None,
    )?;
    let authority = unit.authority(&options.inputs)?;
    let verified = load_authority(&authority, &options.inputs.authority_sha256)?;
    let proof = ProofBinding::from_authority(&verified)?;
    let bytes = Zeroizing::new(read_bytes(
        &unit.environment.credentials.join(ONLINE_CREDENTIAL),
        64 * 1024,
    )?);
    let credential = OnlineRestoreCredential::parse(&bytes, &proof, now_ms()?)?;
    let started = now_ms()?.max(credential.consent.consented_at_ms);
    let telemetry_path = unit.environment.state.join("transfer-telemetry.json");
    let Some(remaining) = credential
        .consent
        .expires_at_ms
        .checked_sub(started.saturating_add(MAX_CLOCK_SKEW_MS))
    else {
        let pre_tel = crate::v2_transfer_engine::build_pre_run_telemetry(
            &verified.replica_manifest.entries,
            &resolved,
            crate::v2_transfer_engine::TransferOutcome::InfraInvalid,
        );
        crate::v2_restore::emit_telemetry_summary(&pre_tel);
        crate::v2_restore::write_telemetry_file(&telemetry_path, &pre_tel)?;
        anyhow::bail!("separate online consent has expired");
    };
    // Capture ONE monotonic deadline immediately so pre-transfer staging never extends consent.
    let run_deadline = std::time::Instant::now() + std::time::Duration::from_millis(remaining);
    let output = unit.environment.state.join("fetch");
    let pending = stage_directory(&output)?;
    let objects = pending.path().join("objects");
    fs::create_dir(&objects)?;
    let (revisions_res, mut telemetry) = crate::v2_restore::fetch_verified_revisions_with_profile(
        &verified,
        credential.token(),
        &objects,
        &resolved,
        Some(run_deadline),
    )
    .await;
    let publish_res: Result<(ApiFetchEvidence, String, String)> = match revisions_res {
        Ok(revisions) => (|| {
            let completed = now_ms()?.max(started);
            let evidence = ApiFetchEvidence::new(
                unit.environment.drill_id.clone(),
                credential.consent.clone(),
                started,
                completed,
                revisions,
                &verified,
            )?;
            let control_evidence = evidence.control_evidence();
            let fetch_digest = write_canonical(
                &pending.path().join("fetch-evidence.json"),
                &serde_json::to_value(&control_evidence)?,
            )?;
            let provenance_digest =
                write_canonical(&pending.path().join("fetch-provenance.json"), &evidence)?;
            publish_fetch_bundle(&pending, &output)?;
            Ok((evidence, fetch_digest, provenance_digest))
        })(),
        Err(err) => Err(err),
    };
    if publish_res.is_err() && telemetry.exact_verified {
        crate::v2_transfer_engine::mark_telemetry_failed(
            &mut telemetry,
            crate::v2_transfer_engine::TransferOutcome::FatalError,
        );
    }
    // Emit and persist telemetry strictly AFTER publication and strictly OUTSIDE `fetch/`.
    crate::v2_restore::emit_telemetry_summary(&telemetry);
    crate::v2_restore::write_telemetry_file(&telemetry_path, &telemetry)?;
    let (evidence, fetch_digest, provenance_digest) = publish_res?;
    println!(
        "{}",
        json!({
            "status":"fetch-verified","authority_sha256":verified.authority_sha256,
            "proof_id":proof.proof_id,"consent_id":evidence.consent.consent_id,"fetch_id":evidence.fetch_id,
            "objects":evidence.revisions.len(),"fetch_evidence_sha256":fetch_digest,
            "fetch_provenance_sha256":provenance_digest,
            "transfer_profile":resolved.profile_name,
            "transfer_config_digest_hex":resolved.config_digest_hex,
            "transfer_telemetry":telemetry_path.display().to_string(),
        })
    );
    Ok(())
}

#[derive(Debug, Args)]
pub(super) struct CustodyOptions {
    /// The independent custody host holding these exact escrow ciphertexts.
    #[arg(long, value_enum)]
    custodian: Custodian,
    #[arg(long)]
    authority_age: PathBuf,
    #[arg(long)]
    authority_sha256: String,
    /// Independent custodian SHA-256 of the encrypted authority copy.
    #[arg(long)]
    authority_age_sha256: String,
    #[arg(long)]
    keyring_age: PathBuf,
    #[arg(long)]
    keyring_sha256: String,
    /// Independent custodian SHA-256 of the encrypted keyring copy.
    #[arg(long)]
    keyring_age_sha256: String,
    /// New metadata-only custody observation, later independently pinned.
    #[arg(long)]
    output: PathBuf,
}

pub(super) fn custody(options: &CustodyOptions) -> Result<()> {
    let parent = options
        .output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    owner_private_directory(parent)?;
    let evidence = CustodyEvidence::new(
        options.custodian,
        EscrowCopy {
            path: &options.authority_age,
            plaintext_sha256: &options.authority_sha256,
            ciphertext_sha256: &options.authority_age_sha256,
        },
        EscrowCopy {
            path: &options.keyring_age,
            plaintext_sha256: &options.keyring_sha256,
            ciphertext_sha256: &options.keyring_age_sha256,
        },
        now_ms()?,
    )?;
    let digest = write_canonical(&options.output, &evidence)?;
    fs::File::open(parent)?.sync_all()?;
    println!(
        "{}",
        json!({"custody_evidence_sha256":digest,"custody_id":evidence.custody_id,
        "custody_failure_domain":evidence.custodian.wire()})
    );
    Ok(())
}

#[derive(Debug, Args)]
pub(super) struct OfflineOptions {
    #[command(flatten)]
    inputs: DrillInputs,
    #[arg(long)]
    keyring_age: PathBuf,
    #[arg(long)]
    keyring_sha256: String,
    /// Independent custodian's exact metadata-only escrow observation.
    #[arg(long)]
    custody_evidence: PathBuf,
    #[arg(long)]
    custody_evidence_sha256: String,
    /// Exact bound object directory: prior fetch bundle or distinct local copy.
    #[arg(long)]
    ciphertext_dir: PathBuf,
    #[arg(long, value_enum)]
    kind: DrillKind,
    /// Independent pin emitted by the prior, separate fetch unit.
    #[arg(long)]
    fetch_provenance_sha256: Option<String>,
    /// Exact released Carrack Git revision.
    #[arg(long)]
    driver_revision: String,
    #[arg(long)]
    audit_reason: String,
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq, Eq)]
enum DrillKind {
    ApiCleanRestore,
    LocalDirRestore,
}

impl DrillKind {
    const fn wire(self) -> &'static str {
        match self {
            Self::ApiCleanRestore => "api_clean_restore",
            Self::LocalDirRestore => "local_dir_restore",
        }
    }

    const fn mode(self) -> DrillMode {
        match self {
            Self::ApiCleanRestore => DrillMode::OfflineApi,
            Self::LocalDirRestore => DrillMode::OfflineLocal,
        }
    }

    const fn custodian(self) -> Custodian {
        match self {
            Self::ApiCleanRestore => Custodian::Falcon,
            Self::LocalDirRestore => Custodian::MacbookAir,
        }
    }

    fn check_inputs(self, options: &OfflineOptions) -> Result<()> {
        let root = Path::new(INPUT_ROOT);
        let expected_objects = match self {
            Self::ApiCleanRestore => root.join("fetch/objects"),
            Self::LocalDirRestore => root.join("objects"),
        };
        ensure!(
            options.ciphertext_dir == expected_objects
                && options.keyring_age == root.join("keyring.age")
                && options.custody_evidence == root.join("custody-evidence.json")
                && (self == Self::ApiCleanRestore) == options.fetch_provenance_sha256.is_some(),
            "API drill requires an independently pinned prior fetch bundle; local drill requires a distinct MacBook Air custody copy and no fetch consent"
        );
        Ok(())
    }
}

struct VerifiedFetchHandoff {
    provenance: ApiFetchEvidence,
    control: ControlFetchEvidence,
    wire_sha256: String,
    provenance_sha256: String,
}

fn require_renamed_local_copy(
    root: &Path,
    verified: &carrack_backup_pack::recovery_v2::VerifiedRestoreAuthority,
) -> Result<()> {
    let fetched_names: std::collections::HashSet<_> = verified
        .replica_manifest
        .entries
        .iter()
        .map(|entry| format!("{}.carrenc1", entry.cipher_sha256_hex))
        .collect();
    let mut count = 0;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_file()
                && entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| !fetched_names.contains(name)),
            "local drill must use a separately copied, renamed ciphertext set"
        );
        count += 1;
        ensure!(
            count <= verified.replica_manifest.entries.len(),
            "extra local drill objects"
        );
    }
    ensure!(
        count == verified.replica_manifest.entries.len(),
        "incomplete local drill object copy"
    );
    // The restore subsequently hashes and decrypts the exact object set;
    // a new filename is never an integrity or membership authority.
    Ok(())
}

fn read_fetch_handoff(
    root: &Path,
    pin: Option<&str>,
    verified: &carrack_backup_pack::recovery_v2::VerifiedRestoreAuthority,
    drill_id: &str,
    now: u64,
) -> Result<Option<VerifiedFetchHandoff>> {
    let Some(pin) = pin else {
        return Ok(None);
    };
    let provenance_bytes = read_bytes(&root.join("fetch-provenance.json"), 2 * MIB)?;
    let provenance =
        ApiFetchEvidence::parse_and_verify(&provenance_bytes, pin, verified, drill_id, now)?;
    let wire_bytes = read_bytes(&root.join("fetch-evidence.json"), 2 * MIB)?;
    let control = provenance.verify_control_artifact(&wire_bytes)?;
    Ok(Some(VerifiedFetchHandoff {
        provenance,
        control,
        wire_sha256: carrack_backup_pack::recovery_v2::sha256_bytes(&wire_bytes),
        provenance_sha256: pin.to_owned(),
    }))
}

/// Exact closed server-side receipt evidence. The richer local evidence is
/// immutable and independently pinned; this DTO carries only the audited
/// metadata required by the Control acceptance contract.
#[derive(Serialize)]
struct ControlDrillEvidence<'a> {
    schema: &'static str,
    run_id: &'a str,
    authority_sha256_hex: &'a str,
    custody_failure_domain: &'static str,
    authority_escrow_sha256_hex: &'a str,
    keyring_escrow_sha256_hex: &'a str,
    keyring_export_sha256_hex: &'a str,
    offline_evidence_sha256_hex: &'a str,
    offline_started_at_ms: u64,
    offline_completed_at_ms: u64,
    input_only_filesystem: bool,
    private_network: bool,
    restored_membership_root_sha256_hex: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    fetch: Option<&'a ControlFetchEvidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    fetch_evidence_sha256_hex: Option<&'a str>,
}

#[derive(Serialize)]
struct OfflineRestoreEvidence<'a> {
    schema: &'static str,
    run_id: &'a str,
    drill_id: &'a str,
    mode: &'static str,
    proof: &'a ProofBinding,
    custody: &'a CustodyEvidence,
    custody_evidence_sha256: &'a str,
    fetch_provenance_sha256: Option<&'a str>,
    consent_id: Option<&'a str>,
    fetch_evidence_sha256: Option<&'a str>,
    input_only_filesystem: bool,
    private_network: bool,
    started_at_ms: u64,
    completed_at_ms: u64,
    result: &'a VerifiedRestoreResult,
}

fn receipt_expiry(completed: u64) -> Result<u64> {
    completed
        .checked_add(RECEIPT_VALIDITY_MS)
        .context("90 day recovery validity overflow")
}

#[expect(
    clippy::too_many_lines,
    reason = "the isolation, distinct source evidence, decrypted keyring, exact restore and receipt are strictly ordered"
)]
pub(super) fn offline(options: &OfflineOptions) -> Result<()> {
    validate_reason(&options.audit_reason)?;
    ensure!(
        matches!(options.driver_revision.len(), 40 | 64)
            && options
                .driver_revision
                .bytes()
                .all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f')),
        "driver revision must be an immutable Git digest"
    );
    options.kind.check_inputs(options)?;
    let unit = DrillUnit::open(options.kind.mode())?;
    let authority = unit.authority(&options.inputs)?;
    let verified = load_authority(&authority, &options.inputs.authority_sha256)?;
    let proof = ProofBinding::from_authority(&verified)?;
    let now = now_ms()?;
    let custody_bytes = read_bytes(&options.custody_evidence, 64 * 1024)?;
    let custody = CustodyEvidence::parse_and_verify(
        &custody_bytes,
        &options.custody_evidence_sha256,
        options.kind.custodian(),
        &proof,
        &options.keyring_sha256,
        &options.inputs.authority_age,
        &options.keyring_age,
        now,
    )?;
    let fetch = read_fetch_handoff(
        &Path::new(INPUT_ROOT).join("fetch"),
        options.fetch_provenance_sha256.as_deref(),
        &verified,
        &unit.environment.drill_id,
        now,
    )?;
    ensure!(
        fetch.is_some() == (options.kind == DrillKind::ApiCleanRestore),
        "restore mode does not match immutable fetch provenance"
    );
    if options.kind == DrillKind::LocalDirRestore {
        require_renamed_local_copy(&options.ciphertext_dir, &verified)?;
    }
    let preceding = fetch
        .as_ref()
        .map_or(proof.committed_at_ms, |e| e.provenance.completed_at_ms);
    let started = now.max(preceding);
    ensure!(
        started <= now.saturating_add(MAX_CLOCK_SKEW_MS),
        "offline drill starts before its committed authority or API fetch"
    );
    let keyring = unit.decrypt(
        &options.inputs.age_program,
        &options.keyring_age,
        "keyring.json",
        2 * MIB,
    )?;
    ensure!(
        file_sha256(&keyring)? == options.keyring_sha256,
        "escrowed keyring digest mismatch"
    );
    let result = restore(&RestoreOptions {
        authority,
        authority_sha256: options.inputs.authority_sha256.clone(),
        keyring_file: keyring,
        keyring_sha256: options.keyring_sha256.clone(),
        ciphertext_dir: options.ciphertext_dir.clone(),
        output: unit.environment.state.join("restored"),
        drill_self_check: true,
    })?;
    let completed = now_ms()?.max(started);
    let run_id = new_id("restore-run")?;
    let offline = OfflineRestoreEvidence {
        schema: RESTORE_EVIDENCE_SCHEMA,
        run_id: &run_id,
        drill_id: &unit.environment.drill_id,
        mode: options.kind.wire(),
        proof: &proof,
        custody: &custody,
        custody_evidence_sha256: &options.custody_evidence_sha256,
        fetch_provenance_sha256: fetch.as_ref().map(|e| e.provenance_sha256.as_str()),
        consent_id: fetch.as_ref().map(|e| e.control.consent_id.as_str()),
        fetch_evidence_sha256: fetch.as_ref().map(|e| e.wire_sha256.as_str()),
        input_only_filesystem: true,
        private_network: true,
        started_at_ms: started,
        completed_at_ms: completed,
        result: &result,
    };
    let offline_digest = write_canonical(
        &unit.environment.state.join("offline-evidence.json"),
        &offline,
    )?;
    let drill_evidence = ControlDrillEvidence {
        schema: "carrack-v2-drill-evidence/v1",
        run_id: &run_id,
        authority_sha256_hex: &proof.authority_sha256,
        custody_failure_domain: custody.custodian.wire(),
        authority_escrow_sha256_hex: &custody.authority_age_sha256,
        keyring_escrow_sha256_hex: &custody.keyring_age_sha256,
        keyring_export_sha256_hex: &custody.keyring_sha256,
        offline_evidence_sha256_hex: &offline_digest,
        offline_started_at_ms: started,
        offline_completed_at_ms: completed,
        input_only_filesystem: true,
        private_network: true,
        restored_membership_root_sha256_hex: &result.logical_membership_root_sha256,
        fetch: fetch.as_ref().map(|e| &e.control),
        fetch_evidence_sha256_hex: fetch.as_ref().map(|e| e.wire_sha256.as_str()),
    };
    // Keep the exact typed Control DTO bytes for independent review and
    // digest verification, not just a mutable human-provided mode label.
    let control_bytes = canonical_evidence_bytes(&drill_evidence)?;
    write_new(
        &unit.environment.state.join("drill-evidence.json"),
        &control_bytes,
    )?;
    let authority = &verified.authority;
    let request = json!({
        "receipt_id":new_id("restore")?,"receipt_kind":options.kind.wire(),
        "archive_id":authority.generation.archive_id,"ed25519_verify_public_key_b64":authority.ed25519_verify_public_key_b64,
        "key_ids":authority.key_ids,"generation_seq":authority.generation.generation_seq,
        "sink_id":authority.sink.sink_id,"endpoint_generation":authority.sink.endpoint_generation,
        "grant_id":fetch.as_ref().map(|e|e.control.consent_id.as_str()),"driver_revision":options.driver_revision,
        "checkpoint_sha256":authority.proof.reserved_checkpoint_sha256,"namespace_root_sha256":authority.proof.namespace_root_sha256,
        "replica_root_sha256":authority.proof.replica_root_sha256,"expires_at_ms":receipt_expiry(completed)?,
        "drill_evidence":drill_evidence,"audit_reason":options.audit_reason,
    });
    // The offline unit never receives a Control bearer. Only an explicit
    // later M6 operator may submit this exact receipt with pinned evidence.
    let digest = write_canonical(
        &unit.environment.state.join("recovery-receipt.json"),
        &request,
    )?;
    fs::File::open(&unit.environment.state)?.sync_all()?;
    println!(
        "{}",
        json!({"receipt_sha256":digest,"offline_evidence_sha256":offline_digest,
        "offline_self_check":true,"authority_sha256":verified.authority_sha256,"proof_id":proof.proof_id})
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(kind: DrillKind, fetch_pin: Option<String>, objects: &str) -> OfflineOptions {
        let root = Path::new(INPUT_ROOT);
        OfflineOptions {
            inputs: DrillInputs {
                age_program: root.join("age"),
                authority_age: root.join("authority.age"),
                authority_sha256: "a".repeat(64),
            },
            keyring_age: root.join("keyring.age"),
            keyring_sha256: "b".repeat(64),
            custody_evidence: root.join("custody-evidence.json"),
            custody_evidence_sha256: "c".repeat(64),
            ciphertext_dir: root.join(objects),
            kind,
            fetch_provenance_sha256: fetch_pin,
            driver_revision: "d".repeat(40),
            audit_reason: "synthetic recovery drill".to_owned(),
        }
    }

    #[test]
    fn local_drill_requires_a_distinct_renamed_set_not_the_fetch_directory() -> Result<()> {
        let root = tempfile::tempdir()?;
        let verified = crate::v2_drill_evidence::tests::authority()?;
        for entry in &verified.replica_manifest.entries {
            fs::write(
                root.path()
                    .join(format!("{}.carrenc1", entry.cipher_sha256_hex)),
                b"synthetic copy",
            )?;
        }
        assert!(require_renamed_local_copy(root.path(), &verified).is_err());
        for (index, entry) in verified.replica_manifest.entries.iter().enumerate() {
            fs::rename(
                root.path()
                    .join(format!("{}.carrenc1", entry.cipher_sha256_hex)),
                root.path().join(format!("renamed-{index}")),
            )?;
        }
        require_renamed_local_copy(root.path(), &verified)?;
        fs::write(root.path().join("extra"), b"synthetic extra")?;
        assert!(require_renamed_local_copy(root.path(), &verified).is_err());
        Ok(())
    }

    #[test]
    fn api_label_alone_cannot_upgrade_local_restore_and_expiry_is_exact() -> Result<()> {
        assert!(
            DrillKind::ApiCleanRestore
                .check_inputs(&options(DrillKind::ApiCleanRestore, None, "objects"))
                .is_err()
        );
        assert!(
            DrillKind::ApiCleanRestore
                .check_inputs(&options(
                    DrillKind::ApiCleanRestore,
                    Some("a".repeat(64)),
                    "objects"
                ))
                .is_err()
        );
        assert!(
            DrillKind::LocalDirRestore
                .check_inputs(&options(
                    DrillKind::LocalDirRestore,
                    Some("a".repeat(64)),
                    "fetch/objects"
                ))
                .is_err()
        );
        DrillKind::ApiCleanRestore.check_inputs(&options(
            DrillKind::ApiCleanRestore,
            Some("a".repeat(64)),
            "fetch/objects",
        ))?;
        DrillKind::LocalDirRestore.check_inputs(&options(
            DrillKind::LocalDirRestore,
            None,
            "objects",
        ))?;
        assert_eq!(receipt_expiry(1000)?, 1000 + 90 * 86_400_000);
        assert!(receipt_expiry(u64::MAX).is_err());
        Ok(())
    }
}

/// Wave 1 shadow clean-machine fetch and offline qualification. These are
/// separately assigned P2-08 tasks, not a new public CLI route in M1.
#[allow(
    dead_code,
    reason = "P2-08/P2-11 wire shadow fetch and offline qualification units"
)]
pub(crate) mod shadow {
    use super::*;
    use crate::{
        v2_discover::{CustodyBundle, RecoveryTrust},
        v2_drill_evidence::shadow::{
            Assignment, FetchEvidence, FetchOutcome, ReadCredential, TargetFetch,
            VerifiedAssignment, VerifiedFetch,
        },
        v2_restore::shadow::{fetch_window, restore_window, window_directory},
    };
    use carrack_backup_pack::{
        KeyringExportBundle,
        recovery_v2::{
            canonical_sha256,
            shadow::{
                VerifiedWindow,
                drill::{Disposition, DrillMode as ShadowMode, DrillRequest, GenerationEvidence},
            },
        },
    };
    use std::{
        collections::BTreeSet,
        time::{Duration, Instant},
    };

    #[derive(Clone, Debug, Args)]
    pub(crate) struct ShadowDrillInputs {
        /// Independent trust document digest.
        #[arg(long)]
        pub(crate) trust_sha256: String,
        /// Exact sealed Control-selected assignment digest.
        #[arg(long)]
        pub(crate) assignment_sha256: String,
    }

    fn load_assignment(
        unit: &DrillUnit,
        inputs: &ShadowDrillInputs,
    ) -> Result<(RecoveryTrust, VerifiedAssignment)> {
        let root = Path::new(INPUT_ROOT);
        let trust = RecoveryTrust::load(&root.join("trust.json"), &inputs.trust_sha256)?;
        let assignment: Assignment =
            crate::v2_generation::read_canonical(&root.join("assignment.json"), 8 * MIB)?;
        let custody_path = unit.decrypt(
            &root.join("age"),
            &root.join("custody.age"),
            "shadow-custody.json",
            256 * MIB,
        )?;
        let custody = CustodyBundle::load(&custody_path)?;
        Ok((
            trust.clone(),
            VerifiedAssignment::verify(assignment, &inputs.assignment_sha256, &trust, custody)?,
        ))
    }

    #[derive(Debug, Args)]
    pub(crate) struct ShadowFetchOptions {
        #[command(flatten)]
        pub(crate) inputs: ShadowDrillInputs,
        #[arg(long)]
        pub(crate) transfer_config: Option<PathBuf>,
        #[arg(long, default_value = "default")]
        pub(crate) transfer_profile: String,
    }

    fn readonly_tree(path: &Path) -> Result<()> {
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            if entry.file_type()?.is_dir() {
                readonly_tree(&entry.path())?;
            } else {
                ensure!(
                    entry.file_type()?.is_file(),
                    "invalid shadow fetch output object"
                );
                fs::set_permissions(entry.path(), fs::Permissions::from_mode(0o444))?;
                fs::File::open(entry.path())?.sync_all()?;
            }
        }
        fs::set_permissions(path, fs::Permissions::from_mode(0o555))?;
        fs::File::open(path)?.sync_all()?;
        Ok(())
    }

    /// Separate online phase: no keyring, signer or Control credential
    /// is present. Fetch only the eligible finite target set from exact
    /// immutable Google revisions, never list a latest head for a drill.
    pub(crate) async fn fetch(options: &ShadowFetchOptions) -> Result<String> {
        let unit = DrillUnit::open(DrillMode::ShadowFetch)?;
        if let Some(config) = options.transfer_config.as_deref() {
            ensure!(
                config == Path::new(INPUT_ROOT).join(TRANSFER_CONFIG_NAME),
                "shadow transfer config outside bound input"
            );
        }
        let profile = crate::v2_restore::load_google_transfer_profile(
            options.transfer_config.as_deref(),
            &options.transfer_profile,
            None,
        )?;
        let (trust, assignment) = load_assignment(&unit, &options.inputs)?;
        ensure!(
            assignment.mode() == ShadowMode::ApiCleanRestore,
            "wrong assignment for separate API fetch"
        );
        let credential_bytes = Zeroizing::new(read_bytes(
            &unit.environment.credentials.join(ONLINE_CREDENTIAL),
            64 * 1024,
        )?);
        let started = now_ms()?;
        let credential = ReadCredential::parse(&credential_bytes, &assignment, started)?;
        let remaining = credential
            .expires_at_ms()
            .checked_sub(started.saturating_add(MAX_CLOCK_SKEW_MS))
            .context("shadow fetch consent expires too soon")?;
        let deadline = Instant::now() + Duration::from_millis(remaining);
        let destination = unit.environment.state.join("fetch");
        let pending = stage_directory(&destination)?;
        let objects = pending.path().join("objects");
        fs::create_dir(&objects)?;
        let mut targets = Vec::new();
        for window in assignment.payload_targets() {
            let a = &window.retained().signed.marker.authority;
            let output = window_directory(&objects, window);
            let target = stage_directory(&output)?;
            let outcome = match fetch_window(
                window,
                &trust
                    .history
                    .scope_for(window.retained().signed.marker.authority.activation_seq)?,
                credential.token(),
                target.path(),
                &profile,
                Some(deadline),
            )
            .await
            {
                Ok(revisions) => {
                    sync_tree(target.path())?;
                    publish_directory(&target, &output)?;
                    FetchOutcome::Verified { revisions }
                }
                Err(_) => FetchOutcome::Failed,
            };
            targets.push(TargetFetch {
                reservation_id: a.reservation.reservation_id.clone(),
                proof_id: a.proof_id.clone(),
                generation_seq: a.reservation.generation_seq,
                outcome,
            });
        }
        let completed = now_ms()?.max(started);
        ensure!(
            completed < credential.expires_at_ms(),
            "shadow API fetch exceeded separate consent lifetime"
        );
        let evidence = FetchEvidence {
            schema: "carrack-v2-shadow-api-fetch-evidence/v1".into(),
            drill_id: unit.environment.drill_id.clone(),
            assignment_sha256_hex: assignment.digest().into(),
            anchor_sha256_hex: assignment.batch().anchor.sha256_hex.clone(),
            custody_domain: assignment.pin().domain.clone(),
            consent_id: credential.consent_id().into(),
            consent_expires_at_ms: credential.expires_at_ms(),
            started_at_ms: started,
            completed_at_ms: completed,
            targets,
        };
        let digest = write_canonical(&pending.path().join("fetch-evidence.json"), &evidence)?;
        readonly_tree(pending.path())?;
        publish_directory(&pending, &destination)?;
        Ok(digest)
    }

    #[derive(Clone, Copy, Debug, ValueEnum)]
    pub(crate) enum OfflineKind {
        ApiCleanRestore,
        LocalDirRestore,
    }

    impl OfflineKind {
        fn mode(self) -> ShadowMode {
            match self {
                Self::ApiCleanRestore => ShadowMode::ApiCleanRestore,
                Self::LocalDirRestore => ShadowMode::LocalDirRestore,
            }
        }
        fn isolation(self) -> DrillMode {
            match self {
                Self::ApiCleanRestore => DrillMode::ShadowOfflineApi,
                Self::LocalDirRestore => DrillMode::ShadowOfflineLocal,
            }
        }
    }

    #[derive(Debug, Args)]
    pub(crate) struct ShadowOfflineOptions {
        #[command(flatten)]
        pub(crate) inputs: ShadowDrillInputs,
        #[arg(long, value_enum)]
        pub(crate) mode: OfflineKind,
        #[arg(long)]
        pub(crate) fetch_evidence_sha256: Option<String>,
        #[arg(long)]
        pub(crate) audit_reason: String,
    }

    pub(crate) enum Payloads<'a> {
        Api {
            root: &'a Path,
            fetch: &'a VerifiedFetch,
        },
        Local {
            root: &'a Path,
        },
    }

    impl Payloads<'_> {
        fn root(&self) -> &Path {
            match self {
                Self::Api { root, .. } | Self::Local { root } => root,
            }
        }
        fn fetch_digest(&self) -> Option<&str> {
            match self {
                Self::Api { fetch, .. } => Some(&fetch.digest),
                Self::Local { .. } => None,
            }
        }
        fn allowed(&self, window: &VerifiedWindow) -> bool {
            match self {
                Self::Api { fetch, .. } => fetch.succeeded(window),
                Self::Local { .. } => true,
            }
        }
    }

    fn validate_payload_set(a: &VerifiedAssignment, payloads: &Payloads<'_>) -> Result<()> {
        ensure!(
            matches!(
                (a.mode(), payloads),
                (ShadowMode::ApiCleanRestore, Payloads::Api { .. })
                    | (ShadowMode::LocalDirRestore, Payloads::Local { .. })
            ),
            "shadow drill restore mode and payload evidence differ"
        );
        let allowed: BTreeSet<_> = a
            .payload_targets()
            .filter(|w| payloads.allowed(w))
            .map(|w| window_directory(payloads.root(), w))
            .collect();
        let mut found = BTreeSet::new();
        for entry in fs::read_dir(payloads.root())? {
            let entry = entry?;
            ensure!(
                entry.file_type()?.is_dir()
                    && allowed.contains(&entry.path())
                    && found.insert(entry.path()),
                "shadow drill contains unrelated, excluded or non-regular payload inputs"
            );
        }
        if matches!(payloads, Payloads::Api { .. }) {
            ensure!(
                found == allowed,
                "API bundle missing verified fetch outputs"
            );
        }
        // Missing local targets are recorded as failed, not silently
        // omitted or treated as confirmed loss.
        Ok(())
    }

    fn require_renamed(window: &VerifiedWindow, directory: &Path) -> Result<()> {
        let mut count = 0;
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            ensure!(
                entry.file_type()?.is_file()
                    && entry.file_name().to_str().is_some_and(|name| window
                        .documents()
                        .manifest
                        .entries
                        .iter()
                        .all(|e| name != e.remote_object_name
                            && name != format!("{}.carrenc1", e.cipher_sha256_hex))),
                "local shadow drill must use an independently copied, renamed ciphertext set"
            );
            count += 1;
            ensure!(
                count <= window.documents().manifest.entries.len(),
                "extra local shadow drill objects"
            );
        }
        ensure!(
            count == window.documents().manifest.entries.len(),
            "local shadow drill missing target objects"
        );
        Ok(())
    }

    fn restore_target(
        window: &VerifiedWindow,
        keys: &KeyringExportBundle,
        payloads: &Payloads<'_>,
        output: &Path,
    ) -> Result<VerifiedRestoreResult> {
        ensure!(payloads.allowed(window), "API target fetch failed");
        let ciphertext = window_directory(payloads.root(), window);
        if matches!(payloads, Payloads::Local { .. }) {
            require_renamed(window, &ciphertext)?;
        }
        restore_window(window, keys, &ciphertext, &window_directory(output, window))
    }

    /// Restore only eligible exact payload targets, but emit one evidence
    /// row for every authenticated commit, including superseded windows
    /// and the exact repair successors. Errors for individual
    /// targets become failed dispositions; never fabricate a qualified
    /// result, confirmed-loss exclusion or partial-chain success.
    pub(crate) fn execute_targets(
        a: &VerifiedAssignment,
        keys: &KeyringExportBundle,
        payloads: &Payloads<'_>,
        output: &Path,
    ) -> Result<Vec<GenerationEvidence>> {
        let metadata = a.chain().metadata();
        keys.validate_for_archive(&metadata.scope().archive_id, metadata.verifying_key())?;
        validate_payload_set(a, payloads)?;
        fs::create_dir(output)?;
        let mut evidence = Vec::with_capacity(metadata.windows().len());
        for window in metadata.windows() {
            let auth = &window.retained().signed.marker.authority;
            let (disposition, incident, payload_digest) = if let Some(loss) = a.loss(window) {
                (
                    Disposition::ExcludedConfirmedLoss,
                    Some(loss.incident_id.clone()),
                    Some(canonical_sha256(loss)?),
                )
            } else if a.is_target(window) {
                match restore_target(window, keys, payloads, output) {
                    Ok(result) => (
                        Disposition::Qualified,
                        None,
                        Some(canonical_sha256(&result)?),
                    ),
                    Err(_) => (Disposition::Failed, None, None),
                }
            } else {
                (Disposition::MetadataOnly, None, None)
            };
            let evidence_sha256_hex = canonical_sha256(&(
                "carrack-v2-shadow-drill-window-evidence/v1",
                a.digest(),
                metadata.digest(),
                &window.retained().commitment.marker_sha256_hex,
                window.authority_digest_hex(),
                disposition,
                &incident,
                payload_digest,
                payloads.fetch_digest(),
            ))?;
            evidence.push(GenerationEvidence {
                reservation_id: auth.reservation.reservation_id.clone(),
                generation_seq: auth.reservation.generation_seq,
                proof_id: auth.proof_id.clone(),
                checkpoint_sha256_hex: auth.reserved_checkpoint_sha256.clone(),
                authority_digest_hex: window.authority_digest_hex().into(),
                replica_root_sha256_hex: auth.replica_root_sha256_hex.clone(),
                namespace_root_sha256_hex: auth.namespace_root_sha256.clone(),
                disposition,
                incident_id: incident,
                evidence_sha256_hex,
            });
        }
        sync_tree(output)?;
        Ok(evidence)
    }

    /// Offline mode with independent custody key material. The mount and
    /// network checks precede every secret decrypt/signature operation.
    /// No control bearer, Google refresh token, or remote HEAD is visible.
    pub(crate) fn offline(options: &ShadowOfflineOptions) -> Result<DrillRequest> {
        validate_reason(&options.audit_reason)?;
        let unit = DrillUnit::open(options.mode.isolation())?;
        let (trust, assignment) = load_assignment(&unit, &options.inputs)?;
        ensure!(
            assignment.mode() == options.mode.mode(),
            "offline shadow mode differs from exact assignment"
        );
        let root = Path::new(INPUT_ROOT);
        let verified_fetch = match options.mode {
            OfflineKind::ApiCleanRestore => {
                let pin = options
                    .fetch_evidence_sha256
                    .as_deref()
                    .context("missing independently pinned API fetch handoff")?;
                let bytes = read_bytes(&root.join("fetch/fetch-evidence.json"), 2 * MIB)?;
                Some(VerifiedFetch::parse(
                    &bytes,
                    pin,
                    &assignment,
                    &unit.environment.drill_id,
                    now_ms()?,
                )?)
            }
            OfflineKind::LocalDirRestore => {
                ensure!(
                    options.fetch_evidence_sha256.is_none(),
                    "local shadow mode must not inherit API fetch evidence"
                );
                None
            }
        };
        let keyring = unit.decrypt(
            &root.join("age"),
            &root.join("keyring.age"),
            "shadow-keyring.json",
            2 * MIB,
        )?;
        let keys = trust.read_keyring(&keyring)?;
        let signer = crate::v2_generation::read_signing_key(
            &unit.environment.credentials.join("custody-signing-seed"),
        )?;
        ensure!(
            signer.verifying_key_b64() == assignment.pin().signer,
            "offline signing credential differs from assigned custody domain"
        );
        let local = root.join("objects");
        let api = root.join("fetch/objects");
        let payloads = verified_fetch
            .as_ref()
            .map_or(Payloads::Local { root: &local }, |fetch| Payloads::Api {
                root: &api,
                fetch,
            });
        let result = execute_targets(
            &assignment,
            &keys,
            &payloads,
            &unit.environment.state.join("restored"),
        )?;
        let request =
            assignment.sign_result(result, options.audit_reason.clone(), &signer, now_ms()?)?;
        write_canonical(
            &unit.environment.state.join("shadow-drill-result.json"),
            &request,
        )?;
        fs::File::open(&unit.environment.state)?.sync_all()?;
        Ok(request)
    }
}

#[cfg(test)]
mod shadow_tests {
    use super::shadow::*;
    use crate::{
        v2_discover::{
            shadow_fixture::{NOW, hash},
            tests::{bundle, trust},
        },
        v2_drill_evidence::{
            FetchedRevision,
            shadow::{
                Assignment, BatchSnapshot, ConfirmedLoss, FetchEvidence, FetchOutcome, TargetFetch,
                VerifiedAssignment, VerifiedFetch, qualified_targets,
            },
        },
        v2_restore::shadow_tests::{
            RestoreFixture, cross_activation_history, real_history, repaired_history,
        },
    };
    use anyhow::Result;
    use carrack_backup_pack::recovery_v2::{
        canonical_json_bytes, canonical_sha256,
        shadow::{
            AnchorPin,
            drill::{Disposition, DrillMode, DrillTarget, target_set_digest},
        },
    };
    use std::{fs, path::Path};

    fn batch(f: &RestoreFixture) -> Result<BatchSnapshot> {
        let custody = bundle(&f.f, &f.history);
        let anchor = AnchorPin {
            revision: custody.anchor.anchor.anchor_revision,
            sha256_hex: custody.anchor.digest()?,
        };
        let targets = vec![
            DrillTarget {
                reservation_id: "reservation-2".into(),
                proof_id: "proof-2".into(),
            },
            DrillTarget {
                reservation_id: "reservation-3".into(),
                proof_id: "proof-3".into(),
            },
        ];
        let captured = custody.anchor.anchor.issued_at_ms + 100;
        Ok(BatchSnapshot {
            enrollment_id: f.f.scope.enrollment_id.clone(),
            batch_id: "pressure-batch".into(),
            anchor,
            captured_at_ms: captured,
            sealed_at_ms: captured + 1,
            target_set_sha256_hex: target_set_digest(&targets)?,
            targets,
            exclusions: vec![ConfirmedLoss {
                reservation_id: "reservation-1".into(),
                proof_id: "proof-1".into(),
                incident_id: "exact-incident-k".into(),
                confirmed_at_ms: NOW + 2000,
                resolved_at_ms: None,
                evidence_sha256_hex: hash("confirmed loss K"),
            }],
            api_custody_domain: f.f.custody_pins[0].domain.clone(),
            local_custody_domain: f.f.custody_pins[1].domain.clone(),
        })
    }

    fn assigned(
        f: &RestoreFixture,
        batch: BatchSnapshot,
        mode: DrillMode,
    ) -> Result<VerifiedAssignment> {
        let a = Assignment {
            schema: "carrack-v2-shadow-drill-assignment/v1".into(),
            batch,
            mode,
            receipt_id: match mode {
                DrillMode::ApiCleanRestore => "api-result".into(),
                DrillMode::LocalDirRestore => "local-result".into(),
            },
        };
        let digest = canonical_sha256(&a)?;
        VerifiedAssignment::verify(a, &digest, &trust(&f.f), bundle(&f.f, &f.history))
    }

    fn api_bundle(
        f: &RestoreFixture,
        a: &VerifiedAssignment,
        root: &Path,
    ) -> Result<VerifiedFetch> {
        fs::create_dir(root)?;
        let mut targets = Vec::new();
        for window in a.payload_targets() {
            let auth = &window.retained().signed.marker.authority;
            let output = crate::v2_restore::shadow::window_directory(root, window);
            fs::create_dir(&output)?;
            let input = crate::v2_restore::shadow::window_directory(&f.objects, window);
            for e in &window.documents().manifest.entries {
                fs::copy(
                    input.join(format!("renamed-{}", e.ordinal)),
                    output.join(format!("{}.carrenc1", e.cipher_sha256_hex)),
                )?;
            }
            targets.push(TargetFetch {
                reservation_id: auth.reservation.reservation_id.clone(),
                proof_id: auth.proof_id.clone(),
                generation_seq: auth.reservation.generation_seq,
                outcome: FetchOutcome::Verified {
                    revisions: window
                        .documents()
                        .manifest
                        .entries
                        .iter()
                        .map(FetchedRevision::from)
                        .collect(),
                },
            });
        }
        let start = a.batch().sealed_at_ms + 1;
        let evidence = FetchEvidence {
            schema: "carrack-v2-shadow-api-fetch-evidence/v1".into(),
            drill_id: "synthetic-api-drill".into(),
            assignment_sha256_hex: a.digest().into(),
            anchor_sha256_hex: a.batch().anchor.sha256_hex.clone(),
            custody_domain: a.pin().domain.clone(),
            consent_id: "synthetic-online-consent".into(),
            consent_expires_at_ms: start + 60_000,
            started_at_ms: start,
            completed_at_ms: start + 10,
            targets,
        };
        VerifiedFetch::parse(
            &canonical_json_bytes(&evidence)?,
            &canonical_sha256(&evidence)?,
            a,
            "synthetic-api-drill",
            start + 11,
        )
    }

    #[test]
    fn both_drill_modes_qualify_windows_across_layout_and_encoder_changes() -> Result<()> {
        let root = tempfile::tempdir()?;
        let f = cross_activation_history(root.path())?;
        let mut b = batch(&f)?;
        b.targets = f
            .history
            .iter()
            .map(|link| {
                let a = &link.signed.marker.authority;
                DrillTarget {
                    reservation_id: a.reservation.reservation_id.clone(),
                    proof_id: a.proof_id.clone(),
                }
            })
            .collect();
        b.exclusions.clear();
        b.target_set_sha256_hex = target_set_digest(&b.targets)?;
        let api = assigned(&f, b.clone(), DrillMode::ApiCleanRestore)?;
        let local = assigned(&f, b.clone(), DrillMode::LocalDirRestore)?;
        let api_root = root.path().join("api-objects");
        let fetch = api_bundle(&f, &api, &api_root)?;
        let api_rows = execute_targets(
            &api,
            &f.f.keys,
            &Payloads::Api {
                root: &api_root,
                fetch: &fetch,
            },
            &root.path().join("api-restore"),
        )?;
        let local_rows = execute_targets(
            &local,
            &f.f.keys,
            &Payloads::Local { root: &f.objects },
            &root.path().join("local-restore"),
        )?;
        for rows in [&api_rows, &local_rows] {
            assert_eq!(rows.len(), 2);
            assert!(
                rows.iter()
                    .all(|row| row.disposition == Disposition::Qualified)
            );
        }
        let now = b.sealed_at_ms + 100;
        let api_result = api.sign_result(
            api_rows,
            "Historical layouts API qualification".into(),
            &f.f.custodians[0],
            now,
        )?;
        let local_result = local.sign_result(
            local_rows,
            "Historical layouts local qualification".into(),
            &f.f.custodians[1],
            now,
        )?;
        assert_eq!(
            qualified_targets((&api, &api_result), (&local, &local_result), now)?,
            b.targets
        );
        Ok(())
    }

    #[test]
    fn both_drill_modes_qualify_repair_without_qualifying_the_lost_generation() -> Result<()> {
        let root = tempfile::tempdir()?;
        let f = repaired_history(root.path())?;
        fs::remove_dir_all(f.objects.join("window-00000000000000000001"))?;
        fs::remove_dir_all(f.objects.join("window-00000000000000000002"))?;
        let mut b = batch(&f)?;
        b.targets[0] = DrillTarget {
            reservation_id: "reservation-1".into(),
            proof_id: "proof-1".into(),
        };
        b.target_set_sha256_hex = target_set_digest(&b.targets)?;
        let mut invalid = b.clone();
        invalid.exclusions[0].incident_id = "unrelated-incident".into();
        assert!(assigned(&f, invalid, DrillMode::ApiCleanRestore).is_err());
        let mut stale = b.clone();
        stale.exclusions.clear();
        assert!(assigned(&f, stale, DrillMode::LocalDirRestore).is_err());

        let api = assigned(&f, b.clone(), DrillMode::ApiCleanRestore)?;
        let local = assigned(&f, b.clone(), DrillMode::LocalDirRestore)?;
        let api_root = root.path().join("api-objects");
        let fetch = api_bundle(&f, &api, &api_root)?;
        let api_rows = execute_targets(
            &api,
            &f.f.keys,
            &Payloads::Api {
                root: &api_root,
                fetch: &fetch,
            },
            &root.path().join("api-restore"),
        )?;
        let local_rows = execute_targets(
            &local,
            &f.f.keys,
            &Payloads::Local { root: &f.objects },
            &root.path().join("local-restore"),
        )?;
        for rows in [&api_rows, &local_rows] {
            assert_eq!(rows.len(), 3);
            assert_eq!(rows[0].disposition, Disposition::ExcludedConfirmedLoss);
            assert_eq!(rows[0].incident_id.as_deref(), Some("exact-incident-k"));
            assert_eq!(rows[1].disposition, Disposition::MetadataOnly);
            assert_eq!(rows[2].disposition, Disposition::Qualified);
            assert_eq!(rows[2].proof_id, "proof-3");
        }
        let now = b.sealed_at_ms + 100;
        let api_result = api.sign_result(
            api_rows,
            "Synthetic repaired API drill".into(),
            &f.f.custodians[0],
            now,
        )?;
        let local_result = local.sign_result(
            local_rows,
            "Synthetic repaired local drill".into(),
            &f.f.custodians[1],
            now,
        )?;
        assert_eq!(
            qualified_targets((&api, &api_result), (&local, &local_result), now)?,
            b.targets[1..]
        );
        Ok(())
    }

    #[test]
    fn pressure_loss_window_does_not_prevent_both_mode_healthy_target_qualification() -> Result<()>
    {
        // K is confirmed lost with newer healthy unqualified windows at
        // the modeled shared ordinary cap. Payloads for K do not exist.
        // Both clean modes must verify its signed metadata, not its data.
        let root = tempfile::tempdir()?;
        let f = real_history(root.path(), 3)?;
        fs::remove_dir_all(f.objects.join("window-00000000000000000001"))?;
        let b = batch(&f)?;
        let api = assigned(&f, b.clone(), DrillMode::ApiCleanRestore)?;
        let local = assigned(&f, b.clone(), DrillMode::LocalDirRestore)?;
        let api_root = root.path().join("api-objects");
        let fetch = api_bundle(&f, &api, &api_root)?;
        let api_rows = execute_targets(
            &api,
            &f.f.keys,
            &Payloads::Api {
                root: &api_root,
                fetch: &fetch,
            },
            &root.path().join("api-restore"),
        )?;
        let local_rows = execute_targets(
            &local,
            &f.f.keys,
            &Payloads::Local { root: &f.objects },
            &root.path().join("local-restore"),
        )?;
        for rows in [&api_rows, &local_rows] {
            assert_eq!(rows.len(), 3);
            assert_eq!(rows[0].disposition, Disposition::ExcludedConfirmedLoss);
            assert_eq!(rows[0].incident_id.as_deref(), Some("exact-incident-k"));
            assert_eq!(rows[1].disposition, Disposition::Qualified);
            assert_eq!(rows[2].disposition, Disposition::Qualified);
        }
        let now = b.sealed_at_ms + 100;
        let api_result = api.sign_result(
            api_rows,
            "Synthetic clean API qualification".into(),
            &f.f.custodians[0],
            now,
        )?;
        let local_result = local.sign_result(
            local_rows,
            "Synthetic local qualification".into(),
            &f.f.custodians[1],
            now,
        )?;
        assert_eq!(
            qualified_targets((&api, &api_result), (&local, &local_result), now)?,
            b.targets
        );

        // A different failed target never becomes a confirmed loss.
        fs::remove_dir_all(f.objects.join("window-00000000000000000003"))?;
        let failed = execute_targets(
            &local,
            &f.f.keys,
            &Payloads::Local { root: &f.objects },
            &root.path().join("partial-restore"),
        )?;
        assert_eq!(failed[1].disposition, Disposition::Qualified);
        assert_eq!(failed[2].disposition, Disposition::Failed);
        assert_eq!(failed[2].incident_id, None);
        let partial = local.sign_result(
            failed,
            "Synthetic independent partial result".into(),
            &f.f.custodians[1],
            now,
        )?;
        assert_eq!(
            qualified_targets((&api, &api_result), (&local, &partial), now)?,
            b.targets[..1]
        );
        assert!(
            local
                .sign_result(
                    local_result.generations,
                    "Wrong offline domain".into(),
                    &f.f.custodians[0],
                    now
                )
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn exact_frozen_snapshot_rejects_wrong_domains_loss_exclusions_and_missing_metadata()
    -> Result<()> {
        let root = tempfile::tempdir()?;
        // No need for payloads in rejected metadata/assignment tests.
        let f = real_history(root.path(), 3)?;
        let good = batch(&f)?;
        let mut bad = good.clone();
        bad.local_custody_domain = bad.api_custody_domain.clone();
        assert!(assigned(&f, bad, DrillMode::ApiCleanRestore).is_err());
        let mut bad = good.clone();
        bad.exclusions[0].proof_id = "wrong-proof".into();
        assert!(assigned(&f, bad, DrillMode::LocalDirRestore).is_err());
        let mut bad = good.clone();
        bad.exclusions[0].resolved_at_ms = Some(bad.captured_at_ms - 1);
        assert!(assigned(&f, bad, DrillMode::LocalDirRestore).is_err());

        let mut only_second = good.clone();
        only_second.targets.truncate(1);
        only_second.target_set_sha256_hex = target_set_digest(&only_second.targets)?;
        let one = assigned(&f, only_second, DrillMode::LocalDirRestore)?;
        fs::remove_dir_all(f.objects.join("window-00000000000000000001"))?;
        fs::remove_dir_all(f.objects.join("window-00000000000000000003"))?;
        let rows = execute_targets(
            &one,
            &f.f.keys,
            &Payloads::Local { root: &f.objects },
            &root.path().join("only-target"),
        )?;
        assert_eq!(rows[0].disposition, Disposition::ExcludedConfirmedLoss);
        assert_eq!(rows[1].disposition, Disposition::Qualified);
        assert_eq!(rows[2].disposition, Disposition::MetadataOnly);
        assert_eq!(rows[2].incident_id, None);

        let assignment = Assignment {
            schema: "carrack-v2-shadow-drill-assignment/v1".into(),
            batch: good,
            mode: DrillMode::LocalDirRestore,
            receipt_id: "missing-link".into(),
        };
        let digest = canonical_sha256(&assignment)?;
        let mut custody = bundle(&f.f, &f.history);
        custody.retained.remove(0);
        assert!(VerifiedAssignment::verify(assignment, &digest, &trust(&f.f), custody).is_err());
        Ok(())
    }
}
