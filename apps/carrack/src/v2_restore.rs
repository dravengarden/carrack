//! Independent V2 generation recovery from pinned D1 authority and ciphertexts.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Read, Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Instant;

use anyhow::{Context as _, Result, ensure};
use carrack_backup_contract::ai_tuning::jsonc::MAX_TUNING_SCOPE_JSON_BYTES;
use carrack_backup_contract::ai_tuning::transfer::{
    ResolvedDownloadTransferProfile, TransferCaseClass, resolve_download_profile,
};
use carrack_backup_pack::{
    FrozenPackManifest, FrozenPackMember, KeyringExportBundle, PackMemberExtractor, RecoveredPack,
    VerifiedSourceSeal, logical_pack_path_digest, recover_pack,
    recovery_v2::{
        DataObjectPlan, MAX_RECOVERY_INVENTORY_CHUNK_BYTES, ObjectPlanEntry, ObjectRole,
        ReplicaManifest, ReplicaManifestEntry, RestoreAuthority, SignedPreparedCheckpoint,
        VerifiedRestoreAuthority,
    },
};
use clap::Args;
use reqwest::header::HeaderValue;
use rustix::fs::CWD;
use serde::Serialize;
use serde_json::json;
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::v2_drill_evidence::FetchedRevision;
use crate::v2_generation::{
    CHECKPOINT, DATA_PLAN, INVENTORY, InventoryCursor, NATIVE_EVIDENCE, SOURCE_MANIFEST,
    file_sha256, load_generation_inventory, load_native_evidence, read_bytes, read_canonical,
};
use crate::v2_pack::{
    MIB, decrypt_car_pack, open_regular, portable_path, publish_directory, stage_directory,
    sync_tree,
};
use crate::v2_transfer_engine::{
    TransferOutcome, TransferTelemetry, execute_google_download, mark_telemetry_failed,
};

const MAX_AUTHORITY_BYTES: u64 = 64 * MIB;
const GOOGLE_FILES_ENDPOINT: &str = "https://www.googleapis.com/drive/v3/files/";
const MAX_GDRIVE_FETCH_CONCURRENCY: u16 = 8;

#[derive(Debug, Args)]
pub(super) struct RestoreOptions {
    /// Exact canonical exported D1 restore authority.
    #[arg(long)]
    pub(super) authority: PathBuf,
    /// Independent pinned authority digest.
    #[arg(long)]
    pub(super) authority_sha256: String,
    /// Canonical escrowed keyring export, decrypted inside the offline unit.
    #[arg(long)]
    pub(super) keyring_file: PathBuf,
    /// Independent canonical keyring export digest.
    #[arg(long)]
    pub(super) keyring_sha256: String,
    /// Directory containing exactly the pinned ciphertext objects, under any filenames.
    #[arg(long)]
    pub(super) ciphertext_dir: PathBuf,
    /// New atomically published original file tree.
    #[arg(long)]
    pub(super) output: PathBuf,
    /// Require the offline drill's home and network isolation self-check.
    #[arg(long)]
    pub(super) drill_self_check: bool,
}

pub(super) fn load_authority(path: &Path, sha256: &str) -> Result<VerifiedRestoreAuthority> {
    Ok(RestoreAuthority::parse_and_verify(
        &read_bytes(path, MAX_AUTHORITY_BYTES)?,
        sha256,
    )?)
}

pub(super) fn check_offline_isolation() -> Result<()> {
    crate::v2_drill_isolation::check_offline()
}

fn read_keyring(
    options: &RestoreOptions,
    authority: &VerifiedRestoreAuthority,
) -> Result<KeyringExportBundle> {
    let mut secret = Zeroizing::new(Vec::new());
    open_regular(CWD, &options.keyring_file)?
        .take(2 * MIB + 1)
        .read_to_end(&mut secret)?;
    ensure!(
        secret.len() as u64 <= 2 * MIB,
        "offline keyring exceeds its byte ceiling"
    );
    let verified = KeyringExportBundle::parse_and_verify_for_archive(
        &secret,
        &authority.authority.generation.archive_id,
        &authority.authority.ed25519_verify_public_key_b64,
    )
    .map_err(|_| anyhow::anyhow!("offline keyring failed canonical archive verification"))?;
    ensure!(
        verified.export_bundle_sha256 == options.keyring_sha256
            && verified.key_id_set_digest == authority.authority.key_id_set_digest,
        "offline keyring digest or key set mismatch"
    );
    Ok(verified.bundle)
}

fn scan_exact_ciphertexts(
    directory: &Path,
    manifest: &ReplicaManifest,
) -> Result<HashMap<String, PathBuf>> {
    let expected: HashMap<_, _> = manifest
        .entries
        .iter()
        .map(|entry| (entry.cipher_sha256_hex.as_str(), entry.encoded_bytes))
        .collect();
    let mut found = HashMap::new();
    let expected_sizes: std::collections::HashSet<_> = expected.values().copied().collect();
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_file()
                && found.len() < expected.len()
                && expected_sizes.contains(&entry.metadata()?.len()),
            "ciphertext set contains an extra, wrong-sized, or non-regular object"
        );
        let path = entry.path();
        let digest = file_sha256(&path)?;
        let expected_len = expected
            .get(digest.as_str())
            .context("unexpected ciphertext object")?;
        ensure!(
            open_regular(CWD, &path)?.metadata()?.len() == *expected_len
                && found.insert(digest, path).is_none(),
            "duplicate or wrong-sized ciphertext object"
        );
    }
    ensure!(
        found.len() == expected.len(),
        "ciphertext set is missing a required object"
    );
    Ok(found)
}

fn open_verified_plaintext(
    entry: &ReplicaManifestEntry,
    path: &Path,
    keyring: &KeyringExportBundle,
    scratch: &Path,
) -> Result<(File, FrozenPackManifest, RecoveredPack)> {
    let mut pack = decrypt_car_pack(
        open_regular(CWD, path)?,
        keyring,
        &entry.plaintext_sha256_hex,
        entry.plaintext_bytes,
        Some((&entry.key_id, &entry.cipher_sha256_hex)),
        scratch,
    )?;
    let seal = VerifiedSourceSeal::from_reader(&mut pack, "offline-generation-restore")?;
    ensure!(
        seal.plaintext_sha256_hex() == entry.plaintext_sha256_hex
            && seal.plaintext_total_bytes() == entry.plaintext_bytes
            && seal.frame_manifest_digest_hex() == entry.frame_manifest_digest_hex,
        "restored plaintext pack or frame commitment mismatch"
    );
    pack.rewind()?;
    let mut header = [0; 32];
    pack.read_exact(&mut header)?;
    ensure!(
        carrack_backup_pack::decode_pack_header(&header)? == entry.wire_version,
        "restored pack version mismatch"
    );
    let recovered = recover_pack(&mut pack)?;
    let manifest = FrozenPackManifest {
        wire_version: Some(entry.wire_version),
        expected_pack_bytes: entry.plaintext_bytes,
        expected_pack_sha256: entry.plaintext_sha256_hex.clone(),
        members: recovered
            .footer
            .members
            .iter()
            .map(|member| FrozenPackMember {
                logical_member_id: member.logical_member_id.clone(),
                logical_path_digest: member.logical_path_digest.clone(),
                length: member.length,
                sha256: member.sha256.clone(),
                encoding: member.encoding.clone(),
            })
            .collect(),
    };
    Ok((pack, manifest, recovered))
}

struct ChunkProgress {
    next: u64,
    last_length: u64,
}

struct RecoveryDocuments<'a> {
    root: &'a Path,
    single: BTreeMap<String, bool>,
    chunks: BTreeMap<&'static str, ChunkProgress>,
}

impl<'a> RecoveryDocuments<'a> {
    fn new(root: &'a Path) -> Self {
        Self {
            root,
            single: BTreeMap::new(),
            chunks: BTreeMap::new(),
        }
    }

    fn destination(&mut self, id: &str, bytes: u64, ordinal: &str) -> Result<File> {
        ensure!(
            bytes > 0 && bytes <= MAX_RECOVERY_INVENTORY_CHUNK_BYTES,
            "invalid recovery document chunk size"
        );
        if let Some(name) = match id {
            "checkpoint" => Some(CHECKPOINT),
            "data-plan" => Some(DATA_PLAN),
            _ => None,
        } {
            ensure!(
                ordinal == "R0" && self.single.insert(id.to_owned(), true).is_none(),
                "duplicate or non-primary recovery authority member"
            );
            return Ok(File::create_new(self.root.join(name))?);
        }
        let (label, name, suffix) = [
            ("inventory", INVENTORY),
            ("source-manifest", SOURCE_MANIFEST),
            ("native-verification", NATIVE_EVIDENCE),
        ]
        .into_iter()
        .find_map(|(label, name)| {
            id.strip_prefix(label)
                .and_then(|suffix| suffix.strip_prefix('-'))
                .map(|suffix| (label, name, suffix))
        })
        .context("unknown recovery metadata member")?;
        let index = suffix.parse::<u64>()?;
        ensure!(
            suffix == format!("{index:08}"),
            "noncanonical recovery chunk index"
        );
        let progress = self.chunks.entry(label).or_insert(ChunkProgress {
            next: 0,
            last_length: 0,
        });
        ensure!(
            index == progress.next
                && (index == 0 || progress.last_length == MAX_RECOVERY_INVENTORY_CHUNK_BYTES),
            "recovery metadata chunks overlap, skip or follow a short tail"
        );
        progress.next += 1;
        progress.last_length = bytes;
        let destination = self.root.join(name);
        if index == 0 {
            Ok(File::create_new(destination)?)
        } else {
            Ok(OpenOptions::new().append(true).open(destination)?)
        }
    }

    fn finish(&self) -> Result<()> {
        ensure!(
            self.single.len() == 2 && self.chunks.len() == 3,
            "recovery packs omit required checkpoint, plan, inventory, source or evidence documents"
        );
        Ok(())
    }
}

fn recover_documents(
    root: &Path,
    replica: &ReplicaManifest,
    objects: &HashMap<String, PathBuf>,
    keyring: &KeyringExportBundle,
) -> Result<()> {
    let mut documents = RecoveryDocuments::new(root);
    for entry in replica
        .entries
        .iter()
        .filter(|entry| entry.role == ObjectRole::Recovery)
    {
        let (mut pack, manifest, recovered) =
            open_verified_plaintext(entry, &objects[&entry.cipher_sha256_hex], keyring, root)?;
        let mut extractor = PackMemberExtractor::new(&mut pack, &recovered)?;
        for (index, member) in manifest.members.iter().enumerate() {
            ensure!(
                member.logical_path_digest
                    == logical_pack_path_digest(&format!("recovery/{}", member.logical_member_id))?,
                "recovery metadata path identity mismatch"
            );
            let mut output =
                documents.destination(&member.logical_member_id, member.length, &entry.ordinal)?;
            extractor.extract(index, &mut output)?;
            output.sync_all()?;
        }
    }
    documents.finish()
}

fn verify_documents(
    root: &Path,
    replica: &ReplicaManifest,
    verify_checkpoint: impl FnOnce(&SignedPreparedCheckpoint) -> Result<()>,
) -> Result<(SignedPreparedCheckpoint, DataObjectPlan)> {
    let checkpoint: SignedPreparedCheckpoint = read_canonical(&root.join(CHECKPOINT), MIB)?;
    verify_checkpoint(&checkpoint)?;
    let plan: DataObjectPlan =
        read_canonical(&root.join(DATA_PLAN), MAX_RECOVERY_INVENTORY_CHUNK_BYTES)?;
    ensure!(
        file_sha256(&root.join(SOURCE_MANIFEST))? == checkpoint.checkpoint.logical_membership_root
            && file_sha256(&root.join(INVENTORY))? == checkpoint.checkpoint.namespace_root
            && plan.physical_plan_root()? == checkpoint.checkpoint.physical_plan_root,
        "recovered checkpoint roots differ from documents"
    );
    replica.verify_data_plan(&plan)?;
    Ok((checkpoint, plan))
}

fn restore_data(
    root: &Path,
    output: &Path,
    replica: &ReplicaManifest,
    objects: &HashMap<String, PathBuf>,
    keyring: &KeyringExportBundle,
    plan: &DataObjectPlan,
    inventory: &[carrack_backup_pack::recovery_v2::GenerationInventoryRecord],
) -> Result<(usize, u64)> {
    let evidence = load_native_evidence(root)?;
    ensure!(
        evidence.len() == plan.entries.len(),
        "recovery native evidence count differs from data plan"
    );
    let mut cursor = InventoryCursor::new(inventory);
    let mut logical_bytes = 0_u64;
    for ((entry, planned), native) in replica
        .entries
        .iter()
        .filter(|entry| entry.role == ObjectRole::Data)
        .zip(&plan.entries)
        .zip(&evidence)
    {
        let (mut pack, manifest, recovered) =
            open_verified_plaintext(entry, &objects[&entry.cipher_sha256_hex], keyring, root)?;
        let object = ObjectPlanEntry::Data(planned.clone());
        object.verify_manifest(&manifest)?;
        native.verify(&object, &manifest)?;
        ensure!(
            recovered.footer_sha256 == native.footer_sha256_hex
                && cursor.member_ordinal == planned.member_range.first_member_ordinal,
            "data pack footer or member-range binding mismatch"
        );
        let mut extractor = PackMemberExtractor::new(&mut pack, &recovered)?;
        for (index, member) in manifest.members.iter().enumerate() {
            let file = cursor.current()?;
            let path = output.join(portable_path(&file.path)?);
            let extent_index = cursor.extent_index;
            let mut destination = if extent_index == 0 {
                fs::create_dir_all(path.parent().context("restore parent")?)?;
                File::create_new(&path)?
            } else {
                let target = OpenOptions::new().append(true).open(&path)?;
                ensure!(
                    target.metadata()?.len() == file.extents[extent_index].offset,
                    "restored extent offset mismatch"
                );
                target
            };
            cursor.consume(member)?;
            let mut writer = BufWriter::new(&mut destination);
            extractor.extract(index, &mut writer)?;
            writer.flush()?;
            drop(writer);
            destination.sync_all()?;
            logical_bytes = logical_bytes
                .checked_add(member.length)
                .context("restored byte count overflow")?;
        }
    }
    cursor.finish()?;
    verify_output(output, inventory)?;
    Ok((inventory.len(), logical_bytes))
}

fn verify_output(
    output: &Path,
    inventory: &[carrack_backup_pack::recovery_v2::GenerationInventoryRecord],
) -> Result<()> {
    let mut expected: BTreeMap<_, _> = inventory
        .iter()
        .map(|file| {
            (
                file.path.as_str(),
                (file.total_length, file.whole_file_sha256.as_str()),
            )
        })
        .collect();
    verify_tree(output, output, &mut expected)?;
    ensure!(expected.is_empty(), "restored tree omits frozen files");
    Ok(())
}

fn verify_tree(
    root: &Path,
    directory: &Path,
    expected: &mut BTreeMap<&str, (u64, &str)>,
) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        if entry.file_type()?.is_dir() {
            verify_tree(root, &entry.path(), expected)?;
        } else {
            ensure!(
                entry.file_type()?.is_file(),
                "unexpected non-regular restored member"
            );
            let path = entry.path();
            let relative = path
                .strip_prefix(root)?
                .to_str()
                .context("non-UTF-8 restored path")?;
            let (length, digest) = expected
                .remove(relative)
                .context("unexpected or duplicate restored path")?;
            ensure!(
                open_regular(CWD, &path)?.metadata()?.len() == length
                    && file_sha256(&path)? == digest,
                "whole-file restored length or digest differs from frozen membership"
            );
        }
    }
    Ok(())
}

#[derive(Debug, Serialize)]
pub(super) struct VerifiedRestoreResult {
    pub(super) authority_sha256: String,
    pub(super) proof_id: String,
    pub(super) replica_root_sha256: String,
    pub(super) logical_membership_root_sha256: String,
    pub(super) files: usize,
    pub(super) logical_bytes: u64,
}

pub(super) fn restore(options: &RestoreOptions) -> Result<VerifiedRestoreResult> {
    if options.drill_self_check {
        check_offline_isolation()?;
    }
    let authority = load_authority(&options.authority, &options.authority_sha256)?;
    let keyring = read_keyring(options, &authority)?;
    let objects = scan_exact_ciphertexts(&options.ciphertext_dir, &authority.replica_manifest)?;
    let pending = stage_directory(&options.output)?;
    let scratch = tempfile::tempdir_in(pending.path().parent().context("restore scratch parent")?)?;
    recover_documents(
        scratch.path(),
        &authority.replica_manifest,
        &objects,
        &keyring,
    )?;
    let (_, plan) = verify_documents(scratch.path(), &authority.replica_manifest, |cp| {
        Ok(authority.verify_checkpoint(cp)?)
    })?;
    let inventory = load_generation_inventory(
        scratch.path(),
        &authority.authority.generation.dataset_id,
        None,
    )?;
    let (files, logical_bytes) = restore_data(
        scratch.path(),
        pending.path(),
        &authority.replica_manifest,
        &objects,
        &keyring,
        &plan,
        &inventory,
    )?;
    sync_tree(pending.path())?;
    publish_directory(&pending, &options.output)?;
    let result = VerifiedRestoreResult {
        authority_sha256: authority.authority_sha256,
        proof_id: authority.authority.proof.proof_id,
        replica_root_sha256: authority.authority.proof.replica_root_sha256,
        logical_membership_root_sha256: authority
            .authority
            .generation
            .logical_membership_root_sha256,
        files,
        logical_bytes,
    };
    println!(
        "{}",
        json!({
            "status":"verified","authority_sha256":result.authority_sha256,
            "proof_id":result.proof_id,"replica_root_sha256":result.replica_root_sha256,
            "files":result.files,"logical_bytes":result.logical_bytes,
            "offline_self_check":options.drill_self_check,
        })
    );
    Ok(result)
}

fn parse_fetch_concurrency(raw: &str) -> std::result::Result<u16, String> {
    let value: u16 = raw
        .parse()
        .map_err(|_| format!("invalid fetch concurrency '{raw}'"))?;
    if (1..=MAX_GDRIVE_FETCH_CONCURRENCY).contains(&value) {
        Ok(value)
    } else {
        Err(format!(
            "fetch concurrency must be between 1 and {MAX_GDRIVE_FETCH_CONCURRENCY}"
        ))
    }
}

#[derive(Debug, Args)]
pub(super) struct FetchOptions {
    /// Exact canonical independently escrowed authority.
    #[arg(long)]
    pub(super) authority: PathBuf,
    /// Independent authority SHA-256.
    #[arg(long)]
    pub(super) authority_sha256: String,
    /// New private directory receiving digest-named CARRENC1 objects.
    #[arg(long)]
    pub(super) output: PathBuf,
    /// Optional explicit per-run override for Google Drive concurrency (1..=8; intentional
    /// safety tightening matching the empirically verified Google Drive 1..=8 envelope.
    /// `1` runs strictly serial HTTP execution while retaining range continuation bounds).
    #[arg(long, value_parser = parse_fetch_concurrency)]
    pub(super) concurrency: Option<u16>,
    /// Optional local `carrack-transfer-profile/v1` JSONC config validated fail-closed before I/O.
    #[arg(long)]
    pub(super) transfer_config: Option<PathBuf>,
    /// Named profile to select from compiled-in presets or `--transfer-config`.
    #[arg(long, default_value = "default")]
    pub(super) transfer_profile: String,
    /// Optional path (strictly outside `--output`) receiving `carrack-transfer-telemetry/v1` JSON.
    #[arg(long)]
    pub(super) telemetry_out: Option<PathBuf>,
}

fn read_bounded_transfer_config(path: &Path) -> Result<String> {
    let file = File::open(path)
        .with_context(|| format!("failed to open transfer config {}", path.display()))?;
    let cap = MAX_TUNING_SCOPE_JSON_BYTES.saturating_add(1);
    let mut buf = Vec::with_capacity(cap.min(4096));
    file.take(cap as u64)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed to read transfer config {}", path.display()))?;
    ensure!(
        buf.len() <= MAX_TUNING_SCOPE_JSON_BYTES,
        "transfer config {} exceeds maximum size of {} bytes",
        path.display(),
        MAX_TUNING_SCOPE_JSON_BYTES
    );
    String::from_utf8(buf)
        .with_context(|| format!("transfer config {} is not valid UTF-8", path.display()))
}

pub(super) fn load_google_transfer_profile(
    config_path: Option<&Path>,
    profile_name: &str,
    cli_concurrency: Option<u16>,
) -> Result<ResolvedDownloadTransferProfile> {
    let raw = match config_path {
        Some(path) => Some(read_bounded_transfer_config(path)?),
        None => None,
    };
    resolve_download_profile(
        TransferCaseClass::GdriveDirectDownload,
        raw.as_deref(),
        profile_name,
        cli_concurrency,
    )
    .map_err(|report| {
        let detail = report.issues.first().map_or_else(
            || "invalid transfer profile".to_owned(),
            |i| format!("{}.{}: {}", i.scope, i.field_path, i.fix_hint),
        );
        anyhow::anyhow!(
            "transfer profile validation failed ({} issue(s)): {detail}",
            report.issues.len()
        )
    })
}

pub(super) fn write_telemetry_file(path: &Path, telemetry: &TransferTelemetry) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let bytes = serde_json::to_vec_pretty(telemetry)?;
    let mut tmp = NamedTempFile::new_in(parent)?;
    tmp.as_file_mut().write_all(&bytes)?;
    tmp.as_file_mut().write_all(b"\n")?;
    tmp.as_file().sync_all()?;
    tmp.persist_noclobber(path)
        .map_err(|err| anyhow::Error::from(err.error))
        .context("publish transfer telemetry file")?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

fn resolve_nonexistent_path(path: &Path) -> Result<PathBuf> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                normalized.pop();
            }
            other => normalized.push(other.as_os_str()),
        }
    }
    let mut tail = Vec::new();
    let mut cursor = normalized.as_path();
    while !cursor.exists() {
        if let Some(name) = cursor.file_name() {
            tail.push(name.to_os_string());
        }
        match cursor.parent() {
            Some(parent) if parent != cursor => cursor = parent,
            _ => break,
        }
    }
    let mut resolved = if cursor.exists() {
        fs::canonicalize(cursor)?
    } else {
        normalized
    };
    for name in tail.into_iter().rev() {
        resolved.push(name);
    }
    Ok(resolved)
}

fn ensure_telemetry_outside_output(telemetry_out: &Path, output: &Path) -> Result<()> {
    ensure!(
        fs::symlink_metadata(telemetry_out).is_err(),
        "--telemetry-out already exists: {}",
        telemetry_out.display()
    );
    let tel_parent = telemetry_out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure!(
        tel_parent.is_dir(),
        "--telemetry-out parent directory does not exist: {}",
        tel_parent.display()
    );
    let abs_out = resolve_nonexistent_path(output)?;
    let abs_tel = resolve_nonexistent_path(telemetry_out)?;
    ensure!(
        !abs_tel.starts_with(&abs_out),
        "--telemetry-out must be strictly outside --output"
    );
    Ok(())
}

pub(super) fn emit_telemetry_summary(telemetry: &TransferTelemetry) {
    eprintln!(
        "{}",
        json!({
            "event": "carrack_transfer_summary",
            "schema": telemetry.schema,
            "authority_source": telemetry.authority_source,
            "case_class": telemetry.case_class,
            "profile_name": telemetry.profile_name,
            "config_digest_hex": telemetry.config_digest_hex,
            "route_context_hint": telemetry.route_context_hint,
            "outcome": telemetry.outcome,
            "exact_verified": telemetry.exact_verified,
            "verified_bytes": telemetry.verified_bytes,
            "elapsed_ms": telemetry.elapsed_ms,
            "verified_goodput_mib_per_sec": telemetry.verified_goodput_mib_per_sec,
            "waste_amplification_ratio": telemetry.waste_amplification_ratio,
            "ranges_completed": telemetry.ranges.completed,
            "ranges_planned": telemetry.ranges.planned,
            "range_p95_ms": telemetry.ranges.duration_ms_p95,
            "http_requests_total": telemetry.retries.http_requests_total,
            "continuations": telemetry.retries.continuations,
            "slow_stream_evicted": telemetry.retries.slow_stream_evicted,
        })
    );
}

pub(super) async fn fetch(options: &FetchOptions) -> Result<()> {
    let token = crate::v2_operator::credential("CARRACK_GOOGLE_RESTORE_ACCESS_TOKEN")?;
    fetch_with_token(options, &token).await
}

pub(super) async fn fetch_with_token(options: &FetchOptions, token: &str) -> Result<()> {
    if let Some(tel_path) = options.telemetry_out.as_deref() {
        ensure_telemetry_outside_output(tel_path, &options.output)?;
    }
    let resolved = load_google_transfer_profile(
        options.transfer_config.as_deref(),
        &options.transfer_profile,
        options.concurrency,
    )?;
    let authority = load_authority(&options.authority, &options.authority_sha256)?;
    ensure!(!token.is_empty(), "missing online-consent access token");
    let pending = stage_directory(&options.output)?;
    let (res, mut telemetry) =
        fetch_verified_revisions_with_profile(&authority, token, pending.path(), &resolved, None)
            .await;
    let publish_res: Result<()> = match res {
        Ok(_) => (|| {
            sync_tree(pending.path())?;
            publish_directory(&pending, &options.output)?;
            Ok(())
        })(),
        Err(err) => Err(err),
    };
    if publish_res.is_err() && telemetry.exact_verified {
        mark_telemetry_failed(&mut telemetry, TransferOutcome::FatalError);
    }
    emit_telemetry_summary(&telemetry);
    if let Some(tel_path) = options.telemetry_out.as_deref() {
        write_telemetry_file(tel_path, &telemetry)?;
    }
    publish_res?;
    println!(
        "{}",
        json!({
            "authority_sha256": authority.authority_sha256,
            "objects": authority.replica_manifest.entries.len(),
            "profile_name": resolved.profile_name,
            "config_digest_hex": resolved.config_digest_hex,
        })
    );
    Ok(())
}

/// Return the exact observed revision set only after every authenticated
/// Google body was verified within the caller's deadline. All in-flight
/// downloads and file cleanups are joined before returning, even on failure
/// or timeout.
pub(super) async fn fetch_verified_revisions_with_profile(
    authority: &VerifiedRestoreAuthority,
    token: &str,
    destination: &Path,
    resolved: &ResolvedDownloadTransferProfile,
    run_deadline: Option<Instant>,
) -> (Result<Vec<FetchedRevision>>, TransferTelemetry) {
    fetch_verified_revisions_from_base(
        authority,
        token,
        destination,
        GOOGLE_FILES_ENDPOINT,
        resolved,
        run_deadline,
    )
    .await
}

async fn fetch_verified_revisions_from_base(
    authority: &VerifiedRestoreAuthority,
    token: &str,
    destination: &Path,
    files_base_url: &str,
    resolved: &ResolvedDownloadTransferProfile,
    run_deadline: Option<Instant>,
) -> (Result<Vec<FetchedRevision>>, TransferTelemetry) {
    fetch_manifest_revisions_from_base(
        &authority.replica_manifest,
        token,
        destination,
        files_base_url,
        resolved,
        run_deadline,
    )
    .await
}

async fn fetch_manifest_revisions_from_base(
    manifest: &ReplicaManifest,
    token: &str,
    destination: &Path,
    files_base_url: &str,
    resolved: &ResolvedDownloadTransferProfile,
    run_deadline: Option<Instant>,
) -> (Result<Vec<FetchedRevision>>, TransferTelemetry) {
    let auth_header = match build_bearer_header(token) {
        Ok(h) => h,
        Err(err) => {
            let tel = crate::v2_transfer_engine::build_pre_run_telemetry(
                &manifest.entries,
                resolved,
                TransferOutcome::FatalError,
            );
            return (Err(err), tel);
        }
    };
    let base_url = match reqwest::Url::parse(files_base_url) {
        Ok(u) => u,
        Err(err) => {
            let tel = crate::v2_transfer_engine::build_pre_run_telemetry(
                &manifest.entries,
                resolved,
                TransferOutcome::FatalError,
            );
            return (Err(err.into()), tel);
        }
    };

    let (dl_res, mut telemetry) = execute_google_download(
        &manifest.entries,
        &base_url,
        &auth_header,
        destination,
        resolved,
        run_deadline,
    )
    .await;

    if let Err(err) = dl_res {
        return (Err(err), telemetry);
    }

    if let Err(err) = verify_exact_manifest_directory(destination, manifest) {
        mark_telemetry_failed(&mut telemetry, TransferOutcome::FatalError);
        return (Err(err), telemetry);
    }

    let revisions = manifest.entries.iter().map(FetchedRevision::from).collect();
    (Ok(revisions), telemetry)
}

fn build_bearer_header(token: &str) -> Result<HeaderValue> {
    ensure!(!token.is_empty(), "missing online-consent access token");
    let raw = Zeroizing::new(format!("Bearer {token}"));
    let mut header = HeaderValue::from_str(&raw)
        .map_err(|_| anyhow::anyhow!("invalid Google restore bearer token header"))?;
    header.set_sensitive(true);
    Ok(header)
}

#[cfg(test)]
fn verify_exact_fetched_directory(
    destination: &Path,
    authority: &VerifiedRestoreAuthority,
) -> Result<()> {
    verify_exact_manifest_directory(destination, &authority.replica_manifest)
}

fn verify_exact_manifest_directory(destination: &Path, manifest: &ReplicaManifest) -> Result<()> {
    let expected: HashMap<String, u64> = manifest
        .entries
        .iter()
        .map(|entry| {
            (
                format!("{}.carrenc1", entry.cipher_sha256_hex),
                entry.encoded_bytes,
            )
        })
        .collect();
    ensure!(
        expected.len() == manifest.entries.len(),
        "replica manifest contains duplicate ciphertext digests"
    );
    let mut seen = BTreeSet::new();
    for entry in fs::read_dir(destination)? {
        let entry = entry?;
        ensure!(
            entry.file_type()?.is_file(),
            "fetched directory contains non-regular entry"
        );
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| anyhow::anyhow!("fetched directory contains non-UTF-8 entry"))?;
        let expected_len = expected
            .get(&name)
            .context("fetched directory contains unexpected or leftover file")?;
        ensure!(
            entry.metadata()?.len() == *expected_len && seen.insert(name),
            "fetched object size mismatch or duplicate entry"
        );
    }
    ensure!(
        seen.len() == expected.len(),
        "fetched directory is missing one or more verified objects"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Duration;

    use sha2::{Digest as _, Sha256};

    use carrack_backup_contract::ai_tuning::transfer::{
        HttpVersionPolicy, ResolvedDownloadTransferProfile, TransferAuthoritySource,
        TransferCaseClass, builtin_download_preset,
    };
    use carrack_backup_pack::recovery_v2::ReplicaManifestEntry;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    use super::*;

    fn test_profile(
        max_concurrency: u16,
        range_threshold_bytes: u64,
        range_chunk_bytes: u64,
    ) -> ResolvedDownloadTransferProfile {
        let mut p = builtin_download_preset(TransferCaseClass::GdriveDirectDownload, "default")
            .expect("gdrive default preset");
        p.max_concurrency = max_concurrency;
        p.min_concurrency = 1.min(max_concurrency);
        p.max_active_ranged_objects = 2.min(max_concurrency);
        p.range_threshold_bytes = range_threshold_bytes;
        p.range_chunk_bytes = range_chunk_bytes;
        p.max_ranges_per_object = max_concurrency;
        p.http_connection_pools = 2.min(u8::try_from(max_concurrency).unwrap_or(2));
        p.http_version_policy = HttpVersionPolicy::Http1Only;
        p.retry_backoff_base_ms = 5;
        p.retry_backoff_max_ms = 20;
        p.min_progress_bytes_per_sec = 0;
        p.rate_limit_cooldown_ms = 25;
        p.rate_limit_recovery_clean_ranges = 2;
        ResolvedDownloadTransferProfile {
            case_class: TransferCaseClass::GdriveDirectDownload,
            profile_name: "test".to_owned(),
            authority_source: TransferAuthoritySource::Builtin,
            profile: p,
            config_digest_hex: "0".repeat(64),
            cli_concurrency_override: None,
        }
    }

    fn make_entry(
        template: &ReplicaManifestEntry,
        ordinal: &str,
        id: &str,
        rev: &str,
        body: &[u8],
    ) -> ReplicaManifestEntry {
        let digest = hex::encode(Sha256::digest(body));
        let mut entry = template.clone();
        entry.ordinal = ordinal.to_owned();
        entry.plaintext_bytes = body.len() as u64;
        entry.plaintext_sha256_hex = digest.clone();
        entry.encoded_bytes = body.len() as u64;
        entry.cipher_sha256_hex = digest;
        entry.provider_file_id = id.to_owned();
        entry.head_revision_id = rev.to_owned();
        entry
    }

    fn parse_range_header(req: &str) -> Option<(usize, usize)> {
        let spec = req.lines().find_map(|line| {
            let (k, v) = line.split_once(':')?;
            k.eq_ignore_ascii_case("range")
                .then(|| v.trim().strip_prefix("bytes="))
                .flatten()
        })?;
        let (s, e) = spec.split_once('-')?;
        Some((s.parse().ok()?, e.parse().ok()?))
    }

    type MockRangeResponse = (u16, Vec<(String, String)>, Vec<u8>);
    type MockRangeHandler =
        Arc<dyn Fn(String, Option<(usize, usize)>) -> MockRangeResponse + Send + Sync>;

    async fn serve_ranged_objects(
        handler: MockRangeHandler,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let handler = Arc::clone(&handler);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|line| line.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .to_owned();
                    let range = parse_range_header(&req);
                    let (status, extra_headers, body) = handler(path, range);
                    let reason = match status {
                        200 => "OK",
                        206 => "Partial Content",
                        403 => "Forbidden",
                        429 => "Too Many Requests",
                        503 => "Service Unavailable",
                        _ => "Error",
                    };
                    let mut header = format!(
                        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n",
                        body.len()
                    );
                    for (k, v) in extra_headers {
                        let _ = write!(header, "{k}: {v}\r\n");
                    }
                    header.push_str("\r\n");
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(&body).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        (format!("http://{addr}/files/"), task)
    }

    fn slice_206(
        body: &[u8],
        range: Option<(usize, usize)>,
    ) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let (s, e) = range.unwrap_or((0, body.len() - 1));
        (
            206,
            vec![(
                "Content-Range".to_owned(),
                format!("bytes {s}-{e}/{}", body.len()),
            )],
            body[s..=e].to_vec(),
        )
    }

    #[tokio::test]
    async fn concurrent_fetch_preserves_order_retries_503_and_rate_limit_403() -> Result<()> {
        let mut verified = crate::v2_drill_evidence::tests::authority()?;
        let template = verified.replica_manifest.entries[0].clone();
        let bodies = [
            b"object-zero-payload-0000".to_vec(),
            b"object-one-payload-11111".to_vec(),
            b"object-two-payload-22222".to_vec(),
        ];
        verified.replica_manifest.entries = vec![
            make_entry(&template, "D0", "file-0", "rev-0", &bodies[0]),
            make_entry(&template, "D1", "file-1", "rev-1", &bodies[1]),
            make_entry(&template, "D2", "file-2", "rev-2", &bodies[2]),
        ];
        let hits_503 = Arc::new(AtomicUsize::new(0));
        let hits_403 = Arc::new(AtomicUsize::new(0));
        let hits_503_clone = Arc::clone(&hits_503);
        let hits_403_clone = Arc::clone(&hits_403);
        let bodies_clone = bodies.clone();
        let (base_url, server) = serve_ranged_objects(Arc::new(move |path, range| {
            if path.starts_with("/files/file-1/revisions/rev-1")
                && hits_503_clone.fetch_add(1, Ordering::SeqCst) == 0
            {
                return (503, vec![], b"temporary".to_vec());
            }
            if path.starts_with("/files/file-2/revisions/rev-2")
                && hits_403_clone.fetch_add(1, Ordering::SeqCst) == 0
            {
                return (
                    403,
                    vec![],
                    br#"{"error":{"code":403,"errors":[{"reason":"userRateLimitExceeded"}]}}"#
                        .to_vec(),
                );
            }
            if path.starts_with("/files/file-0/revisions/rev-0") {
                slice_206(&bodies_clone[0], range)
            } else if path.starts_with("/files/file-1/revisions/rev-1") {
                slice_206(&bodies_clone[1], range)
            } else if path.starts_with("/files/file-2/revisions/rev-2") {
                slice_206(&bodies_clone[2], range)
            } else {
                (404, vec![], Vec::new())
            }
        }))
        .await;

        let dir = tempfile::tempdir()?;
        let resolved = test_profile(3, 64 * MIB, 16 * MIB);
        let (res, telemetry) = fetch_verified_revisions_from_base(
            &verified,
            "synthetic-online-token-super-secret",
            dir.path(),
            &base_url,
            &resolved,
            Some(Instant::now() + Duration::from_secs(10)),
        )
        .await;
        server.abort();

        let revisions = res?;
        assert_eq!(revisions.len(), 3);
        assert_eq!(revisions[0].provider_file_id, "file-0");
        assert_eq!(revisions[1].provider_file_id, "file-1");
        assert_eq!(revisions[2].provider_file_id, "file-2");
        assert_eq!(hits_503.load(Ordering::SeqCst), 2);
        assert_eq!(hits_403.load(Ordering::SeqCst), 2);
        assert!(telemetry.exact_verified);
        assert_eq!(telemetry.outcome, TransferOutcome::Ok);
        assert_eq!(telemetry.retries.http_5xx, 1);
        assert_eq!(telemetry.retries.http_403_rate_limit, 1);
        assert!(!telemetry.route_context_hint.is_empty());

        // Telemetry MUST be secret-free (never echo token or base URL).
        let tel_json = serde_json::to_string(&telemetry)?;
        assert!(!tel_json.contains("synthetic-online-token-super-secret"));
        assert!(!tel_json.contains(&base_url));
        Ok(())
    }

    #[tokio::test]
    async fn ranged_fetch_continuation_preserves_written_bytes_and_multi_flush_buffer() -> Result<()>
    {
        let mut verified = crate::v2_drill_evidence::tests::authority()?;
        let template = verified.replica_manifest.entries[0].clone();
        // 300 KiB object with 150 KiB ranges and 64 KiB write buffer -> exercises multi-flush pwrite + continuation!
        let big_body: Vec<u8> = (0_u8..=255).cycle().take(300 * 1024).collect();
        verified.replica_manifest.entries = vec![make_entry(
            &template,
            "D0",
            "file-cont",
            "rev-cont",
            &big_body,
        )];

        let drop_first_chunk = Arc::new(AtomicUsize::new(0));
        let continued_offset = Arc::new(AtomicUsize::new(0));
        let drop_clone = Arc::clone(&drop_first_chunk);
        let cont_clone = Arc::clone(&continued_offset);
        let big_clone = big_body.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let big = big_clone.clone();
                let drop_flag = Arc::clone(&drop_clone);
                let cont_flag = Arc::clone(&cont_clone);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (start, end) = parse_range_header(&req).unwrap();
                    let slice = &big[start..=end];
                    let header = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{end}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        big.len(),
                        slice.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    if start == 0 && drop_flag.fetch_add(1, Ordering::SeqCst) == 0 {
                        // Drop stream cleanly after sending 80 KiB (>= 64 KiB continuation floor).
                        let _ = socket.write_all(&slice[..80 * 1024]).await;
                    } else {
                        if start == 80 * 1024 {
                            cont_flag.fetch_add(1, Ordering::SeqCst);
                        }
                        let _ = socket.write_all(slice).await;
                    }
                    let _ = socket.shutdown().await;
                });
            }
        });

        let mut resolved = test_profile(2, 100 * 1024, 150 * 1024);
        resolved.profile.write_buffer_bytes = 64 * 1024;
        let dir = tempfile::tempdir()?;
        let (res, telemetry) = fetch_verified_revisions_from_base(
            &verified,
            "synthetic-online-token",
            dir.path(),
            &format!("http://{addr}/files/"),
            &resolved,
            Some(Instant::now() + Duration::from_secs(10)),
        )
        .await;
        server.abort();

        res?;
        assert_eq!(continued_offset.load(Ordering::SeqCst), 1);
        assert!(telemetry.exact_verified);
        assert_eq!(telemetry.retries.continuations, 1);
        assert_eq!(telemetry.retries.continuation_saved_bytes, 80 * 1024);
        let out_file = dir.path().join(format!(
            "{}.carrenc1",
            verified.replica_manifest.entries[0].cipher_sha256_hex
        ));
        assert_eq!(fs::read(out_file)?, big_body);
        Ok(())
    }

    #[tokio::test]
    async fn rejects_200_ok_duplicate_content_range_and_non_identity_encoding() -> Result<()> {
        let mut verified = crate::v2_drill_evidence::tests::authority()?;
        let template = verified.replica_manifest.entries[0].clone();
        let body = b"exact-payload-for-strict-206-checks".to_vec();
        verified.replica_manifest.entries = vec![make_entry(
            &template,
            "D0",
            "file-strict",
            "rev-strict",
            &body,
        )];
        let resolved = test_profile(2, 16, 16);

        // 1. 200 OK instead of 206 -> fatal fail-closed.
        let (base_200, srv_200) = serve_ranged_objects(Arc::new({
            let body = body.clone();
            move |_, _| (200, vec![], body.clone())
        }))
        .await;
        let dir_200 = tempfile::tempdir()?;
        let (res_200, tel_200) = fetch_verified_revisions_from_base(
            &verified,
            "tok",
            dir_200.path(),
            &base_200,
            &resolved,
            None,
        )
        .await;
        srv_200.abort();
        assert!(res_200.is_err());
        assert!(!tel_200.exact_verified);
        assert!(fs::read_dir(dir_200.path())?.next().is_none());

        // 2. Duplicate conflicting Content-Range headers -> fatal fail-closed.
        let (base_dup, srv_dup) = serve_ranged_objects(Arc::new({
            let body = body.clone();
            move |_, range| {
                let (s, e) = range.unwrap_or((0, body.len() - 1));
                (
                    206,
                    vec![
                        (
                            "Content-Range".to_owned(),
                            format!("bytes {s}-{e}/{}", body.len()),
                        ),
                        (
                            "Content-Range".to_owned(),
                            format!("bytes 0-0/{}", body.len()),
                        ),
                    ],
                    body[s..=e].to_vec(),
                )
            }
        }))
        .await;
        let dir_dup = tempfile::tempdir()?;
        let (res_dup, _) = fetch_verified_revisions_from_base(
            &verified,
            "tok",
            dir_dup.path(),
            &base_dup,
            &resolved,
            None,
        )
        .await;
        srv_dup.abort();
        assert!(res_dup.is_err());
        assert!(fs::read_dir(dir_dup.path())?.next().is_none());

        // 3. Non-identity Content-Encoding -> fatal fail-closed.
        let (base_enc, srv_enc) = serve_ranged_objects(Arc::new({
            let body = body.clone();
            move |_, range| {
                let (s, e) = range.unwrap_or((0, body.len() - 1));
                (
                    206,
                    vec![
                        (
                            "Content-Range".to_owned(),
                            format!("bytes {s}-{e}/{}", body.len()),
                        ),
                        ("Content-Encoding".to_owned(), "gzip".to_owned()),
                    ],
                    body[s..=e].to_vec(),
                )
            }
        }))
        .await;
        let dir_enc = tempfile::tempdir()?;
        let (res_enc, _) = fetch_verified_revisions_from_base(
            &verified,
            "tok",
            dir_enc.path(),
            &base_enc,
            &resolved,
            None,
        )
        .await;
        srv_enc.abort();
        assert!(res_enc.is_err());
        assert!(fs::read_dir(dir_enc.path())?.next().is_none());
        Ok(())
    }

    #[tokio::test]
    async fn interrupted_403_retries_while_confirmed_and_oversized_403_fail_closed() -> Result<()> {
        let mut verified = crate::v2_drill_evidence::tests::authority()?;
        let template = verified.replica_manifest.entries[0].clone();
        let body = b"retry-interrupted-403-body".to_vec();
        verified.replica_manifest.entries =
            vec![make_entry(&template, "D0", "file-403", "rev-403", &body)];
        let resolved = test_profile(2, 64 * MIB, 16 * MIB);

        // Interrupted HTTP 403 body (claims Content-Length: 200, sends 10 bytes and closes) -> retries!
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let body_clone = body.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let hits = Arc::clone(&hits_clone);
                let body = body_clone.clone();
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    if hits.fetch_add(1, Ordering::SeqCst) == 0 {
                        let _ = socket
                            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 200\r\nConnection: close\r\n\r\n{\"error\":")
                            .await;
                    } else {
                        let (s, e) = parse_range_header(&req).unwrap();
                        let slice = &body[s..=e];
                        let header = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{e}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len(),
                            slice.len()
                        );
                        let _ = socket.write_all(header.as_bytes()).await;
                        let _ = socket.write_all(slice).await;
                    }
                    let _ = socket.shutdown().await;
                });
            }
        });
        let dir = tempfile::tempdir()?;
        let (res, tel) = fetch_verified_revisions_from_base(
            &verified,
            "tok",
            dir.path(),
            &format!("http://{addr}/files/"),
            &resolved,
            Some(Instant::now() + Duration::from_secs(10)),
        )
        .await;
        server.abort();
        res?;
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(tel.retries.http_403_interrupted, 1);

        // Confirmed non-rate-limit 403 -> fatal without retry (exact 1 hit).
        let fatal_hits = Arc::new(AtomicUsize::new(0));
        let fatal_clone = Arc::clone(&fatal_hits);
        let (base_fatal, srv_fatal) = serve_ranged_objects(Arc::new(move |_, _| {
            fatal_clone.fetch_add(1, Ordering::SeqCst);
            (
                403,
                vec![],
                br#"{"error":{"code":403,"errors":[{"reason":"forbidden"}]}}"#.to_vec(),
            )
        }))
        .await;
        let dir_fatal = tempfile::tempdir()?;
        let (res_fatal, _) = fetch_verified_revisions_from_base(
            &verified,
            "tok",
            dir_fatal.path(),
            &base_fatal,
            &resolved,
            None,
        )
        .await;
        srv_fatal.abort();
        assert!(res_fatal.is_err());
        assert_eq!(fatal_hits.load(Ordering::SeqCst), 1);

        // Oversized (> 16 KiB) 403 body -> fatal without retry.
        let over_hits = Arc::new(AtomicUsize::new(0));
        let over_clone = Arc::clone(&over_hits);
        let (base_over, srv_over) = serve_ranged_objects(Arc::new(move |_, _| {
            over_clone.fetch_add(1, Ordering::SeqCst);
            (403, vec![], vec![b'x'; 20 * 1024])
        }))
        .await;
        let dir_over = tempfile::tempdir()?;
        let (res_over, _) = fetch_verified_revisions_from_base(
            &verified,
            "tok",
            dir_over.path(),
            &base_over,
            &resolved,
            None,
        )
        .await;
        srv_over.abort();
        assert!(res_over.is_err());
        assert_eq!(over_hits.load(Ordering::SeqCst), 1);
        Ok(())
    }

    #[tokio::test]
    async fn sub_threshold_objects_bypass_ranged_object_cap() -> Result<()> {
        let mut verified = crate::v2_drill_evidence::tests::authority()?;
        let template = verified.replica_manifest.entries[0].clone();
        let bodies: Vec<Vec<u8>> = (0..4)
            .map(|i| format!("small-sub-threshold-obj-{i}").into_bytes())
            .collect();
        verified.replica_manifest.entries = bodies
            .iter()
            .enumerate()
            .map(|(i, b)| make_entry(&template, &format!("R{i}"), &format!("f-{i}"), "rev", b))
            .collect();

        let in_flight = Arc::new(AtomicUsize::new(0));
        let peak_in_flight = Arc::new(AtomicUsize::new(0));
        let all_four_arrived = Arc::new(tokio::sync::Notify::new());

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let bodies_clone = bodies.clone();
        let in_flight_srv = Arc::clone(&in_flight);
        let peak_srv = Arc::clone(&peak_in_flight);
        let notify_srv = Arc::clone(&all_four_arrived);
        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let bodies = bodies_clone.clone();
                let in_f = Arc::clone(&in_flight_srv);
                let peak = Arc::clone(&peak_srv);
                let notify = Arc::clone(&notify_srv);
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let idx: usize = path
                        .strip_prefix("/files/f-")
                        .and_then(|s| s.split('/').next())
                        .and_then(|s| s.parse().ok())
                        .unwrap_or(0);
                    let cur = in_f.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(cur, Ordering::SeqCst);
                    if cur >= 4 {
                        notify.notify_waiters();
                    } else {
                        let _ = tokio::time::timeout(Duration::from_millis(500), notify.notified())
                            .await;
                    }
                    let slice = &bodies[idx];
                    let header = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        slice.len() - 1,
                        slice.len(),
                        slice.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(slice).await;
                    let _ = socket.shutdown().await;
                    in_f.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });

        // max_concurrency = 4, max_active_ranged_objects = 2 -> all 4 small objects MUST run in parallel!
        let resolved = test_profile(4, 16 * MIB, 16 * MIB);
        assert_eq!(resolved.profile.max_active_ranged_objects, 2);
        let dir = tempfile::tempdir()?;
        let (res, _) = fetch_verified_revisions_from_base(
            &verified,
            "tok",
            dir.path(),
            &format!("http://{addr}/files/"),
            &resolved,
            Some(Instant::now() + Duration::from_secs(5)),
        )
        .await;
        server.abort();

        res?;
        assert!(
            peak_in_flight.load(Ordering::SeqCst) >= 3,
            "expected > 2 sub-threshold objects in flight concurrently, got {}",
            peak_in_flight.load(Ordering::SeqCst)
        );
        Ok(())
    }

    #[tokio::test]
    async fn post_final_byte_framing_error_retries_instead_of_marking_complete() -> Result<()> {
        let mut verified = crate::v2_drill_evidence::tests::authority()?;
        let template = verified.replica_manifest.entries[0].clone();
        let body = b"chunked-framing-integrity-payload".to_vec();
        verified.replica_manifest.entries =
            vec![make_entry(&template, "D0", "file-eof", "rev-eof", &body)];

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let body_clone = body.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let hits = Arc::clone(&hits_clone);
                let body = body_clone.clone();
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (s, e) = parse_range_header(&req).unwrap();
                    let slice = &body[s..=e];
                    if hits.fetch_add(1, Ordering::SeqCst) == 0 {
                        // Send chunked 206 delivering ALL expected bytes, then close WITHOUT terminal `0\r\n\r\n`!
                        let header = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{e}/{}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n",
                            body.len(),
                            slice.len()
                        );
                        let _ = socket.write_all(header.as_bytes()).await;
                        let _ = socket.write_all(slice).await;
                        let _ = socket.write_all(b"\r\n").await;
                    } else {
                        let header = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{e}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len(),
                            slice.len()
                        );
                        let _ = socket.write_all(header.as_bytes()).await;
                        let _ = socket.write_all(slice).await;
                    }
                    let _ = socket.shutdown().await;
                });
            }
        });

        let resolved = test_profile(2, 64 * MIB, 16 * MIB);
        let dir = tempfile::tempdir()?;
        let (res, tel) = fetch_verified_revisions_from_base(
            &verified,
            "tok",
            dir.path(),
            &format!("http://{addr}/files/"),
            &resolved,
            Some(Instant::now() + Duration::from_secs(10)),
        )
        .await;
        server.abort();

        res?;
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert!(tel.retries.transport_error >= 1);
        Ok(())
    }

    #[tokio::test]
    async fn slow_stream_eviction_and_rate_limit_429_deferral() -> Result<()> {
        let mut verified = crate::v2_drill_evidence::tests::authority()?;
        let template = verified.replica_manifest.entries[0].clone();
        let body: Vec<u8> = (0_u8..=255).cycle().take(128 * 1024).collect();
        verified.replica_manifest.entries =
            vec![make_entry(&template, "D0", "file-slow", "rev-slow", &body)];

        // 1. Slow stream on attempt 1 (< 64 KiB/s after 60ms grace) gets evicted and succeeds on attempt 2!
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_clone = Arc::clone(&hits);
        let body_clone = body.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                let hits = Arc::clone(&hits_clone);
                let body = body_clone.clone();
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let Ok(n) = socket.read(&mut buf).await else {
                        return;
                    };
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let (s, e) = parse_range_header(&req).unwrap();
                    let slice = &body[s..=e];
                    let header = format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {s}-{e}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len(),
                        slice.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    if hits.fetch_add(1, Ordering::SeqCst) == 0 {
                        // Trickle 1 KiB every 40ms (~25 KiB/s < 64 KiB/s threshold)
                        for chunk in slice.chunks(1024) {
                            if socket.write_all(chunk).await.is_err() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(40)).await;
                        }
                    } else {
                        let _ = socket.write_all(slice).await;
                    }
                    let _ = socket.shutdown().await;
                });
            }
        });

        let mut resolved = test_profile(2, 64 * MIB, 16 * MIB);
        resolved.profile.min_progress_bytes_per_sec = 64 * 1024;
        resolved.profile.progress_grace_ms = 60;
        let dir = tempfile::tempdir()?;
        let (res, tel) = fetch_verified_revisions_from_base(
            &verified,
            "tok",
            dir.path(),
            &format!("http://{addr}/files/"),
            &resolved,
            Some(Instant::now() + Duration::from_secs(10)),
        )
        .await;
        server.abort();
        res?;
        assert_eq!(tel.retries.slow_stream_evicted, 1);
        Ok(())
    }

    #[tokio::test]
    async fn retries_any_5xx_and_defers_overflowing_retry_after() -> Result<()> {
        let mut verified = crate::v2_drill_evidence::tests::authority()?;
        let template = verified.replica_manifest.entries[0].clone();
        let body: Vec<u8> = (0_u8..=255).cycle().take(128 * 1024).collect();
        verified.replica_manifest.entries =
            vec![make_entry(&template, "D0", "file-5xx", "rev-5xx", &body)];
        let resolved = test_profile(2, 64 * MIB, 16 * MIB);

        // 1. HTTP 429 with decimal-overflowing Retry-After -> fail-closed RateLimitDeferred!
        let (base_429, srv_429) = serve_ranged_objects(Arc::new(|_, _| {
            (
                429,
                vec![(
                    "Retry-After".to_owned(),
                    "99999999999999999999999999".to_owned(),
                )],
                Vec::new(),
            )
        }))
        .await;
        let dir_429 = tempfile::tempdir()?;
        let (res_429, tel_429) = fetch_verified_revisions_from_base(
            &verified,
            "tok",
            dir_429.path(),
            &base_429,
            &resolved,
            Some(Instant::now() + Duration::from_secs(10)),
        )
        .await;
        srv_429.abort();
        assert!(res_429.is_err());
        assert_eq!(tel_429.outcome, TransferOutcome::RateLimitDeferred);
        assert_eq!(tel_429.retries.http_429, 1);

        // 2. Any 5xx (e.g. HTTP 507 Insufficient Storage) retries cleanly within budget!
        let hits_507 = Arc::new(AtomicUsize::new(0));
        let hits_507_clone = Arc::clone(&hits_507);
        let body_507 = body.clone();
        let (base_507, srv_507) = serve_ranged_objects(Arc::new(move |_, range| {
            if hits_507_clone.fetch_add(1, Ordering::SeqCst) == 0 {
                return (507, vec![], b"storage busy".to_vec());
            }
            slice_206(&body_507, range)
        }))
        .await;
        let dir_507 = tempfile::tempdir()?;
        let (res_507, tel_507) = fetch_verified_revisions_from_base(
            &verified,
            "tok",
            dir_507.path(),
            &base_507,
            &resolved,
            Some(Instant::now() + Duration::from_secs(10)),
        )
        .await;
        srv_507.abort();
        res_507?;
        assert_eq!(hits_507.load(Ordering::SeqCst), 2);
        assert_eq!(tel_507.retries.http_5xx, 1);
        Ok(())
    }

    #[tokio::test]
    async fn fetch_drains_siblings_on_deadline_and_validates_cli_bounds() -> Result<()> {
        let mut verified = crate::v2_drill_evidence::tests::authority()?;
        let template = verified.replica_manifest.entries[0].clone();
        let body_ok = b"slow-object-body".to_vec();
        verified.replica_manifest.entries =
            vec![make_entry(&template, "D0", "file-slow", "rev-0", &body_ok)];

        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let server = tokio::spawn(async move {
            while let Ok((mut socket, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buf = [0_u8; 4096];
                    let Ok(_) = socket.read(&mut buf).await else {
                        return;
                    };
                    let _ = socket
                        .write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-15/16\r\nContent-Length: 16\r\nConnection: close\r\n\r\npartial")
                        .await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                    let _ = socket.shutdown().await;
                });
            }
        });

        let resolved = test_profile(2, 64 * MIB, 16 * MIB);
        let dir_deadline = tempfile::tempdir()?;
        let (res, tel) = fetch_verified_revisions_from_base(
            &verified,
            "tok",
            dir_deadline.path(),
            &format!("http://{addr}/files/"),
            &resolved,
            Some(Instant::now() + Duration::from_millis(80)),
        )
        .await;
        server.abort();
        assert!(res.is_err());
        assert_eq!(tel.outcome, TransferOutcome::DeadlineExceeded);
        assert!(fs::read_dir(dir_deadline.path())?.next().is_none());

        // Exact-membership check must reject any stray file before publication.
        let dir_extra = tempfile::tempdir()?;
        let ok_name = format!(
            "{}.carrenc1",
            verified.replica_manifest.entries[0].cipher_sha256_hex
        );
        fs::write(dir_extra.path().join(ok_name), &body_ok)?;
        fs::write(dir_extra.path().join(".stray.tmp"), b"stale")?;
        assert!(verify_exact_fetched_directory(dir_extra.path(), &verified).is_err());

        // CLI parser enforces intentional safety tightening 1..=8 on Google Drive.
        assert!(parse_fetch_concurrency("0").is_err());
        assert!(parse_fetch_concurrency("9").is_err());
        assert_eq!(parse_fetch_concurrency("8").unwrap(), 8);
        Ok(())
    }

    #[test]
    fn telemetry_path_validation_and_failed_waste_recalculation() -> Result<()> {
        let tmp = tempfile::tempdir()?;
        let out_dir = tmp.path().join("out");
        let existing_tel = tmp.path().join("existing.json");
        fs::write(&existing_tel, b"{}")?;
        assert!(ensure_telemetry_outside_output(&existing_tel, &out_dir).is_err());

        // Traversal via `sub/../out` (parent exists, resolves to `--output`) must be rejected.
        let sub = tmp.path().join("sub");
        fs::create_dir(&sub)?;
        assert!(ensure_telemetry_outside_output(&sub.join("../out"), &out_dir).is_err());

        // Symlinked parent directory aliasing `--output` must be rejected.
        let link = tmp.path().join("alias");
        std::os::unix::fs::symlink(tmp.path(), &link)?;
        assert!(ensure_telemetry_outside_output(&link.join("out"), &out_dir).is_err());

        // Non-existent parent directory inside `--output` must also be rejected before I/O.
        assert!(ensure_telemetry_outside_output(&out_dir.join("tel.json"), &out_dir).is_err());

        // Valid sibling telemetry path passes.
        assert!(ensure_telemetry_outside_output(&tmp.path().join("fresh.json"), &out_dir).is_ok());

        // Post-publish downgrade must mark all attempted bytes discarded and update waste ratio.
        let verified = crate::v2_drill_evidence::tests::authority()?;
        let resolved = test_profile(2, 64 * MIB, 16 * MIB);
        let mut tel = crate::v2_transfer_engine::build_pre_run_telemetry(
            &verified.replica_manifest.entries,
            &resolved,
            TransferOutcome::Ok,
        );
        tel.exact_verified = true;
        tel.verified_bytes = 1_000;
        tel.attempted_bytes_total = 1_250;
        tel.discarded_bytes = 250;
        tel.waste_amplification_ratio = 0.25;
        mark_telemetry_failed(&mut tel, TransferOutcome::FatalError);
        assert!(!tel.exact_verified);
        assert_eq!(tel.verified_bytes, 0);
        assert_eq!(tel.discarded_bytes, 1_250);
        assert!((tel.waste_amplification_ratio - 1.25).abs() < 1e-9);
        assert_eq!(tel.outcome, TransferOutcome::FatalError);
        Ok(())
    }
}

/// Independent incremental recovery, disjoint from the Phase 1 exported
/// authority and its legacy CLI. P2-08/P2-11 wire these finite entrypoints.
#[allow(
    dead_code,
    reason = "P2-08/P2-11 integrate zero-D1 restore and shadow drill entrypoints"
)]
pub(crate) mod shadow {
    use super::*;
    use crate::v2_discover::SelectedChain;
    use carrack_backup_index::LogicalMemberRecord;
    use carrack_backup_pack::recovery_v2::{
        GenerationInventoryRecord, MAX_EXTENT_BYTES,
        shadow::{CommittedAuthority, RecoveryScope, VerifiedWindow},
    };
    use hyperliquid_provider::realtime_backup_layout::{LAYOUT_REF, RAW_SCHEMA, RawStreamScope};

    fn load_frozen_inventory(
        root: &Path,
        authority: &CommittedAuthority,
    ) -> Result<Vec<GenerationInventoryRecord>> {
        // The activation's layout is already independently pinned and the
        // signed checkpoint authenticates every source record. Recovery of
        // opaque raw bytes does not re-run the linked provider layout planner.
        // Use the supported raw-schema namespace grammar solely for path
        // safety, not to replace the frozen layout reference.
        let raw = RawStreamScope {
            source_dataset_id: authority.source_dataset_id.clone(),
            stream_id: authority.stream_id.clone(),
            layout_spec_ref: LAYOUT_REF.into(),
        };
        if authority.layout_spec_ref == LAYOUT_REF {
            return crate::v2_generation::load_shadow_generation_inventory(root, &raw, None);
        }
        raw.validate()?;
        let inventory = load_generation_inventory(root, &raw.source_dataset_id, None)?;
        let prefix = format!("hyperliquid/raw/realtime/{}/", raw.stream_id);
        let mut records = inventory.iter();
        crate::v2_generation::read_lines(
            open_regular(CWD, &root.join(SOURCE_MANIFEST))?,
            |logical: LogicalMemberRecord, _| {
                let record = records.next().context("extra frozen source record")?;
                let original = logical
                    .logical_path
                    .strip_prefix(&prefix)
                    .context("shadow inventory escaped its original raw stream")?;
                ensure!(
                    logical.provider_id == "hyperliquid"
                        && logical.provider_schema_id == RAW_SCHEMA
                        && logical.layout_revision == authority.layout_spec_ref
                        && logical.physical_format == "opaque"
                        && raw.logical_path(original)? == logical.logical_path
                        && record.extent_bytes == MAX_EXTENT_BYTES,
                    "shadow inventory differs from its frozen provider scope or extent geometry"
                );
                Ok(())
            },
        )?;
        ensure!(records.next().is_none(), "missing frozen source record");
        Ok(inventory)
    }

    pub(crate) fn window_directory(root: &Path, window: &VerifiedWindow) -> PathBuf {
        root.join(format!(
            "window-{:020}",
            window
                .retained()
                .signed
                .marker
                .authority
                .reservation
                .generation_seq
        ))
    }

    fn restore_into(
        window: &VerifiedWindow,
        keys: &KeyringExportBundle,
        ciphertext_dir: &Path,
        output: &Path,
        scratch: &Path,
    ) -> Result<VerifiedRestoreResult> {
        let a = &window.retained().signed.marker.authority;
        let docs = window.documents();
        keys.validate_for_archive(&a.archive_id, &a.verifying_key_b64)?;
        ensure!(
            keys.covers_key_ids(
                &docs
                    .checkpoint
                    .checkpoint
                    .key_ids
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
            ),
            "restore lacks exact historical generation keys"
        );
        let objects = scan_exact_ciphertexts(ciphertext_dir, &docs.manifest)?;
        recover_documents(scratch, &docs.manifest, &objects, keys)?;
        let (_, plan) = verify_documents(scratch, &docs.manifest, |cp| {
            ensure!(
                *cp == docs.checkpoint,
                "recovered R0 checkpoint differs from signed anchored marker"
            );
            Ok(cp.verify(&a.verifying_key_b64)?)
        })?;
        let inventory = load_frozen_inventory(scratch, a)?;
        let (files, logical_bytes) = restore_data(
            scratch,
            output,
            &docs.manifest,
            &objects,
            keys,
            &plan,
            &inventory,
        )?;
        Ok(VerifiedRestoreResult {
            authority_sha256: window.authority_digest_hex().into(),
            proof_id: a.proof_id.clone(),
            replica_root_sha256: a.replica_root_sha256_hex.clone(),
            logical_membership_root_sha256: a.source_manifest_sha256_hex.clone(),
            files,
            logical_bytes,
        })
    }

    /// Full authenticated decode and original provider namespace
    /// reconstruction for exactly one verified target window.
    pub(crate) fn restore_window(
        window: &VerifiedWindow,
        keys: &KeyringExportBundle,
        ciphertext_dir: &Path,
        output: &Path,
    ) -> Result<VerifiedRestoreResult> {
        let pending = stage_directory(output)?;
        let scratch =
            tempfile::tempdir_in(pending.path().parent().context("restore scratch parent")?)?;
        let result = restore_into(window, keys, ciphertext_dir, pending.path(), scratch.path())?;
        sync_tree(pending.path())?;
        publish_directory(&pending, output)?;
        Ok(result)
    }

    fn merge_window(source: &Path, output: &Path) -> Result<()> {
        for entry in fs::read_dir(source)? {
            let entry = entry?;
            let target = output.join(entry.file_name());
            if entry.file_type()?.is_dir() {
                if !target.try_exists()? {
                    fs::create_dir(&target)?;
                }
                ensure!(
                    fs::symlink_metadata(&target)?.is_dir(),
                    "incremental window path collides with another window"
                );
                merge_window(&entry.path(), &target)?;
            } else {
                ensure!(
                    entry.file_type()?.is_file(),
                    "unexpected non-regular incremental restore member"
                );
                rustix::fs::renameat_with(
                    CWD,
                    entry.path(),
                    CWD,
                    &target,
                    rustix::fs::RenameFlags::NOREPLACE,
                )
                .context("incremental windows repeat or collide with an original path")?;
            }
        }
        Ok(())
    }

    /// Restore the selected commit for each logical window into a single
    /// atomic original path tree. Output paths may never overwrite one another.
    pub(crate) fn restore_chain(
        selected: &SelectedChain,
        keys: &KeyringExportBundle,
        ciphertext_root: &Path,
        output: &Path,
    ) -> Result<Vec<VerifiedRestoreResult>> {
        let meta = selected.anchored().metadata();
        keys.validate_for_archive(&meta.scope().archive_id, meta.verifying_key())?;
        let pending = stage_directory(output)?;
        let scratch_parent = pending.path().parent().context("restore scratch parent")?;
        let windows = selected.windows();
        let mut results = Vec::with_capacity(windows.len());
        for window in windows {
            let scratch = tempfile::tempdir_in(scratch_parent)?;
            let tree = tempfile::tempdir_in(scratch_parent)?;
            let result = restore_into(
                window,
                keys,
                &window_directory(ciphertext_root, window),
                tree.path(),
                scratch.path(),
            )?;
            merge_window(tree.path(), pending.path())?;
            results.push(result);
        }
        sync_tree(pending.path())?;
        publish_directory(&pending, output)?;
        Ok(results)
    }

    /// Bounded exact revision fetch for either normal recovery or the
    /// separate clean API drill fetch unit. The manifest is authenticated
    /// before the first HTTP read. The offline unit rehashes and decrypts.
    pub(crate) async fn fetch_window(
        window: &VerifiedWindow,
        scope: &RecoveryScope,
        token: &str,
        destination: &Path,
        resolved: &ResolvedDownloadTransferProfile,
        deadline: Option<Instant>,
    ) -> Result<Vec<FetchedRevision>> {
        ensure!(
            window.retained().signed.marker.authority.scope() == *scope,
            "shadow fetch scope drift"
        );
        let (result, _telemetry) = fetch_manifest_revisions_from_base(
            &window.documents().manifest,
            token,
            destination,
            GOOGLE_FILES_ENDPOINT,
            resolved,
            deadline,
        )
        .await;
        result
    }
}

#[cfg(test)]
pub(crate) mod shadow_tests {
    use super::*;
    use crate::{
        v2_discover::{
            shadow_fixture::{ENCODER_V2, Fixture, NOW, hash},
            tests::discover_fixture,
        },
        v2_generation::{self, shadow as preparation},
        v2_source_pin::tests::{custody_dir, fixture_pin, fixture_scope},
        v2_work_gate::WorkGate,
    };
    use carrack_backup_pack::{
        ArchiveKeyStatus, DestinationCapabilities, MAX_CLOUDFLARE_SEAL_PACK_BYTES, PackMemberCodec,
        PackMemberEncoding, PackV4Writer, PhysicalPlanPolicy, V4_PACK_FORMAT_REVISION,
        encrypt_carrenc1_bytes,
        recovery_v2::{
            FullObjectPlan, MAX_EXTENT_BYTES, REPLICA_MANIFEST_SCHEMA, RecoveryObjectPlanEntry,
            ReplicaVerificationMode, canonical_json_bytes, canonical_sha256, full_plan_digest,
            sha256_bytes,
            shadow::{HeadRef, RetainedMarker},
        },
    };
    use std::collections::BTreeMap;

    pub(crate) struct RestoreFixture {
        pub(crate) f: Fixture,
        pub(crate) history: Vec<RetainedMarker>,
        pub(crate) markers: BTreeMap<String, Vec<u8>>,
        pub(crate) objects: PathBuf,
    }

    fn packing_policy(
        scope: &crate::v2_source_pin::SourceScope,
        policy_digest: &str,
    ) -> Result<preparation::PackingPolicy> {
        // Exercise the exact P2-04 typed policy and writer rather than a
        // handcrafted recovery pack that bypasses source custody/geometry.
        let mut physical = PhysicalPlanPolicy::range_aware_v4(DestinationCapabilities {
            generation: "synthetic-generation".into(),
            capability_digest: hash("synthetic capability"),
            maximum_object_bytes: 1024 * MIB,
            exact_range_reads: true,
            maximum_range_bytes: Some(1024 * MIB),
        });
        physical.planner_revision = "carrack-hawk-physical-planner/v1".into();
        physical.packer_revision = V4_PACK_FORMAT_REVISION.into();
        physical.target_pack_bytes = 960 * MIB;
        physical.maximum_pack_bytes = MAX_CLOUDFLARE_SEAL_PACK_BYTES;
        physical.maximum_pack_members = 4096;
        physical.standalone_threshold_bytes = MAX_EXTENT_BYTES + 1;
        physical.honor_standalone_hints = false;
        physical.allow_cross_usage_batch_packs = false;
        let p: preparation::PackingPolicy = serde_json::from_value(json!({
            "hawk":{"schema":"carrack-hawk-v2-packing-policy/v1","dataset_id":scope.identity.dataset_id,
                "dataset_policy_digest_hex":policy_digest,"pack_format":"carrpkv2_member_codecs_v4",
                "member_zstd_level":3,"extent_bytes":MAX_EXTENT_BYTES,"physical":physical},
            "max_objects":24,"max_stored_bytes":2048*MIB,"max_encoded_bytes":1024*MIB
        }))?;
        p.validate(scope)?;
        Ok(p)
    }

    fn custody(f: &Fixture) -> Result<crate::backup_keyring::shadow::VerifiedCustody> {
        use crate::backup_keyring::shadow::AttestedKey;
        let (mut evidence, mut expected, _) = crate::backup_keyring::shadow_tests::fixture(
            &f.scope.archive_id,
            &f.scope.enrollment_id,
        )?;
        let anchor = f.keyring_anchor();
        evidence.activation_seq = f.scope.activation_seq;
        expected.activation_seq = f.scope.activation_seq;
        evidence.binding.key_ids_json = serde_json::to_string(&anchor.key_ids)?;
        evidence.binding.key_id_set_digest_hex = anchor.key_id_set_digest.clone();
        evidence.binding.export_sha256_hex = anchor.export_sha256_hex.clone();
        evidence.keys = vec![AttestedKey {
            key_id: f.key.key_id_hex(),
            status: ArchiveKeyStatus::Active,
            created_at_ms: NOW - 1000,
            attested_at_ms: evidence.receipt_verified_at_ms - 10,
            issuer_pubkey_hex: evidence.binding.issuer_pubkey_hex.clone(),
        }];
        evidence.anchor = anchor.clone();
        expected.binding = evidence.binding.clone();
        expected.anchor_sha256_hex = canonical_sha256(&anchor)?;
        let now = evidence.recorded_at_ms + 1;
        evidence.verify(&expected, now)
    }

    fn encrypt_object(
        dir: &Path,
        plaintext_root: &Path,
        entry: &ObjectPlanEntry,
        f: &Fixture,
        seq: u64,
    ) -> Result<ReplicaManifestEntry> {
        let plaintext = fs::read(v2_generation::pack_path(
            plaintext_root,
            entry.plaintext_sha256_hex(),
        ))?;
        let (_, cipher) = encrypt_carrenc1_bytes(&f.key, &plaintext)?;
        fs::write(dir.join(format!("renamed-{}", entry.ordinal())), &cipher)?;
        Ok(ReplicaManifestEntry {
            ordinal: entry.ordinal().into(),
            role: entry.role(),
            plaintext_sha256_hex: entry.plaintext_sha256_hex().into(),
            plaintext_bytes: entry.plaintext_bytes(),
            wire_version: entry.wire_version(),
            member_range_digest_hex: match entry {
                ObjectPlanEntry::Data(d) => Some(d.member_range.sha256()?),
                ObjectPlanEntry::Recovery(_) => None,
            },
            key_id: f.key.key_id_hex(),
            provider_file_id: format!("file-{seq}-{}", entry.ordinal()),
            head_revision_id: format!("revision-{seq}-{}", entry.ordinal()),
            remote_object_name: format!(
                "{}gen-{seq}-{}-att-copy.enc",
                f.scope.sink.object_prefix,
                entry.ordinal()
            ),
            encoded_bytes: cipher.len() as u64,
            cipher_sha256_hex: sha256_bytes(&cipher),
            frame_manifest_digest_hex: entry.frame_manifest_digest_hex().into(),
            verification_mode: ReplicaVerificationMode::FullReadback,
            verified_at_ms: NOW + seq * 1000,
        })
    }

    /// Model already encoded historical windows without linking several
    /// encoder/provider planner builds. Keep the actual V4 D bytes and
    /// native evidence from P2-04, and produce a real R0 containing the
    /// historical layout's signed membership and checkpoint. These two
    /// synthetic layouts use the same supported raw-stream schema/paths.
    fn historical_recovery(
        data: &Path,
        recovery: &Path,
        f: &Fixture,
        checkpoint: SignedPreparedCheckpoint,
        plan: &mut FullObjectPlan,
    ) -> Result<SignedPreparedCheckpoint> {
        use carrack_backup_index::LogicalMemberRecord;
        let mut source = Vec::new();
        crate::v2_generation::read_lines(
            fs::File::open(data.join(SOURCE_MANIFEST))?,
            |mut r: LogicalMemberRecord, _| {
                r.layout_revision = f.scope.layout_spec_ref.clone();
                r.layout_spec_digest = hash(&format!("historical fixture {}", r.layout_revision));
                crate::v2_generation::write_line(&mut source, &r)
            },
        )?;
        let mut cp = checkpoint.checkpoint;
        cp.encoder_revision = f.encoder_revision.clone();
        cp.logical_membership_root = sha256_bytes(&source);
        let checkpoint = SignedPreparedCheckpoint::sign(cp, &f.signer)?;
        let documents = [
            ("checkpoint", canonical_json_bytes(&checkpoint)?),
            ("data-plan", fs::read(data.join(DATA_PLAN))?),
            ("inventory-00000000", fs::read(data.join(INVENTORY))?),
            ("source-manifest-00000000", source),
            (
                "native-verification-00000000",
                fs::read(data.join(NATIVE_EVIDENCE))?,
            ),
        ];
        let mut writer = PackV4Writer::new(Vec::new(), 16 * MIB, documents.len())?;
        for (id, bytes) in &documents {
            let len = bytes.len() as u64;
            ensure!(
                len <= MAX_RECOVERY_INVENTORY_CHUNK_BYTES,
                "synthetic R0 document too large"
            );
            ensure!(
                writer.try_append(
                    &FrozenPackMember {
                        logical_member_id: (*id).into(),
                        logical_path_digest: logical_pack_path_digest(&format!("recovery/{id}"))?,
                        length: len,
                        sha256: sha256_bytes(bytes),
                        encoding: Some(PackMemberEncoding {
                            codec: PackMemberCodec::Raw,
                            stored_bytes: len,
                            stored_sha256: None
                        }),
                    },
                    bytes.as_slice()
                )?,
                "synthetic historical R0 exceeded its bounds"
            );
        }
        let (plaintext, manifest) = writer.finish()?;
        let seal = VerifiedSourceSeal::from_in_memory_bytes(&plaintext)?;
        let entry = ObjectPlanEntry::Recovery(RecoveryObjectPlanEntry {
            ordinal: "R0".into(),
            plaintext_sha256_hex: seal.plaintext_sha256_hex().into(),
            plaintext_bytes: seal.plaintext_total_bytes(),
            wire_version: 4,
            frozen_manifest_sha256_hex: canonical_sha256(&manifest)?,
            frame_manifest_digest_hex: seal.frame_manifest_digest_hex().into(),
        });
        entry.verify_manifest(&manifest)?;
        fs::write(
            v2_generation::pack_path(recovery, entry.plaintext_sha256_hex()),
            plaintext,
        )?;
        plan.retain(|entry| entry.role() == ObjectRole::Data);
        plan.push(entry);
        Ok(checkpoint)
    }

    /// Actual P2-04 source pins and independently restorable V4 D/R packs.
    /// Each window chooses a distinct accepted pair within a real synthetic
    /// V1 upload/materialization batch; no duplicate original paths.
    pub(crate) fn real_history(root: &Path, count: usize) -> Result<RestoreFixture> {
        real_history_with_activation(root, count, false, None)
    }

    pub(crate) fn cross_activation_history(root: &Path) -> Result<RestoreFixture> {
        real_history_with_activation(root, 2, true, None)
    }

    pub(crate) fn repaired_history(root: &Path) -> Result<RestoreFixture> {
        real_history_with_activation(root, 2, false, Some((0, "exact-incident-k")))
    }

    #[expect(
        clippy::too_many_lines,
        reason = "synthetic integration from exact frozen source through real V4/CARRENC1 windows"
    )]
    fn real_history_with_activation(
        root: &Path,
        count: usize,
        reactivate: bool,
        repair: Option<(usize, &str)>,
    ) -> Result<RestoreFixture> {
        let scope = fixture_scope();
        let mut f = Fixture::new();
        let mut policy = packing_policy(&scope, &f.scope.policy_content_digest_hex)?;
        let pin = fixture_pin(root, &policy.digest()?, &vec![8 * 1024; count])?;
        f.scope.enrollment_id = scope.enrollment_id.clone();
        f.scope.archive_id = scope.identity.archive_id.clone();
        f.scope.physical_root_slug = scope.identity.physical_root_slug.clone();
        f.scope.source_dataset_id = scope.source.identity.dataset_id.clone();
        f.scope.source_archive_id = scope.source.identity.archive_id.clone();
        f.scope.source_root_slug = scope.source.identity.physical_root_slug.clone();
        f.scope.stream_id = scope.source.stream_id.clone();
        if !reactivate {
            f.scope.layout_spec_ref = scope.layout_spec_ref.clone();
        }
        f.keys.archive_id = f.scope.archive_id.clone();
        let mut gate = WorkGate::local_shadow_test();
        let custody_path = custody_dir(root)?;
        let spool = root.join("spool");
        let objects = root.join("objects");
        fs::create_dir(&spool)?;
        fs::create_dir(&objects)?;
        let mut prior = HeadRef::genesis();
        let mut history: Vec<RetainedMarker> = Vec::new();
        let mut markers = BTreeMap::new();
        let members = pin
            .selected
            .iter()
            .chain(repair.map(|(i, _)| &pin.selected[i]));
        for (index, member) in members.enumerate() {
            let seq = index as u64 + 1;
            if reactivate && seq == 2 {
                f.reactivate_with_layout(true, "layout-v2");
                f.encoder_revision = ENCODER_V2.into();
                policy = packing_policy(&scope, &f.scope.policy_content_digest_hex)?;
            }
            let custody = custody(&f)?;
            let mut input = pin.clone();
            input.packing_policy_sha256 = policy.digest()?;
            input.selected = vec![member.clone()];
            let mut source = input.synthetic_verify(&scope, None, NOW, 16 * MIB, &mut gate)?;
            source.persist(&custody_path.join(format!("pin-{seq}.json")), &mut gate)?;
            let data = spool.join(format!("data-{seq}"));
            let recovery = spool.join(format!("recovery-{seq}"));
            preparation::prepare_data(&source, &policy, &data, &mut gate)?;
            let binding = preparation::PreparationBinding {
                reservation: preparation::ReservationRef {
                    enrollment_id: scope.enrollment_id.clone(),
                    reservation_id: format!("reservation-{seq}"),
                    generation_seq: seq,
                },
                predecessor: preparation::HeadRef {
                    generation_seq: prior.generation_seq,
                    reservation_id: prior.reservation_id.clone(),
                    checkpoint_sha256: prior.checkpoint_sha256.clone(),
                },
                activation_seq: f.scope.activation_seq,
            };
            let prepared = preparation::sign_generation(
                &source,
                &policy,
                &binding,
                &custody,
                &f.signer,
                &data,
                &file_sha256(&data.join(v2_generation::DATA_BUNDLE))?,
                &recovery,
                &mut gate,
            )?;
            let mut cp = prepared.generation.checkpoint()?;
            let mut plan = prepared.generation.object_plan;
            let mut window = prepared.window;
            if reactivate {
                cp = historical_recovery(&data, &recovery, &f, cp, &mut plan)?;
                window.layout_spec_ref = f.scope.layout_spec_ref.clone();
                window.encoder_revision = cp.checkpoint.encoder_revision.clone();
                window.source_manifest_sha256_hex = cp.checkpoint.logical_membership_root.clone();
                window.source_pin_sha256_hex = window.pin_digest()?;
            }
            let path = objects.join(format!("window-{seq:020}"));
            fs::create_dir(&path)?;
            let entries = plan
                .iter()
                .map(|entry| {
                    encrypt_object(
                        &path,
                        if entry.role() == ObjectRole::Data {
                            &data
                        } else {
                            &recovery
                        },
                        entry,
                        &f,
                        seq,
                    )
                })
                .collect::<Result<Vec<_>>>()?;
            let manifest = ReplicaManifest {
                schema: REPLICA_MANIFEST_SCHEMA.into(),
                entries,
            };
            manifest.verify_full_plan(&plan)?;
            let mut a = f.authority(prior, &cp, &manifest);
            a.frozen_plan_digest_hex = full_plan_digest(&plan)?;
            a.source_pin_sha256_hex = window.source_pin_sha256_hex;
            prior = a.head();
            let repair_link = repair.filter(|_| index == count).map(|(i, incident)| {
                f.repair_link(&history[i].signed.marker.authority, &a, incident)
            });
            let (retained, ciphertext) = f.retain_with_repair(a, "copy", repair_link);
            markers.insert(
                retained.commitment.locator.provider_file_id.clone(),
                ciphertext,
            );
            history.push(retained);
            // The recovery test has no D1, prepared checkpoint file,
            // source pin or local pack/tree at restore time.
            fs::remove_dir_all(&data)?;
            fs::remove_dir_all(&recovery)?;
        }
        fs::remove_dir_all(&pin.locator.root)?;
        fs::remove_dir_all(&custody_path)?;
        Ok(RestoreFixture {
            f,
            history,
            markers,
            objects,
        })
    }

    #[test]
    fn zero_d1_restores_non_head_repair_at_its_original_logical_paths() -> Result<()> {
        let root = tempfile::tempdir()?;
        let fixture = repaired_history(root.path())?;
        let metadata = fixture.f.verify_metadata(&fixture.history);
        let surviving = metadata.windows()[1..]
            .iter()
            .flat_map(carrack_backup_pack::recovery_v2::shadow::VerifiedWindow::protected_locators)
            .collect::<Vec<_>>();
        let selected =
            discover_fixture(&fixture.f, &fixture.history, &fixture.markers, &surviving)?;
        fs::remove_dir_all(shadow::window_directory(
            &fixture.objects,
            &metadata.windows()[0],
        ))?;
        let output = root.path().join("repaired");
        let results = shadow::restore_chain(&selected, &fixture.f.keys, &fixture.objects, &output)?;
        assert_eq!(
            results
                .iter()
                .map(|r| r.proof_id.as_str())
                .collect::<Vec<_>>(),
            ["proof-3", "proof-2"]
        );
        assert_eq!(
            results[0].logical_membership_root_sha256,
            fixture.history[0]
                .signed
                .marker
                .authority
                .source_manifest_sha256_hex
        );
        let stream = output.join("hyperliquid/raw/realtime/raw-feed/hyperliquid/realtime/v1/recorder/generation-1/shard-0");
        assert_eq!(
            fs::read(stream.join("shard-0-100.sealed"))?,
            vec![b'A'; 8 * 1024]
        );
        assert_eq!(
            fs::read(stream.join("shard-0-110.sealed"))?,
            vec![b'B'; 8 * 1024]
        );
        Ok(())
    }

    #[test]
    fn zero_d1_restores_complete_incremental_chain_using_original_raw_namespace() -> Result<()> {
        let root = tempfile::tempdir()?;
        let fixture = real_history(root.path(), 2)?;
        let selected = discover_fixture(
            &fixture.f,
            &fixture.history,
            &fixture.markers,
            &fixture.f.locators(&fixture.history),
        )?;
        let output = root.path().join("restored");
        let results = shadow::restore_chain(&selected, &fixture.f.keys, &fixture.objects, &output)?;
        assert_eq!(results.len(), 2);
        assert!(
            results
                .iter()
                .all(|r| r.files == 1 && r.logical_bytes == 8 * 1024)
        );
        let stream = output.join("hyperliquid/raw/realtime/raw-feed/hyperliquid/realtime/v1/recorder/generation-1/shard-0");
        assert_eq!(
            fs::read(stream.join("shard-0-100.sealed"))?,
            vec![b'A'; 8 * 1024]
        );
        assert_eq!(
            fs::read(stream.join("shard-0-110.sealed"))?,
            vec![b'B'; 8 * 1024]
        );
        assert!(
            shadow::restore_chain(&selected, &fixture.f.keys, &fixture.objects, &output).is_err()
        );

        // A corrupted later payload cannot publish a partial earlier tree.
        let second = fixture
            .objects
            .join("window-00000000000000000002")
            .join("renamed-D0");
        let mut bytes = fs::read(&second)?;
        *bytes.last_mut().unwrap() ^= 1;
        fs::write(second, bytes)?;
        let failed = root.path().join("failed-restore");
        assert!(
            shadow::restore_chain(&selected, &fixture.f.keys, &fixture.objects, &failed).is_err()
        );
        assert!(!failed.exists());
        Ok(())
    }
}
