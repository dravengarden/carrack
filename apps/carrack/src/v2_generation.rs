//! Hawk's finite v4 data/recovery pack preparation from frozen membership.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, BufWriter, Cursor, Read, Seek as _, Write};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

use anyhow::{Context as _, Result, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use carrack_backup_contract::dataset_policy::PackFormat;
use carrack_backup_index::{LOGICAL_MEMBER_SCHEMA, LogicalMemberRecord};
use carrack_backup_layout::ScalarValue;
use carrack_backup_pack::{
    FrozenPackManifest, FrozenPackMember, MAX_CLOUDFLARE_SEAL_PACK_BYTES, MAX_RECOVERY_MEMBERS,
    MAX_V4_MANIFEST_BYTES, PHYSICAL_PLAN_POLICY_SCHEMA, PackMemberCodec, PackMemberEncoding,
    PackV4Writer, PhysicalPlanPolicy, StreamingPackSealVerifier, V4_PACK_FORMAT_REVISION,
    VerifiedPackSeal, VerifiedSourceSeal, WORKER_MAX_RECOVERY_FOOTER_BYTES, ZSTD_MEMBER_WINDOW_LOG,
    canonical_physical_root_slug, carrenc1_max_plaintext_for_encoded_ceiling,
    logical_pack_path_digest,
    recovery_v2::{
        CheckpointSigningKey, DATA_OBJECT_PLAN_SCHEMA, DataObjectPlan, DataObjectPlanEntry,
        FullObjectPlan, GENERATION_INVENTORY_SCHEMA, GenerationInventoryRecord, InventoryExtent,
        KeyringAnchor, MAX_EXTENT_BYTES, MAX_RECOVERY_INVENTORY_CHUNK_BYTES, MIN_EXTENT_BYTES,
        MemberRange, NATIVE_VERIFICATION_SCHEMA, NATIVE_VERIFIER_REVISION,
        NativeVerificationEvidence, ObjectPlanEntry, ObjectRole, PREPARED_CHECKPOINT_SCHEMA,
        PreparedCheckpoint, RecoveryObjectPlanEntry, SignedPreparedCheckpoint, ZERO_SHA256,
        canonical_json_bytes, extent_member_id, extent_path_digest, full_plan_digest,
        parse_canonical_json, sha256_bytes, validate_base_member_id,
    },
};
use clap::Args;
use rustix::fs::{CWD, Mode, OFlags, RenameFlags, openat, renameat_with};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::v2_pack::{
    MAX_STAGING_BYTES, MIB, open_regular, portable_path, publish_directory, stage_directory,
};
use crate::v2_work_gate::{GateOptions, WorkGate};

const POLICY_SCHEMA: &str = "carrack-hawk-v2-packing-policy/v1";
const PLANNER_REVISION: &str = "carrack-hawk-physical-planner/v1";
const DATA_BUNDLE_SCHEMA: &str = "carrack-v2-prepared-data/v1";
const PREPARED_GENERATION_SCHEMA: &str = "carrack-v2-prepared-generation/v1";
const MAX_RECORD_BYTES: u64 = 1024 * 1024;
const MAX_DOCUMENT_BYTES: u64 = 256 * MIB;
const CANARY_MAX_OBJECTS: usize = 24;

fn canary_plan_bounds(dataset: &str, bytes: u64, objects: usize) -> bool {
    dataset != crate::v2_operator::CANARY
        || (bytes <= 2 * 1024 * MIB && (2..=CANARY_MAX_OBJECTS).contains(&objects))
}

pub(super) const SOURCE_MANIFEST: &str = "source-manifest.jsonl";
pub(super) const INVENTORY: &str = "generation-inventory.jsonl";
pub(super) const DATA_PLAN: &str = "data-object-plan.json";
pub(super) const NATIVE_EVIDENCE: &str = "native-verification.jsonl";
pub(super) const DATA_BUNDLE: &str = "bundle.json";
pub(super) const CHECKPOINT: &str = "prepared-checkpoint.json";
pub(super) const GENERATION_PLAN: &str = "generation-plan.json";

#[derive(Debug, Args)]
pub(super) struct PackOptions {
    /// Explicit frozen dataset.
    #[arg(long)]
    pub(super) dataset: String,
    /// Read-only source tree.
    #[arg(long)]
    pub(super) source_root: PathBuf,
    /// Canonical frozen logical member JSON Lines.
    #[arg(long)]
    pub(super) manifest: PathBuf,
    /// Independently pinned frozen member manifest SHA-256.
    #[arg(long)]
    pub(super) manifest_sha256: String,
    /// New directory for digest-named pack files and data recovery documents.
    #[arg(long)]
    pub(super) output: PathBuf,
    /// Exact frozen Hawk packing policy.
    #[arg(long)]
    pub(super) packing_policy: PathBuf,
    /// Independently pinned packing policy SHA-256.
    #[arg(long)]
    pub(super) packing_policy_sha256: String,
    /// Simulate exact data packs and report conservative recovery bytes.
    #[arg(long)]
    pub(super) dry_plan: bool,
    /// Maximum aggregate local pack bytes in the finite generation.
    #[arg(long, default_value_t = MAX_STAGING_BYTES)]
    pub(super) max_spool_bytes: u64,
    #[command(flatten)]
    pub(super) gate: GateOptions,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct HawkPackingPolicy {
    schema: String,
    dataset_id: String,
    dataset_policy_digest_hex: String,
    pack_format: PackFormat,
    member_zstd_level: u8,
    extent_bytes: u64,
    physical: PhysicalPlanPolicy,
}

impl HawkPackingPolicy {
    fn read(options: &PackOptions) -> Result<Self> {
        let bytes = read_bytes(&options.packing_policy, 64 * 1024)?;
        ensure!(
            sha256_bytes(&bytes) == options.packing_policy_sha256,
            "frozen packing policy SHA-256 mismatch"
        );
        let policy: Self = serde_json::from_slice(&bytes)?;
        policy.validate(&options.dataset)?;
        Ok(policy)
    }

    fn validate(&self, dataset: &str) -> Result<()> {
        let physical = &self.physical;
        ensure!(
            self.schema == POLICY_SCHEMA
                && self.dataset_id == dataset
                && self.pack_format == PackFormat::Carrpkv2MemberCodecsV4
                && matches!(self.member_zstd_level, 1 | 3)
                && (MIN_EXTENT_BYTES..=MAX_EXTENT_BYTES).contains(&self.extent_bytes)
                && physical.schema == PHYSICAL_PLAN_POLICY_SCHEMA
                && physical.planner_revision == PLANNER_REVISION
                && physical.packer_revision == V4_PACK_FORMAT_REVISION
                && valid_digest(&self.dataset_policy_digest_hex)
                && valid_digest(&physical.destination.capability_digest)
                && !physical.destination.generation.is_empty(),
            "invalid frozen v4 packing policy"
        );
        ensure!(
            dataset != crate::v2_operator::CANARY
                || (self.member_zstd_level == 3 && self.extent_bytes == MAX_EXTENT_BYTES),
            "Phase 1 canary requires level-3 member zstd and 512 MiB extents"
        );
        ensure!(
            physical.maximum_pack_bytes <= MAX_CLOUDFLARE_SEAL_PACK_BYTES
                && (1..=physical.maximum_pack_bytes).contains(&physical.target_pack_bytes)
                && (1..=u32::try_from(MAX_RECOVERY_MEMBERS)?)
                    .contains(&physical.maximum_pack_members)
                && physical.standalone_threshold_bytes == self.extent_bytes + 1
                && !physical.honor_standalone_hints
                && (!physical.allow_cross_usage_batch_packs
                    || physical.destination.exact_range_reads),
            "invalid frozen extent or pack geometry"
        );
        ensure!(
            match (
                physical.destination.exact_range_reads,
                physical.destination.maximum_range_bytes
            ) {
                (true, Some(maximum)) =>
                    (1..=physical.destination.maximum_object_bytes).contains(&maximum),
                (false, None) => true,
                _ => false,
            },
            "invalid frozen destination range capability"
        );
        Ok(())
    }

    fn max_pack_bytes(&self) -> Result<u64> {
        let physical = &self.physical;
        let max = carrenc1_max_plaintext_for_encoded_ceiling(
            physical
                .destination
                .maximum_object_bytes
                .min(MAX_CLOUDFLARE_SEAL_PACK_BYTES),
        )?
        .min(physical.maximum_pack_bytes);
        ensure!(
            physical.target_pack_bytes <= max,
            "frozen target exceeds available encoded geometry"
        );
        Ok(max)
    }

    fn encoder_revision(&self) -> String {
        format!(
            "zstd/{}/level-{}/window-log-{ZSTD_MEMBER_WINDOW_LOG}/member-codes-v1",
            zstd::zstd_safe::version_string(),
            self.member_zstd_level
        )
    }
}

pub(super) fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn read_bytes(path: &Path, max: u64) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    open_regular(CWD, path)?
        .take(max + 1)
        .read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= max,
        "recovery document exceeds its byte ceiling"
    );
    Ok(bytes)
}

pub(super) fn read_canonical<T: DeserializeOwned + Serialize>(path: &Path, max: u64) -> Result<T> {
    Ok(parse_canonical_json(&read_bytes(path, max)?)?)
}

pub(super) fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = File::create_new(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn write_canonical<T: Serialize + ?Sized>(path: &Path, value: &T) -> Result<String> {
    let bytes = canonical_json_bytes(value)?;
    write_new(path, &bytes)?;
    Ok(sha256_bytes(&bytes))
}

pub(super) fn write_line<T: Serialize>(output: &mut impl Write, value: &T) -> Result<()> {
    serde_json::to_writer(&mut *output, value)?;
    output.write_all(b"\n")?;
    Ok(())
}

fn read_record<T: Serialize + DeserializeOwned>(
    input: &mut BufReader<impl Read>,
    line: &mut Vec<u8>,
) -> Result<Option<T>> {
    line.clear();
    let read = input
        .by_ref()
        .take(MAX_RECORD_BYTES + 1)
        .read_until(b'\n', line)?;
    if read == 0 {
        return Ok(None);
    }
    ensure!(
        read as u64 <= MAX_RECORD_BYTES && line.last() == Some(&b'\n'),
        "oversized or unterminated canonical JSONL record"
    );
    Ok(Some(parse_canonical_json(&line[..line.len() - 1])?))
}

pub(super) fn read_lines<T: Serialize + DeserializeOwned>(
    reader: impl Read,
    mut visit: impl FnMut(T, &[u8]) -> Result<()>,
) -> Result<()> {
    let mut input = BufReader::new(reader);
    let mut line = Vec::new();
    while let Some(value) = read_record(&mut input, &mut line)? {
        visit(value, &line)?;
    }
    Ok(())
}

pub(super) fn file_sha256(path: &Path) -> Result<String> {
    let mut file = open_regular(CWD, path)?;
    let mut hash = Sha256::new();
    io::copy(&mut file, &mut hash)?;
    Ok(hex::encode(hash.finalize()))
}

#[derive(PartialEq, Eq)]
struct LayoutBoundary {
    provider: String,
    spec: String,
    revision: String,
    schema: String,
    index_partition: Vec<ScalarValue>,
    affinity: Vec<ScalarValue>,
    usage_batch: Vec<ScalarValue>,
}

impl LayoutBoundary {
    fn of(member: &LogicalMemberRecord, cross_batch: bool) -> Self {
        Self {
            provider: member.provider_id.clone(),
            spec: member.layout_spec_digest.clone(),
            revision: member.layout_revision.clone(),
            schema: member.provider_schema_id.clone(),
            index_partition: member.index_partition_tuple.clone(),
            affinity: member.pack_affinity_tuple.clone(),
            usage_batch: if cross_batch {
                Vec::new()
            } else {
                member.usage_batch_tuple.clone()
            },
        }
    }
}

/// Local, immutable data bundle index. The three signed roots are derived
/// from the exact canonical files, not from caller-provided values.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DataBundle {
    pub(super) schema: String,
    pub(super) dataset_id: String,
    pub(super) dataset_policy_digest_hex: String,
    pub(super) packing_policy_sha256: String,
    pub(super) source_manifest_sha256: String,
    pub(super) inventory_sha256: String,
    pub(super) data_plan_sha256: String,
    pub(super) native_verification_sha256: String,
    pub(super) encoder_revision: String,
    pub(super) member_zstd_level: u8,
    pub(super) stored_bytes: u64,
}

impl DataBundle {
    pub(super) fn read(root: &Path, mut gate: Option<&mut WorkGate>) -> Result<Self> {
        let result: Self = read_canonical(&root.join(DATA_BUNDLE), 64 * 1024)?;
        ensure!(
            result.schema == DATA_BUNDLE_SCHEMA
                && valid_digest(&result.dataset_policy_digest_hex)
                && valid_digest(&result.packing_policy_sha256),
            "invalid prepared data bundle"
        );
        canonical_physical_root_slug(&result.dataset_id)?;
        for (name, expected) in [
            (SOURCE_MANIFEST, &result.source_manifest_sha256),
            (INVENTORY, &result.inventory_sha256),
            (DATA_PLAN, &result.data_plan_sha256),
            (NATIVE_EVIDENCE, &result.native_verification_sha256),
        ] {
            let path = root.join(name);
            let actual = if let Some(gate) = gate.as_deref_mut() {
                let mut file = open_regular(CWD, &path)?;
                let mut hash = Sha256::new();
                io::copy(&mut gate.reader(&mut file), &mut hash)?;
                hex::encode(hash.finalize())
            } else {
                file_sha256(&path)?
            };
            ensure!(
                actual == *expected,
                "prepared data bundle document digest mismatch"
            );
        }
        ensure!(
            matches!(result.member_zstd_level, 1 | 3)
                && (result.dataset_id != crate::v2_operator::CANARY
                    || result.member_zstd_level == 3)
                && !result.encoder_revision.is_empty(),
            "invalid encoder lineage"
        );
        Ok(result)
    }
}

/// Frozen generation plan including independently built recovery objects.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct PreparedGeneration {
    pub(super) schema: String,
    pub(super) dataset_id: String,
    pub(super) generation_seq: u64,
    pub(super) dataset_policy_digest_hex: String,
    pub(super) signed_checkpoint_b64: String,
    pub(super) ed25519_verify_public_key_b64: String,
    pub(super) object_plan: FullObjectPlan,
    pub(super) frozen_plan_digest_hex: String,
    pub(super) stored_bytes: u64,
}

impl PreparedGeneration {
    pub(super) fn read(root: &Path) -> Result<Self> {
        let result: Self = read_canonical(&root.join(GENERATION_PLAN), 16 * MIB)?;
        ensure!(
            result.schema == PREPARED_GENERATION_SCHEMA
                && valid_digest(&result.dataset_policy_digest_hex)
                && full_plan_digest(&result.object_plan)? == result.frozen_plan_digest_hex,
            "invalid frozen generation plan"
        );
        let stored_bytes = result.object_plan.iter().try_fold(0_u64, |total, entry| {
            total
                .checked_add(entry.plaintext_bytes())
                .context("frozen plan byte overflow")
        })?;
        ensure!(
            stored_bytes == result.stored_bytes
                && stored_bytes <= MAX_STAGING_BYTES
                && canary_plan_bounds(&result.dataset_id, stored_bytes, result.object_plan.len()),
            "frozen plan exceeds the finite generation byte or object ceiling"
        );
        let signed = result.checkpoint()?;
        ensure!(
            signed.checkpoint.dataset_id == result.dataset_id
                && signed.checkpoint.generation_seq == result.generation_seq
                && DataObjectPlan::from_full_plan(&result.object_plan)?.physical_plan_root()?
                    == signed.checkpoint.physical_plan_root,
            "frozen generation plan differs from prepared checkpoint"
        );
        Ok(result)
    }

    pub(super) fn checkpoint(&self) -> Result<SignedPreparedCheckpoint> {
        let bytes =
            carrack_backup_pack::recovery_v2::decode_canonical_base64(&self.signed_checkpoint_b64)?;
        let signed: SignedPreparedCheckpoint = parse_canonical_json(&bytes)?;
        signed.verify(&self.ed25519_verify_public_key_b64)?;
        Ok(signed)
    }
}

pub(super) fn pack_path(root: &Path, digest: &str) -> PathBuf {
    root.join("packs").join(format!("{digest}.carrpk"))
}

pub(super) fn manifest_path(root: &Path, digest: &str) -> PathBuf {
    root.join("manifests").join(format!("{digest}.json"))
}

pub(super) fn frames_path(root: &Path, digest: &str) -> PathBuf {
    root.join("frames").join(format!("{digest}.json"))
}

fn make_pack_dirs(root: &Path) -> Result<()> {
    for directory in ["packs", "manifests", "frames"] {
        fs::create_dir(root.join(directory))?;
    }
    Ok(())
}

struct FileRange {
    file: File,
    offset: u64,
    remaining: u64,
}

impl FileRange {
    fn new(file: &File, offset: u64, length: u64) -> Result<Self> {
        Ok(Self {
            file: file.try_clone()?,
            offset,
            remaining: length,
        })
    }
}

impl Read for FileRange {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let limit = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(buffer.len());
        let read = self.file.read_at(&mut buffer[..limit], self.offset)?;
        self.offset += read as u64;
        self.remaining -= read as u64;
        Ok(read)
    }
}

enum Payload {
    Range(FileRange),
    Compressed(File),
    Memory(Cursor<Vec<u8>>),
}

impl Read for Payload {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Range(range) => range.read(buffer),
            Self::Compressed(file) => file.read(buffer),
            Self::Memory(content) => content.read(buffer),
        }
    }
}

struct Compressor {
    level: i32,
    bulk: zstd::bulk::Compressor<'static>,
}

impl Compressor {
    fn new(level: u8) -> Result<Self> {
        let mut bulk = zstd::bulk::Compressor::new(i32::from(level))?;
        bulk.set_parameter(zstd::zstd_safe::CParameter::WindowLog(
            ZSTD_MEMBER_WINDOW_LOG,
        ))?;
        Ok(Self {
            level: i32::from(level),
            bulk,
        })
    }

    fn prepare(
        &mut self,
        file: &File,
        offset: u64,
        length: u64,
        whole: &mut Sha256,
        scratch: &Path,
        gate: &mut WorkGate,
    ) -> Result<(String, PackMemberEncoding, Payload)> {
        let range = FileRange::new(file, offset, length)?;
        let mut source = BufReader::new(gate.reader(range));
        let mut hash = Sha256::new();
        let raw = length < 64 || already_compressed(source.fill_buf()?);
        if length <= MIB {
            let mut plain = Vec::with_capacity(usize::try_from(length)?);
            source.read_to_end(&mut plain)?;
            ensure!(plain.len() as u64 == length, "source member ended early");
            whole.update(&plain);
            let sha = sha256_bytes(&plain);
            if !raw {
                let stored = self.bulk.compress(&plain)?;
                if stored.len() as u64 <= length * 95 / 100 {
                    return Ok((
                        sha,
                        compressed_encoding(&stored),
                        Payload::Memory(Cursor::new(stored)),
                    ));
                }
            }
            return Ok((
                sha,
                raw_encoding(length),
                Payload::Memory(Cursor::new(plain)),
            ));
        }
        let mut scratch_bytes = vec![0; 256 * 1024];
        let mut encoder = if raw {
            None
        } else {
            let mut encoder =
                zstd::stream::write::Encoder::new(tempfile::tempfile_in(scratch)?, self.level)?;
            encoder.window_log(ZSTD_MEMBER_WINDOW_LOG)?;
            encoder.include_contentsize(false)?;
            Some(encoder)
        };
        let mut seen = 0_u64;
        loop {
            let read = source.read(&mut scratch_bytes)?;
            if read == 0 {
                break;
            }
            let bytes = &scratch_bytes[..read];
            seen += read as u64;
            whole.update(bytes);
            hash.update(bytes);
            if let Some(encoder) = &mut encoder {
                encoder.write_all(bytes)?;
            }
        }
        ensure!(seen == length, "source extent ended early");
        let sha = hex::encode(hash.finalize());
        drop(source);
        if let Some(encoder) = encoder {
            let mut spool = encoder.finish()?;
            let stored = spool.metadata()?.len();
            if stored <= length * 95 / 100 {
                spool.rewind()?;
                let mut hash = Sha256::new();
                io::copy(&mut gate.reader(&mut spool), &mut hash)?;
                spool.rewind()?;
                return Ok((
                    sha,
                    PackMemberEncoding {
                        codec: PackMemberCodec::Zstd,
                        stored_bytes: stored,
                        stored_sha256: Some(hex::encode(hash.finalize())),
                    },
                    Payload::Compressed(spool),
                ));
            }
        }
        Ok((
            sha,
            raw_encoding(length),
            Payload::Range(FileRange::new(file, offset, length)?),
        ))
    }
}

fn raw_encoding(length: u64) -> PackMemberEncoding {
    PackMemberEncoding {
        codec: PackMemberCodec::Raw,
        stored_bytes: length,
        stored_sha256: None,
    }
}

fn compressed_encoding(bytes: &[u8]) -> PackMemberEncoding {
    PackMemberEncoding {
        codec: PackMemberCodec::Zstd,
        stored_bytes: bytes.len() as u64,
        stored_sha256: Some(sha256_bytes(bytes)),
    }
}

fn already_compressed(prefix: &[u8]) -> bool {
    [
        b"\x28\xb5\x2f\xfd".as_slice(),
        b"\x1f\x8b",
        b"PK\x03\x04",
        b"BZh",
        b"\xfd7zXZ\x00",
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
    ]
    .iter()
    .any(|magic| prefix.starts_with(magic))
}

struct VerifyingReader<R> {
    inner: R,
    verifier: StreamingPackSealVerifier,
}

impl<R: Read> Read for VerifyingReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let read = self.inner.read(buffer)?;
        self.verifier
            .update(&buffer[..read])
            .map_err(io::Error::other)?;
        Ok(read)
    }
}

/// Re-reads the finished pack and checks every logical/stored member plus
/// the whole-pack and CARRENC1 frame commitments in one bounded pass.
pub(super) fn native_verify_pack(
    file: &mut File,
    manifest: &FrozenPackManifest,
    gate: &mut WorkGate,
) -> Result<(VerifiedPackSeal, VerifiedSourceSeal)> {
    gate.checkpoint()?;
    ensure!(
        file.metadata()?.len() == manifest.expected_pack_bytes,
        "finished pack length differs from manifest"
    );
    file.rewind()?;
    let mut reader = VerifyingReader {
        inner: gate.reader(&mut *file),
        verifier: StreamingPackSealVerifier::new_native(
            manifest.clone(),
            MAX_CLOUDFLARE_SEAL_PACK_BYTES,
            WORKER_MAX_RECOVERY_FOOTER_BYTES,
        )?,
    };
    let frames = VerifiedSourceSeal::from_reader(&mut reader, "hawk-local-pack")?;
    let seal = reader.verifier.finish()?;
    ensure!(
        frames.plaintext_sha256_hex() == seal.pack_sha256
            && frames.plaintext_total_bytes() == seal.pack_bytes,
        "native frame and pack verification differ"
    );
    Ok((seal, frames))
}

struct PackDraft {
    writer: PackV4Writer<BufWriter<File>>,
    path: PathBuf,
    first_member: u64,
}

struct PackOutput<'a> {
    root: &'a Path,
    role: ObjectRole,
    target_bytes: u64,
    max_pack_bytes: u64,
    max_members: usize,
    max_objects: usize,
    max_spool_bytes: u64,
    stored_bytes: u64,
    next_member: u64,
    draft: Option<PackDraft>,
    entries: Vec<ObjectPlanEntry>,
    native: Vec<NativeVerificationEvidence>,
}

impl<'a> PackOutput<'a> {
    fn new(
        root: &'a Path,
        role: ObjectRole,
        target_bytes: u64,
        max_pack_bytes: u64,
        max_members: usize,
        max_spool_bytes: u64,
    ) -> Result<Self> {
        make_pack_dirs(root)?;
        Ok(Self {
            root,
            role,
            target_bytes,
            max_pack_bytes,
            max_members,
            max_objects: usize::MAX,
            max_spool_bytes,
            stored_bytes: 0,
            next_member: 0,
            draft: None,
            entries: Vec::new(),
            native: Vec::new(),
        })
    }

    fn append(
        &mut self,
        member: &FrozenPackMember,
        mut input: impl Read,
        gate: &mut WorkGate,
    ) -> Result<()> {
        ensure!(
            self.next_member < (8 * MAX_RECOVERY_MEMBERS) as u64,
            "finite generation exceeds member ceiling"
        );
        loop {
            if self.draft.is_none() {
                ensure!(
                    self.entries.len() < self.max_objects,
                    "finite pack object ceiling exceeded"
                );
                gate.checkpoint()?;
                let path = self.root.join(".building.carrpk");
                let output = BufWriter::with_capacity(256 * 1024, File::create_new(&path)?);
                let ceiling = self.max_pack_bytes.min(
                    self.max_spool_bytes
                        .checked_sub(self.stored_bytes)
                        .context("finite spool exhausted")?,
                );
                self.draft = Some(PackDraft {
                    writer: PackV4Writer::new(output, ceiling, self.max_members)?,
                    path,
                    first_member: self.next_member,
                });
            }
            let draft = self.draft.as_mut().context("open pack draft")?;
            if draft.writer.try_append(member, gate.reader(&mut input))? {
                self.next_member += 1;
                if draft.writer.pack_bytes()? >= self.target_bytes {
                    self.finish_current(gate)?;
                }
                return Ok(());
            }
            ensure!(
                draft.writer.member_count() > 0,
                "member does not fit the frozen pack or spool limits"
            );
            self.finish_current(gate)?;
        }
    }

    fn finish_current(&mut self, gate: &mut WorkGate) -> Result<()> {
        let Some(draft) = self.draft.take() else {
            return Ok(());
        };
        let (mut output, manifest) = draft.writer.finish()?;
        output.flush()?;
        output.get_ref().sync_all()?;
        drop(output);
        let (seal, frames) =
            native_verify_pack(&mut open_regular(CWD, &draft.path)?, &manifest, gate)?;
        self.stored_bytes = self
            .stored_bytes
            .checked_add(seal.pack_bytes)
            .context("spool byte overflow")?;
        ensure!(
            self.stored_bytes <= self.max_spool_bytes,
            "finite spool exceeded ceiling"
        );
        let digest = &seal.pack_sha256;
        let manifest_digest = write_canonical(&manifest_path(self.root, digest), &manifest)?;
        let frame_hashes: Vec<_> = frames.frame_sha256s().iter().map(hex::encode).collect();
        write_canonical(&frames_path(self.root, digest), &frame_hashes)?;
        renameat_with(
            CWD,
            &draft.path,
            CWD,
            pack_path(self.root, digest),
            RenameFlags::NOREPLACE,
        )?;
        let ordinal = format!("{}{}", self.role.ordinal_prefix(), self.entries.len());
        let entry = match self.role {
            ObjectRole::Data => {
                self.native.push(NativeVerificationEvidence {
                    schema: NATIVE_VERIFICATION_SCHEMA.to_owned(),
                    ordinal: ordinal.clone(),
                    plaintext_sha256_hex: digest.clone(),
                    plaintext_bytes: seal.pack_bytes,
                    frozen_manifest_sha256_hex: manifest_digest.clone(),
                    footer_sha256_hex: seal.footer_sha256,
                    member_count: seal.member_count,
                    logical_bytes: seal.member_bytes,
                    frame_manifest_digest_hex: frames.frame_manifest_digest_hex().to_owned(),
                    packer_revision: V4_PACK_FORMAT_REVISION.to_owned(),
                    native_verifier_revision: NATIVE_VERIFIER_REVISION.to_owned(),
                });
                ObjectPlanEntry::Data(DataObjectPlanEntry {
                    ordinal,
                    plaintext_sha256_hex: digest.clone(),
                    plaintext_bytes: seal.pack_bytes,
                    wire_version: 4,
                    member_range: MemberRange {
                        first_member_ordinal: draft.first_member,
                        member_count: seal.member_count,
                        frozen_manifest_sha256_hex: manifest_digest,
                    },
                    frame_manifest_digest_hex: frames.frame_manifest_digest_hex().to_owned(),
                })
            }
            ObjectRole::Recovery => ObjectPlanEntry::Recovery(RecoveryObjectPlanEntry {
                ordinal,
                plaintext_sha256_hex: digest.clone(),
                plaintext_bytes: seal.pack_bytes,
                wire_version: 4,
                frozen_manifest_sha256_hex: manifest_digest,
                frame_manifest_digest_hex: frames.frame_manifest_digest_hex().to_owned(),
            }),
        };
        entry.validate()?;
        self.entries.push(entry);
        Ok(())
    }
}

struct DataPreparation<'a> {
    policy: HawkPackingPolicy,
    output: PackOutput<'a>,
    compressor: Compressor,
    boundary: Option<LayoutBoundary>,
    paths: HashSet<String>,
    ids: HashSet<String>,
}

impl DataPreparation<'_> {
    fn add_file(
        &mut self,
        record: &LogicalMemberRecord,
        source_dataset_id: &str,
        file: &File,
        gate: &mut WorkGate,
    ) -> Result<GenerationInventoryRecord> {
        ensure!(
            record.schema == LOGICAL_MEMBER_SCHEMA
                && record.source_dataset_id == source_dataset_id
                && valid_digest(&record.sha256),
            "frozen member dataset, schema or digest mismatch"
        );
        validate_base_member_id(&record.logical_member_id)?;
        portable_path(&record.logical_path)?;
        ensure!(
            self.paths.len() < 8 * MAX_RECOVERY_MEMBERS
                && self.paths.insert(record.logical_path.clone())
                && self.ids.insert(record.logical_member_id.clone()),
            "duplicate source path or member identity, or finite member limit"
        );
        let boundary =
            LayoutBoundary::of(record, self.policy.physical.allow_cross_usage_batch_packs);
        if self.boundary.as_ref() != Some(&boundary) {
            self.output.finish_current(gate)?;
            self.boundary = Some(boundary);
        }
        ensure!(
            file.metadata()?.len() == record.bytes,
            "frozen source length changed"
        );
        let extent_bytes = self.policy.extent_bytes;
        let split = record.bytes > extent_bytes;
        let count = record.bytes.div_ceil(extent_bytes).max(1);
        ensure!(
            count <= (8 * MAX_RECOVERY_MEMBERS) as u64,
            "too many extents in finite generation"
        );
        let first_member_ordinal = self.output.next_member;
        let mut whole = Sha256::new();
        let mut extents = Vec::new();
        let mut offset = 0_u64;
        for index in 0..count {
            let length = (record.bytes - offset).min(extent_bytes);
            let (sha256, encoding, payload) = self.compressor.prepare(
                file,
                offset,
                length,
                &mut whole,
                self.output.root,
                gate,
            )?;
            let (id, path_digest) = if split {
                let index = u32::try_from(index)?;
                let id = extent_member_id(&record.logical_member_id, index)?;
                extents.push(InventoryExtent {
                    index,
                    offset,
                    length,
                    logical_member_id: id.clone(),
                    sha256: sha256.clone(),
                });
                (
                    id,
                    extent_path_digest(&record.logical_path, offset, length)?,
                )
            } else {
                (
                    record.logical_member_id.clone(),
                    logical_pack_path_digest(&record.logical_path)?,
                )
            };
            self.output.append(
                &FrozenPackMember {
                    logical_member_id: id,
                    logical_path_digest: path_digest,
                    length,
                    sha256,
                    encoding: Some(encoding),
                },
                payload,
                gate,
            )?;
            offset += length;
        }
        ensure!(
            offset == record.bytes
                && file.metadata()?.len() == record.bytes
                && hex::encode(whole.finalize()) == record.sha256,
            "source file SHA-256 or length changed during extent packing"
        );
        let inventory = GenerationInventoryRecord {
            schema: GENERATION_INVENTORY_SCHEMA.to_owned(),
            base_member_id: record.logical_member_id.clone(),
            path: record.logical_path.clone(),
            total_length: record.bytes,
            whole_file_sha256: record.sha256.clone(),
            extent_bytes,
            first_member_ordinal,
            extents,
        };
        inventory.validate()?;
        Ok(inventory)
    }
}

pub(super) async fn prepare(options: PackOptions) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        let mut gate = WorkGate::new(&options.gate)?;
        prepare_with_gate(&options, &mut gate)
    })
    .await?
}

fn prepare_with_gate(options: &PackOptions, gate: &mut WorkGate) -> Result<()> {
    canonical_physical_root_slug(&options.dataset)?;
    ensure!(
        (1..=MAX_STAGING_BYTES).contains(&options.max_spool_bytes)
            && valid_digest(&options.manifest_sha256),
        "invalid finite spool or manifest digest"
    );
    let policy = HawkPackingPolicy::read(options)?;
    let output_parent = options
        .output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    ensure!(
        !output_parent
            .canonicalize()?
            .starts_with(options.source_root.canonicalize()?),
        "pack output must be outside the read-only source"
    );
    let source = openat(
        CWD,
        &options.source_root,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    gate.checkpoint()?;
    let pending = stage_directory(&options.output)?;
    let (metadata, plan, member_count) = prepare_data_into(
        pending.path(),
        policy,
        &DataLimits {
            max_spool_bytes: options.max_spool_bytes,
            max_data_objects: usize::MAX,
            source_dataset_id: &options.dataset,
            manifest_sha256: &options.manifest_sha256,
            packing_policy_sha256: &options.packing_policy_sha256,
        },
        open_regular(CWD, &options.manifest)?,
        |record| {
            let path = portable_path(&record.logical_path)?;
            open_regular(&source, path)
                .with_context(|| format!("open frozen member {}", path.display()))
        },
        gate,
    )?;
    let bundle_digest = file_sha256(&pending.path().join(DATA_BUNDLE))?;
    if options.dry_plan {
        let recovery_upper_bound = [SOURCE_MANIFEST, INVENTORY, DATA_PLAN, NATIVE_EVIDENCE]
            .iter()
            .try_fold(MIB, |total, name| -> Result<u64> {
                total
                    .checked_add(fs::metadata(pending.path().join(name))?.len())
                    .context("recovery bound overflow")
            })?;
        println!(
            "{}",
            serde_json::json!({"data_packs": plan.entries.len(), "members": member_count, "data_stored_bytes": metadata.stored_bytes, "recovery_upper_bound_bytes": recovery_upper_bound, "stored_bytes": metadata.stored_bytes + recovery_upper_bound})
        );
    } else {
        crate::v2_pack::sync_tree(pending.path())?;
        publish_directory(&pending, &options.output)?;
        println!(
            "{}",
            serde_json::json!({"bundle_sha256": bundle_digest, "data_packs": plan.entries.len(), "stored_bytes": metadata.stored_bytes, "output": options.output})
        );
    }
    Ok(())
}

struct DataLimits<'a> {
    max_spool_bytes: u64,
    max_data_objects: usize,
    source_dataset_id: &'a str,
    manifest_sha256: &'a str,
    packing_policy_sha256: &'a str,
}

fn prepare_data_into(
    root: &Path,
    policy: HawkPackingPolicy,
    limits: &DataLimits<'_>,
    manifest: impl Read,
    mut open_member: impl FnMut(&LogicalMemberRecord) -> Result<File>,
    gate: &mut WorkGate,
) -> Result<(DataBundle, DataObjectPlan, u64)> {
    let max_pack_bytes = policy.max_pack_bytes()?;
    let mut data = DataPreparation {
        compressor: Compressor::new(policy.member_zstd_level)?,
        output: PackOutput::new(
            root,
            ObjectRole::Data,
            policy.physical.target_pack_bytes,
            max_pack_bytes,
            usize::try_from(policy.physical.maximum_pack_members)?,
            limits.max_spool_bytes,
        )?,
        policy,
        boundary: None,
        ids: HashSet::new(),
        paths: HashSet::new(),
    };
    data.output.max_objects = limits.max_data_objects;
    let mut source_manifest = BufWriter::new(File::create_new(root.join(SOURCE_MANIFEST))?);
    let mut inventory = BufWriter::new(File::create_new(root.join(INVENTORY))?);
    let mut manifest_hash = Sha256::new();
    read_lines::<LogicalMemberRecord>(manifest, |record, bytes| {
        gate.account_metadata_read(bytes.len())?;
        manifest_hash.update(bytes);
        source_manifest.write_all(bytes)?;
        let file = open_member(&record)?;
        let result = data.add_file(&record, limits.source_dataset_id, &file, gate)?;
        write_line(&mut inventory, &result)
    })?;
    ensure!(
        !data.paths.is_empty() && hex::encode(manifest_hash.finalize()) == limits.manifest_sha256,
        "empty or changed frozen source manifest"
    );
    data.output.finish_current(gate)?;
    flush_document(source_manifest)?;
    flush_document(inventory)?;
    let plan = DataObjectPlan {
        schema: DATA_OBJECT_PLAN_SCHEMA.to_owned(),
        entries: data
            .output
            .entries
            .into_iter()
            .map(|entry| match entry {
                ObjectPlanEntry::Data(entry) => entry,
                ObjectPlanEntry::Recovery(_) => unreachable!("data output role"),
            })
            .collect(),
    };
    plan.validate()?;
    let plan_digest = write_canonical(&root.join(DATA_PLAN), &plan)?;
    let mut evidence = BufWriter::new(File::create_new(root.join(NATIVE_EVIDENCE))?);
    for record in &data.output.native {
        write_line(&mut evidence, record)?;
    }
    flush_document(evidence)?;
    let metadata = DataBundle {
        schema: DATA_BUNDLE_SCHEMA.to_owned(),
        dataset_id: data.policy.dataset_id.clone(),
        dataset_policy_digest_hex: data.policy.dataset_policy_digest_hex.clone(),
        packing_policy_sha256: limits.packing_policy_sha256.to_owned(),
        source_manifest_sha256: limits.manifest_sha256.to_owned(),
        inventory_sha256: file_sha256(&root.join(INVENTORY))?,
        data_plan_sha256: plan_digest,
        native_verification_sha256: file_sha256(&root.join(NATIVE_EVIDENCE))?,
        encoder_revision: data.policy.encoder_revision(),
        member_zstd_level: data.policy.member_zstd_level,
        stored_bytes: data.output.stored_bytes,
    };
    write_canonical(&root.join(DATA_BUNDLE), &metadata)?;
    Ok((metadata, plan, data.output.next_member))
}

fn flush_document(mut writer: BufWriter<File>) -> Result<()> {
    writer.flush()?;
    writer.get_ref().sync_all()?;
    Ok(())
}

pub(super) fn load_generation_inventory(
    root: &Path,
    dataset: &str,
    gate: Option<&mut WorkGate>,
) -> Result<Vec<GenerationInventoryRecord>> {
    load_inventory(root, dataset, None, gate)
}

/// Shadow recovery verifies the original registered raw dataset and stream,
/// not the distinct shadow archive ID. The legacy inventory reader keeps
/// its original exact dataset check.
#[allow(
    dead_code,
    reason = "P2-06 uses the independently anchored original stream mapping"
)]
pub(crate) fn load_shadow_generation_inventory(
    root: &Path,
    scope: &hyperliquid_provider::realtime_backup_layout::RawStreamScope,
    gate: Option<&mut WorkGate>,
) -> Result<Vec<GenerationInventoryRecord>> {
    scope.validate()?;
    load_inventory(root, &scope.source_dataset_id, Some(scope), gate)
}

fn load_inventory(
    root: &Path,
    dataset: &str,
    shadow: Option<&hyperliquid_provider::realtime_backup_layout::RawStreamScope>,
    mut gate: Option<&mut WorkGate>,
) -> Result<Vec<GenerationInventoryRecord>> {
    let mut source = BufReader::new(open_regular(CWD, &root.join(SOURCE_MANIFEST))?);
    let mut inventory_input = BufReader::new(open_regular(CWD, &root.join(INVENTORY))?);
    let mut source_line = Vec::new();
    let mut inventory_line = Vec::new();
    let mut inventory = Vec::new();
    let mut next = 0_u64;
    // Source layout records can be much larger than the inventory. Verify
    // them in lockstep without materializing a second complete namespace.
    while let Some(record) =
        read_record::<GenerationInventoryRecord>(&mut inventory_input, &mut inventory_line)?
    {
        let logical = read_record::<LogicalMemberRecord>(&mut source, &mut source_line)?
            .context("extra inventory file")?;
        if let Some(gate) = gate.as_deref_mut() {
            gate.account_metadata_read(source_line.len() + inventory_line.len())?;
        }
        record.validate()?;
        if let Some(scope) = shadow {
            use hyperliquid_provider::realtime_backup_layout::RAW_SCHEMA;
            let prefix = format!("hyperliquid/raw/realtime/{}/", scope.stream_id);
            let original = logical
                .logical_path
                .strip_prefix(&prefix)
                .context("shadow inventory escaped its original raw stream")?;
            ensure!(
                logical.provider_id == "hyperliquid"
                    && logical.provider_schema_id == RAW_SCHEMA
                    && logical.layout_revision == scope.layout_spec_ref
                    && logical.physical_format == "opaque"
                    && scope.logical_path(original)? == logical.logical_path
                    && record.extent_bytes == MAX_EXTENT_BYTES,
                "shadow inventory differs from its frozen provider scope or extent geometry"
            );
        }
        ensure!(
            logical.schema == LOGICAL_MEMBER_SCHEMA
                && logical.source_dataset_id == dataset
                && record.first_member_ordinal == next
                && record.base_member_id == logical.logical_member_id
                && record.path == logical.logical_path
                && record.total_length == logical.bytes
                && record.whole_file_sha256 == logical.sha256,
            "generation inventory differs from frozen source manifest"
        );
        next = next
            .checked_add(record.member_count())
            .context("generation member count overflow")?;
        ensure!(
            next <= (8 * MAX_RECOVERY_MEMBERS) as u64,
            "finite inventory member ceiling exceeded"
        );
        inventory.push(record);
    }
    ensure!(
        !inventory.is_empty()
            && read_record::<LogicalMemberRecord>(&mut source, &mut source_line)?.is_none(),
        "inventory is missing frozen files"
    );
    let mut ids = HashSet::new();
    let mut paths = HashSet::new();
    for record in &inventory {
        ensure!(
            ids.insert(record.base_member_id.as_str()) && paths.insert(record.path.as_str()),
            "duplicate inventory path or identity"
        );
    }
    for path in &paths {
        for (index, _) in path.match_indices('/') {
            ensure!(
                !paths.contains(&path[..index]),
                "inventory contains a file/directory path conflict"
            );
        }
    }
    Ok(inventory)
}

pub(super) struct InventoryCursor<'a> {
    inventory: &'a [GenerationInventoryRecord],
    pub(super) file_index: usize,
    pub(super) extent_index: usize,
    pub(super) member_ordinal: u64,
}

impl<'a> InventoryCursor<'a> {
    pub(super) fn new(inventory: &'a [GenerationInventoryRecord]) -> Self {
        Self {
            inventory,
            file_index: 0,
            extent_index: 0,
            member_ordinal: 0,
        }
    }

    pub(super) fn current(&self) -> Result<&'a GenerationInventoryRecord> {
        self.inventory
            .get(self.file_index)
            .context("pack has extra members")
    }

    pub(super) fn consume(&mut self, member: &FrozenPackMember) -> Result<()> {
        let file = self.current()?;
        file.verify_member(self.extent_index, member)?;
        self.member_ordinal += 1;
        if self.extent_index as u64 + 1 == file.member_count() {
            self.file_index += 1;
            self.extent_index = 0;
        } else {
            self.extent_index += 1;
        }
        Ok(())
    }

    pub(super) fn finish(&self) -> Result<()> {
        ensure!(
            self.file_index == self.inventory.len() && self.extent_index == 0,
            "data packs omit frozen inventory members"
        );
        Ok(())
    }
}

pub(super) fn read_frozen_manifest(
    root: &Path,
    entry: &ObjectPlanEntry,
) -> Result<FrozenPackManifest> {
    let manifest: FrozenPackManifest = read_canonical(
        &manifest_path(root, entry.plaintext_sha256_hex()),
        MAX_V4_MANIFEST_BYTES,
    )?;
    entry.verify_manifest(&manifest)?;
    Ok(manifest)
}

pub(super) fn read_frame_hashes(root: &Path, entry: &ObjectPlanEntry) -> Result<Vec<String>> {
    let hashes: Vec<String> =
        read_canonical(&frames_path(root, entry.plaintext_sha256_hex()), 256 * 1024)?;
    let parsed = hashes
        .iter()
        .map(|digest| {
            let mut bytes = [0; 32];
            ensure!(valid_digest(digest), "invalid frame digest");
            hex::decode_to_slice(digest, &mut bytes)?;
            Ok(bytes)
        })
        .collect::<Result<Vec<_>>>()?;
    let digest = carrack_backup_pack::carrenc1_frame_manifest_digest(
        entry.plaintext_sha256_hex(),
        entry.plaintext_bytes(),
        &parsed,
    )?;
    ensure!(
        digest == entry.frame_manifest_digest_hex(),
        "frame manifest commitment mismatch"
    );
    Ok(hashes)
}

pub(super) fn load_native_evidence(root: &Path) -> Result<Vec<NativeVerificationEvidence>> {
    let mut evidence = Vec::new();
    read_lines::<NativeVerificationEvidence>(
        open_regular(CWD, &root.join(NATIVE_EVIDENCE))?,
        |entry, _| {
            evidence.push(entry);
            Ok(())
        },
    )?;
    Ok(evidence)
}

fn verify_data_bundle(
    root: &Path,
    bundle: &DataBundle,
    plan: &DataObjectPlan,
    gate: &mut WorkGate,
) -> Result<()> {
    let inventory = load_generation_inventory(root, &bundle.dataset_id, Some(gate))?;
    verify_data_packs(root, bundle, plan, &inventory, gate)
}

fn verify_data_packs(
    root: &Path,
    bundle: &DataBundle,
    plan: &DataObjectPlan,
    inventory: &[GenerationInventoryRecord],
    gate: &mut WorkGate,
) -> Result<()> {
    let evidence = load_native_evidence(root)?;
    let mut cursor = InventoryCursor::new(inventory);
    ensure!(
        evidence.len() == plan.entries.len(),
        "data packs lack one-to-one native evidence"
    );
    let mut stored_bytes = 0_u64;
    for (data, evidence) in plan.entries.iter().zip(&evidence) {
        let entry = ObjectPlanEntry::Data(data.clone());
        let manifest = read_frozen_manifest(root, &entry)?;
        evidence.verify(&entry, &manifest)?;
        let hashes = read_frame_hashes(root, &entry)?;
        ensure!(
            cursor.member_ordinal == data.member_range.first_member_ordinal,
            "data pack inventory member range drift"
        );
        for member in &manifest.members {
            cursor.consume(member)?;
        }
        let (seal, frames) = native_verify_pack(
            &mut open_regular(CWD, &pack_path(root, entry.plaintext_sha256_hex()))?,
            &manifest,
            gate,
        )?;
        ensure!(
            seal.footer_sha256 == evidence.footer_sha256_hex
                && frames.frame_manifest_digest_hex() == entry.frame_manifest_digest_hex()
                && frames.frame_sha256s().iter().map(hex::encode).eq(hashes),
            "native pack verification or frame evidence drift"
        );
        stored_bytes = stored_bytes
            .checked_add(entry.plaintext_bytes())
            .context("stored bytes overflow")?;
    }
    cursor.finish()?;
    ensure!(
        stored_bytes == bundle.stored_bytes
            && plan.physical_plan_root()? == bundle.data_plan_sha256,
        "data bundle plan or stored byte mismatch"
    );
    Ok(())
}

#[derive(Debug, Args)]
pub(super) struct PrepareCheckpointOptions {
    /// Prepared data bundle directory.
    #[arg(long)]
    pub(super) data_bundle: PathBuf,
    /// Independently pinned bundle.json SHA-256.
    #[arg(long)]
    pub(super) data_bundle_sha256: String,
    /// New directory for signed checkpoint, recovery packs and complete plan.
    #[arg(long)]
    pub(super) output: PathBuf,
    /// Canonical independently escrowed metadata-only anchor.
    #[arg(long)]
    pub(super) keyring_anchor: PathBuf,
    /// Private 32-byte Ed25519 signing seed file.
    #[arg(long)]
    pub(super) signing_key: PathBuf,
    /// Generation sequence reserved by the subsequent Control operation.
    #[arg(long, default_value_t = 1)]
    pub(super) generation_seq: u64,
    /// Exact predecessor signed checkpoint digest.
    #[arg(long, default_value = ZERO_SHA256)]
    pub(super) predecessor_checkpoint_sha256: String,
    #[command(flatten)]
    pub(super) gate: GateOptions,
}

pub(super) fn signing_key_mode_allowed(in_credentials_dir: bool, uid: u32, mode: u32) -> bool {
    mode.trailing_zeros() >= 6
        || (in_credentials_dir && uid == 0 && matches!(mode & 0o7777, 0o400 | 0o440))
}

pub(super) fn read_signing_key(path: &Path) -> Result<CheckpointSigningKey> {
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
    let mut file = open_regular(CWD, path)?;
    let meta = file.metadata()?;
    let in_credentials_dir = std::env::var_os("CREDENTIALS_DIRECTORY")
        .is_some_and(|dir| path.parent() == Some(Path::new(&dir)));
    ensure!(
        signing_key_mode_allowed(in_credentials_dir, meta.uid(), meta.permissions().mode()),
        "checkpoint signing seed must be owner-private"
    );
    let mut seed = Zeroizing::new([0_u8; 32]);
    file.read_exact(seed.as_mut())?;
    ensure!(
        file.read(&mut [0])? == 0,
        "checkpoint signing seed must be exactly 32 bytes"
    );
    Ok(CheckpointSigningKey::from_bytes(&seed))
}

pub(super) async fn prepare_checkpoint(options: PrepareCheckpointOptions) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        let mut gate = WorkGate::new(&options.gate)?;
        prepare_checkpoint_with_gate(&options, &mut gate)
    })
    .await?
}

fn prepare_checkpoint_with_gate(
    options: &PrepareCheckpointOptions,
    gate: &mut WorkGate,
) -> Result<()> {
    ensure!(
        file_sha256(&options.data_bundle.join(DATA_BUNDLE))? == options.data_bundle_sha256,
        "independent prepared bundle digest mismatch"
    );
    let bundle = DataBundle::read(&options.data_bundle, Some(gate))?;
    let plan: DataObjectPlan =
        read_canonical(&options.data_bundle.join(DATA_PLAN), MAX_DOCUMENT_BYTES)?;
    plan.validate()?;
    verify_data_bundle(&options.data_bundle, &bundle, &plan, gate)?;
    let anchor: KeyringAnchor = read_canonical(&options.keyring_anchor, 64 * 1024)?;
    anchor.validate()?;
    let signer = read_signing_key(&options.signing_key)?;
    ensure!(
        anchor.archive_id == bundle.dataset_id
            && signer.verifying_key_b64() == anchor.ed25519_verify_public_key_b64,
        "prepared checkpoint signer, archive or anchor mismatch"
    );
    let checkpoint = SignedPreparedCheckpoint::sign(
        PreparedCheckpoint {
            schema: PREPARED_CHECKPOINT_SCHEMA.to_owned(),
            archive_id: anchor.archive_id.clone(),
            dataset_id: bundle.dataset_id.clone(),
            generation_seq: options.generation_seq,
            predecessor_checkpoint_sha256: options.predecessor_checkpoint_sha256.clone(),
            logical_membership_root: bundle.source_manifest_sha256.clone(),
            namespace_root: bundle.inventory_sha256.clone(),
            physical_plan_root: plan.physical_plan_root()?,
            key_ids: anchor.key_ids.clone(),
            key_id_set_digest: anchor.key_id_set_digest.clone(),
            packer_revision: V4_PACK_FORMAT_REVISION.to_owned(),
            encoder_revision: bundle.encoder_revision.clone(),
            native_verifier_revision: NATIVE_VERIFIER_REVISION.to_owned(),
        },
        &signer,
    )?;
    let pending = stage_directory(&options.output)?;
    let generation = build_recovery_into(
        pending.path(),
        &options.data_bundle,
        bundle,
        plan,
        &checkpoint,
        &signer.verifying_key_b64(),
        &RecoveryLimits {
            target_pack_bytes: 960 * MIB,
            max_pack_bytes: carrenc1_max_plaintext_for_encoded_ceiling(
                MAX_CLOUDFLARE_SEAL_PACK_BYTES,
            )?,
            max_stored_bytes: MAX_STAGING_BYTES,
            max_objects: usize::MAX,
        },
        gate,
    )?;
    let plan_sha = file_sha256(&pending.path().join(GENERATION_PLAN))?;
    crate::v2_pack::sync_tree(pending.path())?;
    publish_directory(&pending, &options.output)?;
    println!(
        "{}",
        serde_json::json!({"reserved_checkpoint_sha256": checkpoint.reserved_checkpoint_sha256()?, "generation_plan_sha256": plan_sha, "frozen_plan_digest_hex": generation.frozen_plan_digest_hex, "stored_bytes": generation.stored_bytes, "objects": generation.object_plan.len()})
    );
    Ok(())
}

struct RecoveryLimits {
    target_pack_bytes: u64,
    max_pack_bytes: u64,
    max_stored_bytes: u64,
    max_objects: usize,
}

#[expect(
    clippy::too_many_arguments,
    reason = "complete signed checkpoint and exact data/recovery geometry"
)]
fn build_recovery_into(
    root: &Path,
    data_root: &Path,
    bundle: DataBundle,
    plan: DataObjectPlan,
    checkpoint: &SignedPreparedCheckpoint,
    verifying_key: &str,
    limits: &RecoveryLimits,
    gate: &mut WorkGate,
) -> Result<PreparedGeneration> {
    checkpoint.verify(verifying_key)?;
    ensure!(
        checkpoint.checkpoint.dataset_id == bundle.dataset_id
            && checkpoint.checkpoint.logical_membership_root == bundle.source_manifest_sha256
            && checkpoint.checkpoint.namespace_root == bundle.inventory_sha256
            && checkpoint.checkpoint.encoder_revision == bundle.encoder_revision
            && checkpoint.checkpoint.physical_plan_root == plan.physical_plan_root()?,
        "signed checkpoint differs from deterministic data bundle"
    );
    write_canonical(&root.join(CHECKPOINT), &checkpoint)?;
    let mut recovery = PackOutput::new(
        root,
        ObjectRole::Recovery,
        limits.target_pack_bytes,
        limits.max_pack_bytes,
        MAX_RECOVERY_MEMBERS,
        limits
            .max_stored_bytes
            .checked_sub(bundle.stored_bytes)
            .context("data bundle exceeded finite spool")?,
    )?;
    recovery.max_objects = limits
        .max_objects
        .checked_sub(plan.entries.len())
        .context("no room for R0")?;
    let mut compressor = Compressor::new(bundle.member_zstd_level)?;
    // The signed checkpoint and data plan are appended first, to primary R0.
    add_recovery_document(
        &mut recovery,
        &mut compressor,
        &root.join(CHECKPOINT),
        "checkpoint",
        &checkpoint.reserved_checkpoint_sha256()?,
        false,
        gate,
    )?;
    add_recovery_document(
        &mut recovery,
        &mut compressor,
        &data_root.join(DATA_PLAN),
        "data-plan",
        &bundle.data_plan_sha256,
        false,
        gate,
    )?;
    for (name, label, digest) in [
        (INVENTORY, "inventory", &bundle.inventory_sha256),
        (
            SOURCE_MANIFEST,
            "source-manifest",
            &bundle.source_manifest_sha256,
        ),
        (
            NATIVE_EVIDENCE,
            "native-verification",
            &bundle.native_verification_sha256,
        ),
    ] {
        add_recovery_document(
            &mut recovery,
            &mut compressor,
            &data_root.join(name),
            label,
            digest,
            true,
            gate,
        )?;
    }
    recovery.finish_current(gate)?;
    let mut object_plan: FullObjectPlan = plan
        .entries
        .into_iter()
        .map(ObjectPlanEntry::Data)
        .collect();
    object_plan.extend(recovery.entries);
    let stored_bytes = bundle
        .stored_bytes
        .checked_add(recovery.stored_bytes)
        .context("generation stored byte overflow")?;
    ensure!(
        stored_bytes <= limits.max_stored_bytes
            && object_plan.len() <= limits.max_objects
            && canary_plan_bounds(&bundle.dataset_id, stored_bytes, object_plan.len()),
        "generation exceeds the finite stored-byte/object ceiling"
    );
    let generation = PreparedGeneration {
        schema: PREPARED_GENERATION_SCHEMA.to_owned(),
        dataset_id: bundle.dataset_id,
        generation_seq: checkpoint.checkpoint.generation_seq,
        dataset_policy_digest_hex: bundle.dataset_policy_digest_hex,
        signed_checkpoint_b64: STANDARD.encode(canonical_json_bytes(checkpoint)?),
        ed25519_verify_public_key_b64: verifying_key.to_owned(),
        frozen_plan_digest_hex: full_plan_digest(&object_plan)?,
        object_plan,
        stored_bytes,
    };
    write_canonical(&root.join(GENERATION_PLAN), &generation)?;
    Ok(generation)
}

fn add_recovery_document(
    output: &mut PackOutput<'_>,
    compressor: &mut Compressor,
    path: &Path,
    label: &str,
    expected_sha256: &str,
    chunked: bool,
    gate: &mut WorkGate,
) -> Result<()> {
    let file = open_regular(CWD, path)?;
    let total = file.metadata()?.len();
    ensure!(
        total > 0 && (chunked || total <= MAX_RECOVERY_INVENTORY_CHUNK_BYTES),
        "invalid recovery document geometry"
    );
    let count = total.div_ceil(MAX_RECOVERY_INVENTORY_CHUNK_BYTES);
    let mut whole = Sha256::new();
    let mut offset = 0;
    for index in 0..count {
        let length = (total - offset).min(MAX_RECOVERY_INVENTORY_CHUNK_BYTES);
        let id = if chunked {
            format!("{label}-{index:08}")
        } else {
            label.to_owned()
        };
        let (sha256, encoding, payload) =
            compressor.prepare(&file, offset, length, &mut whole, output.root, gate)?;
        output.append(
            &FrozenPackMember {
                logical_member_id: id.clone(),
                logical_path_digest: logical_pack_path_digest(&format!("recovery/{id}"))?,
                length,
                sha256,
                encoding: Some(encoding),
            },
            payload,
            gate,
        )?;
        offset += length;
    }
    ensure!(
        offset == total
            && hex::encode(whole.finalize()) == expected_sha256
            && file.metadata()?.len() == total,
        "recovery source document changed"
    );
    Ok(())
}

#[derive(Debug, Args)]
pub(super) struct ManifestOptions {
    /// Isolated canary dataset identity.
    #[arg(long)]
    dataset: String,
    /// Read-only isolated canary fixture tree.
    #[arg(long)]
    source_root: PathBuf,
    /// New canonical frozen source manifest.
    #[arg(long)]
    output: PathBuf,
    #[command(flatten)]
    gate: GateOptions,
}

pub(super) async fn manifest(options: ManifestOptions) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        let mut gate = WorkGate::new(&options.gate)?;
        ensure!(options.dataset == "canary-v2-google-001", "fixture manifest builder is restricted to the isolated canary dataset");
        let source = openat(CWD, &options.source_root, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW, Mode::empty())?;
        let parent = options.output.parent().filter(|path| !path.as_os_str().is_empty()).unwrap_or(Path::new("."));
        ensure!(!parent.canonicalize()?.starts_with(options.source_root.canonicalize()?), "manifest output must be outside the source fixture");
        let mut paths = Vec::new();
        gate.checkpoint()?;
        collect_fixture_paths(&options.source_root, &options.source_root, &mut paths)?;
        paths.sort();
        ensure!(!paths.is_empty() && paths.len() <= 8 * MAX_RECOVERY_MEMBERS, "empty or oversized fixture member set");
        let mut output = tempfile::NamedTempFile::new_in(parent)?;
        for path in &paths {
            let portable = path.to_str().context("fixture path is not UTF-8")?;
            portable_path(portable)?;
            let mut file = open_regular(&source, path)?;
            let length = file.metadata()?.len();
            let mut hash = Sha256::new();
            let observed = io::copy(&mut gate.reader(&mut file), &mut hash)?;
            ensure!(observed == length && file.metadata()?.len() == length, "fixture source changed");
            let sha256 = hex::encode(hash.finalize());
            let record = fixture_record(&options.dataset, portable, length, sha256)?;
            write_line(&mut output, &record)?;
        }
        output.as_file().sync_all()?;
        output.persist_noclobber(&options.output)?;
        File::open(parent)?.sync_all()?;
        println!("{}", serde_json::json!({"manifest_sha256": file_sha256(&options.output)?, "member_count": paths.len()}));
        Ok(())
    }).await?
}

fn collect_fixture_paths(root: &Path, directory: &Path, paths: &mut Vec<PathBuf>) -> Result<()> {
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        if kind.is_dir() {
            collect_fixture_paths(root, &entry.path(), paths)?;
        } else {
            ensure!(
                kind.is_file() && !kind.is_symlink(),
                "unsupported fixture symlink or special file: {}",
                entry.path().display()
            );
            paths.push(entry.path().strip_prefix(root)?.to_owned());
            ensure!(
                paths.len() <= 8 * MAX_RECOVERY_MEMBERS,
                "fixture member ceiling exceeded"
            );
        }
    }
    Ok(())
}

fn fixture_record(
    dataset: &str,
    path: &str,
    bytes: u64,
    sha256: String,
) -> Result<LogicalMemberRecord> {
    let group = ScalarValue::Utf8("canary".to_owned());
    let layout_spec_digest = sha256_bytes(b"carrack-v2-canary-fixture-layout/v1");
    Ok(LogicalMemberRecord {
        schema: LOGICAL_MEMBER_SCHEMA.to_owned(),
        provider_id: "carrack-v2-canary-fixture".to_owned(),
        logical_member_id: format!("f1-{}", logical_pack_path_digest(path)?),
        logical_path: path.to_owned(),
        source_dataset_id: dataset.to_owned(),
        physical_format: "opaque".to_owned(),
        provider_schema_id: "carrack-v2-canary-fixture/v1".to_owned(),
        event_start_utc_ns: 0,
        event_end_utc_ns: 1,
        bytes,
        source_identity: format!("sha256:{sha256}"),
        sha256,
        layout_spec_digest,
        layout_revision: "carrack-v2-canary-fixture-layout/v1".to_owned(),
        index_partition_tuple: vec![group.clone()],
        usage_batch_tuple: vec![group.clone()],
        pack_affinity_tuple: vec![group],
        batch_sort_tuple: vec![ScalarValue::Utf8(path.to_owned())],
        access_keys: Vec::new(),
        batch_segment_digest: sha256_bytes(b"carrack-v2-canary-fixture-batch/v1"),
        standalone_hint: false,
    })
}

#[derive(Debug, Args)]
pub(super) struct AttestOptions {
    /// Complete frozen generation plan directory.
    #[arg(long)]
    prepared_plan: PathBuf,
    /// Exact canonical replica manifest constructed from accepted evidence.
    #[arg(long)]
    replica_manifest: PathBuf,
    /// Private checkpoint signing seed.
    #[arg(long)]
    signing_key: PathBuf,
    /// Fresh timestamp measured from Control, in epoch milliseconds.
    #[arg(long)]
    committed_at_ms: u64,
    /// Audited reason used for the commit request.
    #[arg(long)]
    audit_reason: String,
    /// New canonical Control commit request.
    #[arg(long)]
    output: PathBuf,
}

#[derive(Serialize)]
pub(super) struct CommitRequest {
    pub(super) replica_manifest_b64: String,
    pub(super) commit_attestation_b64: String,
    pub(super) commit_attestation_sig_b64: String,
    pub(super) audit_reason: String,
}

pub(super) fn build_commit_request(
    generation: &PreparedGeneration,
    manifest: &carrack_backup_pack::recovery_v2::ReplicaManifest,
    signer: &CheckpointSigningKey,
    committed_at_ms: u64,
    audit_reason: String,
) -> Result<CommitRequest> {
    use carrack_backup_pack::recovery_v2::{
        COMMIT_ATTESTATION_SCHEMA, CommitAttestation, counted_replica_set_digest,
    };
    ensure!(
        (8..=512).contains(&audit_reason.len()) && !audit_reason.chars().any(char::is_control),
        "invalid commit audit reason"
    );
    ensure!(
        signer.verifying_key_b64() == generation.ed25519_verify_public_key_b64,
        "commit signer differs from prepared checkpoint"
    );
    manifest.verify_full_plan(&generation.object_plan)?;
    let checkpoint = generation.checkpoint()?;
    ensure!(
        manifest.entries.iter().all(
            |entry| checkpoint.checkpoint.key_ids.contains(&entry.key_id)
                && entry.verified_at_ms <= committed_at_ms
        ),
        "commit would bind an unknown key or future receipt"
    );
    let replica_root_sha256 = manifest.replica_root_sha256()?;
    let counted_replica_set_digest = counted_replica_set_digest(&[(
        "gdrive-canary".to_owned(),
        "gdrive-acct-1".to_owned(),
        "gdrive-canary-eg1".to_owned(),
        replica_root_sha256.clone(),
    )])?;
    let attestation = CommitAttestation {
        schema: COMMIT_ATTESTATION_SCHEMA.to_owned(),
        archive_id: checkpoint.checkpoint.archive_id.clone(),
        generation_seq: generation.generation_seq,
        predecessor_checkpoint_sha256: checkpoint.checkpoint.predecessor_checkpoint_sha256.clone(),
        reserved_checkpoint_sha256: checkpoint.reserved_checkpoint_sha256()?,
        replica_root_sha256,
        counted_replica_set_digest,
        committed_at_ms,
    };
    Ok(CommitRequest {
        replica_manifest_b64: STANDARD.encode(canonical_json_bytes(manifest)?),
        commit_attestation_b64: STANDARD.encode(canonical_json_bytes(&attestation)?),
        commit_attestation_sig_b64: attestation.sign(signer)?,
        audit_reason,
    })
}

pub(super) fn attest(options: &AttestOptions) -> Result<()> {
    let generation = PreparedGeneration::read(&options.prepared_plan)?;
    let manifest = read_canonical(&options.replica_manifest, MAX_DOCUMENT_BYTES)?;
    let signer = read_signing_key(&options.signing_key)?;
    let request = build_commit_request(
        &generation,
        &manifest,
        &signer,
        options.committed_at_ms,
        options.audit_reason.clone(),
    )?;
    write_canonical(&options.output, &request)?;
    Ok(())
}

#[cfg(test)]
#[path = "v2_generation_tests.rs"]
mod tests;

/// The frozen pilot encoder is the local deterministic V4 implementation,
/// not just a human-readable zstd level.
pub(crate) fn shadow_encoder_revision() -> String {
    format!(
        "zstd/{}/level-3/window-log-{ZSTD_MEMBER_WINDOW_LOG}/member-codes-v1",
        zstd::zstd_safe::version_string()
    )
}

/// Validate the frozen V4 encoder identity without requiring the linked
/// zstd version. Reading/verifying an already encoded pack is independent
/// of the version that originally produced its stored bytes.
pub(crate) fn valid_shadow_encoder_revision(revision: &str) -> bool {
    let mut fields = revision.split('/');
    matches!(
        (fields.next(), fields.next(), fields.next(), fields.next(), fields.next(), fields.next()),
        (Some("zstd"), Some(version), Some("level-3"), Some(window), Some("member-codes-v1"), None)
            if revision.len() <= 256
                && version.split('.').count() == 3
                && version.split('.').all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
                && window.strip_prefix("window-log-").is_some_and(|log| log.parse::<u8>().is_ok_and(|value| value > 0 && value.to_string() == log))
    )
}

/// Control-selected finite raw-window preparation and deterministic replay.
/// No CLI command or legacy canary route invokes these entrypoints.
#[allow(
    dead_code,
    reason = "P2-06/P2-08/P2-09 consume the shadow generation interfaces"
)]
pub(crate) mod shadow {
    use super::*;
    use crate::backup_keyring::shadow::VerifiedCustody;
    use crate::v2_source_pin::{FrozenWindow, SourceScope, VerifiedWindow};
    use carrack_backup_contract::dataset_policy::{
        CompiledShadowPolicy, EncryptionMode, SHADOW_POLICY_SCHEMA, ShadowPolicyMode,
    };
    use carrack_backup_pack::{
        DestinationCapabilities, carrenc1_encoded_bytes,
        recovery_v2::{MAX_D1_SAFE_INTEGER, canonical_sha256},
    };
    use carrack_cf_data_plane::auth::valid_safe_id;

    pub(crate) const MAX_OBJECTS: usize = 24;
    pub(crate) const MAX_STORED_BYTES: u64 = 2 * 1024 * MIB;
    pub(crate) const MAX_ENCODED_BYTES: u64 = 1024 * MIB;

    /// Exact M1 reservation scope, never sequence-only authority.
    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct ReservationRef {
        pub(crate) enrollment_id: String,
        pub(crate) reservation_id: String,
        pub(crate) generation_seq: u64,
    }

    impl ReservationRef {
        pub(crate) fn validate(&self) -> Result<()> {
            ensure!(
                valid_safe_id(&self.enrollment_id, 128)
                    && valid_safe_id(&self.reservation_id, 128)
                    && (1..=MAX_D1_SAFE_INTEGER).contains(&self.generation_seq),
                "invalid exact shadow reservation identity"
            );
            Ok(())
        }
    }

    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct HeadRef {
        pub(crate) generation_seq: u64,
        pub(crate) reservation_id: Option<String>,
        pub(crate) checkpoint_sha256: String,
    }

    impl HeadRef {
        pub(crate) fn validate(&self) -> Result<()> {
            ensure!(
                self.generation_seq <= MAX_D1_SAFE_INTEGER
                    && valid_digest(&self.checkpoint_sha256)
                    && if self.generation_seq == 0 {
                        self.reservation_id.is_none() && self.checkpoint_sha256 == ZERO_SHA256
                    } else {
                        self.reservation_id
                            .as_deref()
                            .is_some_and(|id| valid_safe_id(id, 128))
                            && self.checkpoint_sha256 != ZERO_SHA256
                    },
                "invalid committed predecessor"
            );
            Ok(())
        }
    }

    /// Frozen deterministic local packing projection of the approved
    /// compiled policy. The entire projection is part of the source pin,
    /// so local tuning or a newer encoder cannot change reconstruction.
    #[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct PackingPolicy {
        pub(super) hawk: HawkPackingPolicy,
        pub(super) max_objects: usize,
        pub(super) max_stored_bytes: u64,
        pub(super) max_encoded_bytes: u64,
    }

    impl PackingPolicy {
        /// Reproduce the approved compiled-policy digest, then map its exact
        /// fixed geometry into the existing deterministic writer. The
        /// independent expected digest comes from the selected side spec.
        pub(crate) fn from_compiled(
            scope: &SourceScope,
            compiled: &CompiledShadowPolicy,
            expected_digest: &str,
        ) -> Result<Self> {
            scope.validate()?;
            let mut preimage = compiled.clone();
            preimage.policy_content_digest_hex.clear();
            let mut hash = Sha256::new();
            hash.update(SHADOW_POLICY_SCHEMA.as_bytes());
            hash.update([0]);
            hash.update(canonical_json_bytes(&preimage)?);
            let spec = &compiled.spec;
            let packing = &spec.packing;
            ensure!(
                compiled.policy_content_digest_hex == expected_digest
                    && hex::encode(hash.finalize()) == expected_digest
                    && spec.schema == SHADOW_POLICY_SCHEMA
                    && spec.mode == ShadowPolicyMode::ShadowOnly
                    && spec.identity == scope.identity
                    && spec.source == scope.source
                    && spec.layout_spec_ref == scope.layout_spec_ref
                    && spec.encryption_mode == EncryptionMode::Carrenc1Required
                    && packing.pack_format == PackFormat::Carrpkv2MemberCodecsV4
                    && packing.extent_bytes == Some(MAX_EXTENT_BYTES)
                    && packing.member_zstd_level == Some(3)
                    && compiled.destination.sink_id == spec.sink_id
                    && compiled.effective_max_encoded_pack_bytes
                        <= packing.compaction_target.max_encoded_pack_bytes,
                "shadow compiled policy or approved source/geometry binding changed"
            );
            let ceiling = compiled.effective_max_encoded_pack_bytes;
            let plain_ceiling = carrenc1_max_plaintext_for_encoded_ceiling(ceiling)?;
            let policy = Self {
                hawk: HawkPackingPolicy {
                    schema: POLICY_SCHEMA.into(),
                    dataset_id: scope.identity.dataset_id.clone(),
                    dataset_policy_digest_hex: expected_digest.to_owned(),
                    pack_format: PackFormat::Carrpkv2MemberCodecsV4,
                    member_zstd_level: 3,
                    extent_bytes: MAX_EXTENT_BYTES,
                    physical: PhysicalPlanPolicy {
                        schema: PHYSICAL_PLAN_POLICY_SCHEMA.into(),
                        planner_revision: PLANNER_REVISION.into(),
                        packer_revision: V4_PACK_FORMAT_REVISION.into(),
                        target_pack_bytes: packing.compaction_target.target_pack_bytes,
                        maximum_pack_bytes: plain_ceiling,
                        maximum_pack_members: packing.compaction_target.max_members,
                        standalone_threshold_bytes: MAX_EXTENT_BYTES + 1,
                        honor_standalone_hints: false,
                        allow_cross_usage_batch_packs: false,
                        // No cross-batch packing or range-read promise is
                        // inferred solely from an approved cloud sink.
                        destination: DestinationCapabilities {
                            generation: compiled.destination.capability_revision.clone(),
                            capability_digest: canonical_sha256(&compiled.destination)?,
                            maximum_object_bytes: ceiling,
                            exact_range_reads: false,
                            maximum_range_bytes: None,
                        },
                    },
                },
                max_objects: usize::try_from(spec.max_generation_objects)?,
                max_stored_bytes: spec.max_generation_stored_bytes,
                max_encoded_bytes: ceiling,
            };
            policy.validate(scope)?;
            Ok(policy)
        }

        pub(crate) fn digest(&self) -> Result<String> {
            Ok(canonical_sha256(self)?)
        }

        pub(crate) fn validate(&self, scope: &SourceScope) -> Result<()> {
            scope.validate()?;
            self.hawk.validate(&scope.identity.dataset_id)?;
            let p = &self.hawk;
            ensure!(
                p.member_zstd_level == 3
                    && p.extent_bytes == MAX_EXTENT_BYTES
                    && (2..=MAX_OBJECTS).contains(&self.max_objects)
                    && (1..=MAX_STORED_BYTES).contains(&self.max_stored_bytes)
                    && (1..=MAX_ENCODED_BYTES).contains(&self.max_encoded_bytes)
                    && p.physical.destination.maximum_object_bytes == self.max_encoded_bytes
                    && !p.physical.allow_cross_usage_batch_packs
                    && carrenc1_encoded_bytes(p.max_pack_bytes()?)? <= self.max_encoded_bytes,
                "invalid fixed shadow packing geometry"
            );
            Ok(())
        }

        /// Worst-case locally retained packs plus one extent compression
        /// scratch and bounded recovery metadata. The caller reserves this
        /// on the actual output mount while preserving V1's free margin.
        pub(crate) fn local_spool_ceiling(&self) -> u64 {
            self.max_stored_bytes + MAX_EXTENT_BYTES + 4 * MAX_DOCUMENT_BYTES
        }

        fn require_pin(&self, source: &VerifiedWindow) -> Result<()> {
            self.validate(source.scope())?;
            ensure!(
                source.packing_policy_sha256() == self.digest()?
                    && valid_shadow_encoder_revision(&source.frozen().encoder_revision),
                "packing policy or frozen encoder identity differs from immutable source pin"
            );
            Ok(())
        }

        // Only paths that actually create encoded bytes need the linked
        // encoder to match. Staging verifies the signed historical revision
        // and native pack/frame commitments instead (PlanAuthority::verify).
        fn require_encoder(&self, source: &VerifiedWindow) -> Result<()> {
            self.require_pin(source)?;
            ensure!(
                source.frozen().encoder_revision == shadow_encoder_revision(),
                "running encoder revision differs from immutable source pin"
            );
            Ok(())
        }

        fn recovery_limits(&self) -> Result<RecoveryLimits> {
            let max_pack_bytes = self.hawk.max_pack_bytes()?;
            Ok(RecoveryLimits {
                target_pack_bytes: (960 * MIB).min(max_pack_bytes),
                max_pack_bytes,
                max_stored_bytes: self.max_stored_bytes,
                max_objects: self.max_objects,
            })
        }

        pub(crate) fn validate_plan(&self, objects: &[ObjectPlanEntry]) -> Result<u64> {
            validate_pilot_plan(
                objects,
                self.max_objects,
                self.max_stored_bytes,
                self.max_encoded_bytes,
            )
        }
    }

    pub(crate) fn validate_pilot_plan(
        objects: &[ObjectPlanEntry],
        max_objects: usize,
        max_stored: u64,
        max_encoded: u64,
    ) -> Result<u64> {
        ensure!(
            (2..=max_objects.min(MAX_OBJECTS)).contains(&objects.len()),
            "shadow D/R count exceeds fixed pilot"
        );
        DataObjectPlan::from_full_plan(objects)?;
        let bytes = objects
            .iter()
            .try_fold(0_u64, |sum, object| -> Result<u64> {
                ensure!(
                    object.wire_version() == 4
                        && carrenc1_encoded_bytes(object.plaintext_bytes())?
                            <= max_encoded.min(MAX_ENCODED_BYTES),
                    "shadow ordinal {} exceeds fixed V4/CARRENC1 geometry",
                    object.ordinal()
                );
                sum.checked_add(object.plaintext_bytes())
                    .context("shadow stored byte overflow")
            })?;
        ensure!(
            bytes <= max_stored.min(MAX_STORED_BYTES),
            "shadow stored bytes exceed fixed pilot"
        );
        Ok(bytes)
    }

    fn build_data(
        root: &Path,
        source: &VerifiedWindow,
        policy: &PackingPolicy,
        gate: &mut WorkGate,
    ) -> Result<(DataBundle, DataObjectPlan)> {
        policy.require_encoder(source)?;
        let (bundle, plan, _) = prepare_data_into(
            root,
            policy.hawk.clone(),
            &DataLimits {
                max_spool_bytes: policy.max_stored_bytes,
                max_data_objects: policy.max_objects - 1,
                source_dataset_id: &source.scope().source.identity.dataset_id,
                manifest_sha256: &source.frozen().source_manifest_sha256_hex,
                packing_policy_sha256: source.packing_policy_sha256(),
            },
            Cursor::new(source.manifest_bytes()?),
            |record| source.open_member(record),
            gate,
        )?;
        source.recheck(gate)?;
        Ok((bundle, plan))
    }

    /// Build only the finite assigned data bundle. A later signing task
    /// must independently pin this bundle digest and reverify its contents.
    pub(crate) fn prepare_data(
        source: &VerifiedWindow,
        policy: &PackingPolicy,
        output: &Path,
        gate: &mut WorkGate,
    ) -> Result<DataBundle> {
        source.require_durable(output, gate)?;
        policy.require_encoder(source)?;
        gate.require_shadow_spool(output, policy.local_spool_ceiling())?;
        let pending = stage_directory(output)?;
        let (bundle, _) = build_data(pending.path(), source, policy, gate)?;
        crate::v2_pack::sync_tree(pending.path())?;
        source.require_durable(output, gate)?;
        publish_directory(&pending, output)?;
        Ok(bundle)
    }

    /// Complete preparation binding from Control. Both the predecessor
    /// and reservation are exact typed identities, not locally advanced
    /// state. The result is only a proposal for the M1 reservation CAS.
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct PreparationBinding {
        pub(crate) reservation: ReservationRef,
        pub(crate) predecessor: HeadRef,
        pub(crate) activation_seq: u64,
    }

    impl PreparationBinding {
        pub(crate) fn validate(&self, scope: &SourceScope) -> Result<()> {
            self.reservation.validate()?;
            self.predecessor.validate()?;
            ensure!(
                self.reservation.enrollment_id == scope.enrollment_id
                    && self.predecessor.generation_seq.checked_add(1)
                        == Some(self.reservation.generation_seq)
                    && self.predecessor.reservation_id.as_deref()
                        != Some(self.reservation.reservation_id.as_str())
                    && (1..=MAX_D1_SAFE_INTEGER).contains(&self.activation_seq),
                "assigned reservation/predecessor scope mismatch"
            );
            Ok(())
        }
    }

    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct PreparedShadow {
        pub(crate) binding: PreparationBinding,
        pub(crate) window: FrozenWindow,
        pub(crate) generation: PreparedGeneration,
    }

    /// Sign and build the complete D/R plan after exact data-bundle
    /// verification. The signer comes from a service credential binding,
    /// never from source metadata, and no key material enters evidence.
    #[expect(
        clippy::too_many_arguments,
        reason = "explicit assigned source, signer, escrow and bundle bindings"
    )]
    pub(crate) fn sign_generation(
        source: &VerifiedWindow,
        policy: &PackingPolicy,
        binding: &PreparationBinding,
        custody: &VerifiedCustody,
        signer: &CheckpointSigningKey,
        data: &Path,
        expected_bundle_sha256: &str,
        output: &Path,
        gate: &mut WorkGate,
    ) -> Result<PreparedShadow> {
        source.require_durable(output, gate)?;
        policy.require_encoder(source)?;
        binding.validate(source.scope())?;
        gate.require_shadow_spool(output, policy.local_spool_ceiling())?;
        ensure!(
            file_sha256(&data.join(DATA_BUNDLE))? == expected_bundle_sha256,
            "assigned data bundle digest mismatch"
        );
        let bundle = DataBundle::read(data, Some(gate))?;
        ensure!(
            bundle.dataset_id == source.scope().identity.dataset_id
                && bundle.dataset_policy_digest_hex == policy.hawk.dataset_policy_digest_hex
                && bundle.packing_policy_sha256 == source.packing_policy_sha256()
                && bundle.source_manifest_sha256 == source.frozen().source_manifest_sha256_hex
                && bundle.encoder_revision == source.frozen().encoder_revision
                && bundle.member_zstd_level == 3,
            "data bundle differs from assigned shadow source or policy"
        );
        let plan: DataObjectPlan = read_canonical(&data.join(DATA_PLAN), MAX_DOCUMENT_BYTES)?;
        plan.validate()?;
        ensure!(
            plan.entries.len() < policy.max_objects
                && bundle.stored_bytes < policy.max_stored_bytes,
            "data plan leaves no capacity for recovery R0"
        );
        let inventory =
            load_shadow_generation_inventory(data, &source.scope().raw_scope(), Some(gate))?;
        verify_data_packs(data, &bundle, &plan, &inventory, gate)?;
        let anchor = custody.require(
            &source.scope().enrollment_id,
            &source.scope().identity.archive_id,
            binding.activation_seq,
        )?;
        ensure!(
            signer.verifying_key_b64() == anchor.ed25519_verify_public_key_b64,
            "shadow signer differs from exact escrow"
        );
        let checkpoint = SignedPreparedCheckpoint::sign(
            PreparedCheckpoint {
                schema: PREPARED_CHECKPOINT_SCHEMA.into(),
                archive_id: anchor.archive_id.clone(),
                dataset_id: bundle.dataset_id.clone(),
                generation_seq: binding.reservation.generation_seq,
                predecessor_checkpoint_sha256: binding.predecessor.checkpoint_sha256.clone(),
                logical_membership_root: bundle.source_manifest_sha256.clone(),
                namespace_root: bundle.inventory_sha256.clone(),
                physical_plan_root: plan.physical_plan_root()?,
                key_ids: anchor.key_ids.clone(),
                key_id_set_digest: anchor.key_id_set_digest.clone(),
                packer_revision: V4_PACK_FORMAT_REVISION.into(),
                encoder_revision: bundle.encoder_revision.clone(),
                native_verifier_revision: NATIVE_VERIFIER_REVISION.into(),
            },
            signer,
        )?;
        let pending = stage_directory(output)?;
        let generation = build_recovery_into(
            pending.path(),
            data,
            bundle,
            plan,
            &checkpoint,
            &anchor.ed25519_verify_public_key_b64,
            &policy.recovery_limits()?,
            gate,
        )?;
        ensure!(
            policy.validate_plan(&generation.object_plan)? == generation.stored_bytes,
            "shadow full plan total changed"
        );
        let result = PreparedShadow {
            binding: binding.clone(),
            window: source.frozen().clone(),
            generation,
        };
        crate::v2_pack::sync_tree(pending.path())?;
        source.require_durable(output, gate)?;
        custody.require(
            &source.scope().enrollment_id,
            &source.scope().identity.archive_id,
            binding.activation_seq,
        )?;
        publish_directory(&pending, output)?;
        Ok(result)
    }

    /// Exact independently obtained D1 plan binding. Never manufacture it
    /// from an untrusted local plan. P2-09 uses the ORIGINAL window binding
    /// for reconstruction even when the successor has a newer sequence.
    #[derive(Clone, Debug, Deserialize, Serialize)]
    #[serde(deny_unknown_fields)]
    pub(crate) struct PlanAuthority {
        pub(crate) reservation: ReservationRef,
        pub(crate) archive_id: String,
        pub(crate) activation_seq: u64,
        pub(crate) policy_digest_hex: String,
        pub(crate) source_pin_sha256_hex: String,
        pub(crate) reserved_checkpoint_sha256: String,
        pub(crate) frozen_plan_digest_hex: String,
        pub(crate) ed25519_verify_public_key_b64: String,
    }

    impl PlanAuthority {
        pub(crate) fn verify(
            &self,
            source: &VerifiedWindow,
            policy: &PackingPolicy,
            generation: &PreparedGeneration,
        ) -> Result<SignedPreparedCheckpoint> {
            self.reservation.validate()?;
            policy.require_pin(source)?;
            let scope = source.scope();
            let c = generation.checkpoint()?;
            ensure!(
                self.reservation.enrollment_id == scope.enrollment_id
                    && self.archive_id == scope.identity.archive_id
                    && (1..=MAX_D1_SAFE_INTEGER).contains(&self.activation_seq)
                    && self.source_pin_sha256_hex == source.frozen().source_pin_sha256_hex
                    && self.policy_digest_hex == generation.dataset_policy_digest_hex
                    && self.policy_digest_hex == policy.hawk.dataset_policy_digest_hex
                    && generation.schema == PREPARED_GENERATION_SCHEMA
                    && generation.dataset_id == scope.identity.dataset_id
                    && generation.generation_seq == self.reservation.generation_seq
                    && generation.ed25519_verify_public_key_b64
                        == self.ed25519_verify_public_key_b64
                    && generation.frozen_plan_digest_hex == self.frozen_plan_digest_hex
                    && full_plan_digest(&generation.object_plan)? == self.frozen_plan_digest_hex
                    && c.reserved_checkpoint_sha256()? == self.reserved_checkpoint_sha256
                    && c.checkpoint.archive_id == self.archive_id
                    && c.checkpoint.dataset_id == generation.dataset_id
                    && c.checkpoint.generation_seq == generation.generation_seq
                    && c.checkpoint.logical_membership_root
                        == source.frozen().source_manifest_sha256_hex
                    && c.checkpoint.encoder_revision == source.frozen().encoder_revision
                    && c.checkpoint.physical_plan_root
                        == DataObjectPlan::from_full_plan(&generation.object_plan)?
                            .physical_plan_root()?
                    && policy.validate_plan(&generation.object_plan)? == generation.stored_bytes,
                "local shadow plan differs from exact Control authority or pinned source"
            );
            Ok(c)
        }
    }

    /// Rebuild exact V4 object bytes from independently retained immutable
    /// raw custody after ALL local/R2 staging artifacts are lost. This uses
    /// the original signed checkpoint bytes, NOT a new signing key nor a
    /// peer/sink pretending to be the source. The bounded deterministic
    /// rebuild proves every extent, namespace and D/R commitment; only the
    /// requested ordinal is published. Nothing is uploaded or accepted here.
    pub(crate) fn reconstruct_ordinal(
        source: &VerifiedWindow,
        policy: &PackingPolicy,
        authority: &PlanAuthority,
        original: &PreparedGeneration,
        ordinal: &str,
        output: &Path,
        gate: &mut WorkGate,
    ) -> Result<ObjectPlanEntry> {
        source.require_durable(output, gate)?;
        policy.require_encoder(source)?;
        gate.require_shadow_spool(output, policy.local_spool_ceiling())?;
        let checkpoint = authority.verify(source, policy, original)?;
        let entry = original
            .object_plan
            .iter()
            .find(|entry| entry.ordinal() == ordinal)
            .context("reconstruction ordinal is not in original plan")?
            .clone();
        // Bound all scratch by the original window geometry. Preserve the
        // exact recovery documents and compression decisions when rebuilding
        // R objects; do not read metadata from lost staging.
        let scratch = stage_directory(output)?;
        let data = scratch.path().join("data");
        let recovery = scratch.path().join("recovery");
        fs::create_dir(&data)?;
        fs::create_dir(&recovery)?;
        let (bundle, plan) = build_data(&data, source, policy, gate)?;
        let rebuilt = build_recovery_into(
            &recovery,
            &data,
            bundle,
            plan,
            &checkpoint,
            &authority.ed25519_verify_public_key_b64,
            &policy.recovery_limits()?,
            gate,
        )?;
        ensure!(
            &rebuilt == original,
            "reconstruction did not reproduce the exact original D/R plan"
        );
        let origin = if entry.role() == ObjectRole::Data {
            &data
        } else {
            &recovery
        };
        let pending = stage_directory(output)?;
        make_pack_dirs(pending.path())?;
        for locate in [pack_path, manifest_path, frames_path] {
            // Move only the one verified output, not duplicate it in the
            // spool. No overwrite or remote write is performed.
            renameat_with(
                CWD,
                locate(origin, entry.plaintext_sha256_hex()),
                CWD,
                locate(pending.path(), entry.plaintext_sha256_hex()),
                RenameFlags::NOREPLACE,
            )?;
        }
        crate::v2_pack::sync_tree(pending.path())?;
        source.require_durable(output, gate)?;
        publish_directory(&pending, output)?;
        Ok(entry)
    }
}
