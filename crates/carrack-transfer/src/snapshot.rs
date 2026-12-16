//! Canonical source snapshots for the Git-backed raw-data catalog.

use crate::SourceObject;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::collections::BinaryHeap;
use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, BufWriter, Write as _};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Schema for one complete source observation descriptor.
pub const SOURCE_OBSERVATION_SCHEMA: &str = "carrack-source-observation/v2";
/// Schema for the canonical source-object JSONL manifest.
pub const SOURCE_MANIFEST_SCHEMA: &str = "carrack-source-manifest/v1";
/// Canonical encoding for transfer-relevant source-object roots.
pub const SOURCE_OBJECT_SET_SCHEMA: &str = "carrack-source-object-set/v1";
/// Canonical encoding for complete retained source-metadata roots.
pub const SOURCE_METADATA_SET_SCHEMA: &str = "carrack-source-metadata-set/v1";
const DIFF_SCHEMA: &str = "carrack-source-snapshot-diff/v2";
const VERIFICATION_SCHEMA: &str = "carrack-source-snapshot-verification/v1";
const MAX_EXTERNAL_SORT_RUNS: usize = 64;
/// Schema for a complete catalog snapshot artifact.
pub const CATALOG_SNAPSHOT_SCHEMA: &str = "carrack-source-catalog-snapshot/v1";
/// Schema for an exact adjacent catalog delta artifact.
pub const CATALOG_DELTA_SCHEMA: &str = "carrack-source-catalog-delta/v1";

/// Immutable R2 artifact evidence carried in a catalog version report.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogArtifactReport {
    /// Stable artifact identity allocated by the discovery executor.
    pub artifact_id: String,
    /// Control-plane-selected regional R2 storage pool.
    pub storage_pool_id: String,
    /// Exact immutable R2 object key.
    pub object_key: String,
    /// R2 generation observed after upload when available.
    pub object_generation: Option<String>,
    /// Versioned artifact encoding.
    pub schema_id: String,
    /// Exact compressed artifact length.
    pub compressed_bytes: u64,
    /// SHA-256 over the exact compressed R2 bytes.
    pub artifact_sha256_hex: String,
}

/// Evidence submitted for one candidate catalog transition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogVersionReport {
    /// Discovery execution bound to the accepted finite plan.
    pub discovery_run_id: String,
    /// Catalog scope generation.
    pub generation: u64,
    /// Candidate sequence.
    pub sequence: u64,
    /// Exact committed predecessor sequence.
    pub predecessor_sequence: u64,
    /// Exact committed predecessor root, absent only for sequence one.
    pub predecessor_state_root_hex: Option<String>,
    /// Logical root of the complete candidate snapshot.
    pub state_root_hex: String,
    /// Objects in the candidate snapshot.
    pub object_count: u64,
    /// Aggregate advertised source bytes.
    pub total_source_bytes: u64,
    /// Added object identities.
    pub added_count: u64,
    /// Updated object metadata identities.
    pub updated_count: u64,
    /// Deleted object identities.
    pub deleted_count: u64,
    /// Source observation time in Unix milliseconds.
    pub observed_at_ms: u64,
    /// Complete candidate snapshot artifact.
    pub snapshot: CatalogArtifactReport,
    /// Exact adjacent delta, absent only for sequence one.
    pub delta: Option<CatalogArtifactReport>,
}

impl CatalogVersionReport {
    /// Validates invariants shared by the Rust executor and Worker parser.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid hashes, schemas, or sequence shape.
    pub fn validate(&self) -> Result<(), SnapshotError> {
        require_nonempty("discovery_run_id", &self.discovery_run_id)?;
        if self.generation == 0 || self.sequence == 0 {
            return Err(SnapshotError::InvalidField {
                field: "catalog_sequence",
                reason: "generation and sequence must be positive".to_owned(),
            });
        }
        let first = self.sequence == 1;
        if first != (self.predecessor_sequence == 0)
            || first != self.predecessor_state_root_hex.is_none()
            || first != self.delta.is_none()
        {
            return Err(SnapshotError::InvalidField {
                field: "catalog_predecessor",
                reason: "only sequence one may omit its predecessor and delta".to_owned(),
            });
        }
        if !first && self.predecessor_sequence != self.sequence - 1 {
            return Err(SnapshotError::InvalidField {
                field: "predecessor_sequence",
                reason: "catalog transitions must be adjacent".to_owned(),
            });
        }
        validate_sha256("state_root_hex", &self.state_root_hex)?;
        if let Some(root) = &self.predecessor_state_root_hex {
            validate_sha256("predecessor_state_root_hex", root)?;
        }
        self.snapshot.validate(CATALOG_SNAPSHOT_SCHEMA)?;
        if let Some(delta) = &self.delta {
            delta.validate(CATALOG_DELTA_SCHEMA)?;
        }
        Ok(())
    }
}

impl CatalogArtifactReport {
    fn validate(&self, expected_schema: &'static str) -> Result<(), SnapshotError> {
        require_nonempty("artifact_id", &self.artifact_id)?;
        require_nonempty("storage_pool_id", &self.storage_pool_id)?;
        require_nonempty("object_key", &self.object_key)?;
        if self.schema_id != expected_schema {
            return Err(SnapshotError::UnsupportedSchema {
                field: "catalog_artifact.schema_id",
                expected: expected_schema,
                actual: self.schema_id.clone(),
            });
        }
        validate_sha256("artifact_sha256_hex", &self.artifact_sha256_hex)
    }
}

fn validate_sha256(field: &'static str, value: &str) -> Result<(), SnapshotError> {
    if value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        Ok(())
    } else {
        Err(SnapshotError::InvalidField {
            field,
            reason: "must be 64 lowercase hexadecimal characters".to_owned(),
        })
    }
}

/// Immutable source metadata retained in the canonical Git catalog manifest.
///
/// Observation time is intentionally absent. Repeating an unchanged listing
/// therefore does not rewrite the dataset manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CanonicalSourceObject {
    /// Source bucket.
    pub bucket: String,
    /// Exact source object key.
    pub key: String,
    /// Source body length.
    pub size: u64,
    /// Normalized source `ETag` without surrounding quotes.
    pub etag: Option<String>,
    /// Source last-modified value retained as metadata.
    pub last_modified: Option<String>,
    /// Immutable version identity when the source exposes one.
    pub version_id: Option<String>,
}

impl From<SourceObject> for CanonicalSourceObject {
    fn from(value: SourceObject) -> Self {
        Self {
            bucket: value.bucket,
            key: value.key,
            size: value.size,
            etag: normalize_optional(value.etag),
            last_modified: normalize_optional(value.last_modified),
            version_id: normalize_optional(value.version_id),
        }
    }
}

/// Small immutable record for one complete source listing.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SourceObservation {
    /// Stable schema discriminator.
    pub schema: String,
    /// Stable source-neutral dataset identifier.
    pub dataset: String,
    /// UTC observation time.
    pub observed_at: String,
    /// Source bucket.
    pub bucket: String,
    /// Listed prefix.
    pub prefix: String,
    /// Whether pagination completed without truncation or error.
    pub listing_complete: bool,
    /// Source LIST requests used for this observation.
    pub list_requests: u64,
    /// Number of canonical objects.
    pub objects: u64,
    /// Sum of source body lengths.
    pub bytes: u64,
    /// Schema of the canonical JSONL bytes.
    pub manifest_schema: String,
    /// SHA-256 of the exact canonical JSONL bytes committed to Git.
    pub canonical_manifest_sha256: String,
    /// Canonical encoding used by `object_set_sha256`.
    pub object_set_schema: String,
    /// Root over transfer-relevant immutable object identities.
    pub object_set_sha256: String,
    /// Canonical encoding used by `metadata_sha256`.
    pub metadata_schema: String,
    /// Root over the complete canonical metadata, including last-modified.
    pub metadata_sha256: String,
}

/// Safety classification for a transition between complete observations.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Transition {
    /// Both transfer identity and retained metadata are unchanged.
    Identical,
    /// Transfer identity is unchanged but retained metadata changed.
    MetadataOnly,
    /// Current snapshot only adds previously unseen keys.
    AppendOnly,
    /// Existing keys changed or disappeared; automatic raw sync must stop.
    NonAppend,
}

/// Bounded examples accompanying exact transition counts.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeExamples {
    /// Added key examples.
    pub added: Vec<String>,
    /// Removed key examples.
    pub removed: Vec<String>,
    /// Replaced key examples.
    pub replaced: Vec<String>,
    /// Metadata-only key examples.
    pub metadata_changed: Vec<String>,
}

/// Exact summary of a comparison between two canonical snapshots.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotDiff {
    /// Stable schema discriminator.
    pub schema: String,
    /// Safety classification.
    pub transition: Transition,
    /// Canonical encoding used by both object-set roots.
    pub object_set_schema: String,
    /// Previous object-set root.
    pub previous_object_set_sha256: String,
    /// Current object-set root.
    pub current_object_set_sha256: String,
    /// Newly observed keys.
    pub added_objects: u64,
    /// Bytes in newly observed keys.
    pub added_bytes: u64,
    /// Keys absent from the current complete listing.
    pub removed_objects: u64,
    /// Existing keys whose transfer identity changed.
    pub replaced_objects: u64,
    /// Existing keys with only retained metadata changes.
    pub metadata_changed_objects: u64,
    /// Unchanged keys.
    pub unchanged_objects: u64,
    /// Bounded diagnostic examples; never the authoritative delta.
    pub examples: ChangeExamples,
}

/// Result of canonicalizing one raw inventory.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CanonicalSnapshot {
    /// Canonical objects sorted by bucket and key.
    pub objects: Vec<CanonicalSourceObject>,
    /// Observation descriptor.
    pub observation: SourceObservation,
}

/// Executor-enforced bounds for one external-sort inventory seal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ExternalSealLimits {
    /// Maximum records accepted from the complete listing.
    pub maximum_objects: u64,
    /// Maximum conservatively estimated in-process working bytes.
    pub maximum_memory_bytes: u64,
    /// Maximum bytes occupied by sorted runs plus the candidate output.
    pub maximum_temporary_bytes: u64,
}

#[derive(Debug, Eq, PartialEq)]
struct RunHead {
    object: CanonicalSourceObject,
    run_index: usize,
}

impl Ord for RunHead {
    fn cmp(&self, other: &Self) -> Ordering {
        (&other.object.bucket, &other.object.key, other.run_index).cmp(&(
            &self.object.bucket,
            &self.object.key,
            self.run_index,
        ))
    }
}

impl PartialOrd for RunHead {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Result of independently rebuilding one observation from its canonical
/// manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotVerification {
    /// Stable schema discriminator.
    pub schema: String,
    /// Dataset identity copied from the verified observation.
    pub dataset: String,
    /// Canonical manifest encoding.
    pub manifest_schema: String,
    /// Exact canonical manifest digest.
    pub canonical_manifest_sha256: String,
    /// Transfer-identity root encoding.
    pub object_set_schema: String,
    /// Exact transfer-identity root.
    pub object_set_sha256: String,
    /// Retained-metadata root encoding.
    pub metadata_schema: String,
    /// Exact retained-metadata root.
    pub metadata_sha256: String,
    /// Exact object count.
    pub objects: u64,
    /// Exact aggregate source bytes.
    pub bytes: u64,
    /// Whether every schema, scope, count, and digest matched.
    pub exact: bool,
}

/// Reads a complete raw inventory, canonicalizes it, and computes stable roots.
///
/// # Errors
///
/// Returns an error for malformed, duplicate, mixed-scope, incomplete, or
/// invalid source records.
pub fn canonicalize_inventory(
    inventory: &Path,
    dataset: &str,
    bucket: &str,
    prefix: &str,
    observed_at: &str,
    list_requests: u64,
    listing_complete: bool,
) -> Result<CanonicalSnapshot, SnapshotError> {
    require_nonempty("dataset", dataset)?;
    require_nonempty("bucket", bucket)?;
    require_nonempty("observed_at", observed_at)?;
    if !listing_complete {
        return Err(SnapshotError::IncompleteListing);
    }
    if list_requests == 0 {
        return Err(SnapshotError::InvalidField {
            field: "list_requests",
            reason: "must be positive".to_owned(),
        });
    }
    let mut objects = Vec::new();
    let reader = BufReader::new(File::open(inventory)?);
    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        let source: SourceObject =
            serde_json::from_str(&line).map_err(|source| SnapshotError::InvalidRecord {
                line: index + 1,
                source,
            })?;
        let object = CanonicalSourceObject::from(source);
        validate_object(&object, bucket, prefix)?;
        objects.push(object);
    }
    if objects.is_empty() {
        return Err(SnapshotError::EmptyInventory);
    }
    objects.sort_by(|left, right| (&left.bucket, &left.key).cmp(&(&right.bucket, &right.key)));
    for pair in objects.windows(2) {
        if pair[0].bucket == pair[1].bucket && pair[0].key == pair[1].key {
            return Err(SnapshotError::DuplicateKey(format!(
                "{}/{}",
                pair[0].bucket, pair[0].key
            )));
        }
    }
    let manifest = canonical_jsonl(&objects)?;
    let canonical_manifest_sha256 = hex::encode(Sha256::digest(&manifest));
    let object_set_sha256 = object_set_root(&objects, false)?;
    let metadata_sha256 = object_set_root(&objects, true)?;
    let bytes = objects.iter().try_fold(0_u64, |total, object| {
        total
            .checked_add(object.size)
            .ok_or(SnapshotError::ByteCountOverflow)
    })?;
    let object_count =
        u64::try_from(objects.len()).map_err(|_| SnapshotError::ObjectCountOverflow)?;
    Ok(CanonicalSnapshot {
        objects,
        observation: SourceObservation {
            schema: SOURCE_OBSERVATION_SCHEMA.to_owned(),
            dataset: dataset.to_owned(),
            observed_at: observed_at.to_owned(),
            bucket: bucket.to_owned(),
            prefix: prefix.to_owned(),
            listing_complete,
            list_requests,
            objects: object_count,
            bytes,
            manifest_schema: SOURCE_MANIFEST_SCHEMA.to_owned(),
            canonical_manifest_sha256,
            object_set_schema: SOURCE_OBJECT_SET_SCHEMA.to_owned(),
            object_set_sha256,
            metadata_schema: SOURCE_METADATA_SET_SCHEMA.to_owned(),
            metadata_sha256,
        },
    })
}

/// Externally sorts and seals a complete raw inventory under explicit local
/// memory and temporary-disk ceilings.
///
/// The caller owns source pagination and may invoke this function only after
/// every listing page completed. The output is atomically renamed only after
/// all sorted runs merge without duplicate keys or resource-limit violations.
///
/// # Errors
///
/// Returns an error for malformed records, mixed scope, duplicates, incomplete
/// listings, exceeded bounds, or any filesystem failure.
#[expect(
    clippy::too_many_arguments,
    reason = "the complete source scope and every executor resource ceiling stay explicit"
)]
pub fn seal_inventory_external(
    inventory: &Path,
    temporary_directory: &Path,
    manifest_output: &Path,
    dataset: &str,
    bucket: &str,
    prefix: &str,
    observed_at: &str,
    list_requests: u64,
    listing_complete: bool,
    limits: ExternalSealLimits,
) -> Result<SourceObservation, SnapshotError> {
    validate_external_seal_inputs(
        dataset,
        bucket,
        observed_at,
        list_requests,
        listing_complete,
        limits,
    )?;
    std::fs::create_dir_all(temporary_directory)?;
    let workspace_identity = hex::encode(Sha256::digest(format!(
        "{dataset}\0{bucket}\0{prefix}\0{observed_at}\0{}",
        std::process::id()
    )));
    let workspace = temporary_directory.join(format!(
        ".carrack-catalog-sort-{}",
        &workspace_identity[..24]
    ));
    std::fs::create_dir(&workspace).map_err(|source| {
        if source.kind() == std::io::ErrorKind::AlreadyExists {
            SnapshotError::SortWorkspaceExists(workspace.display().to_string())
        } else {
            SnapshotError::Io(source)
        }
    })?;
    let result = seal_inventory_in_workspace(
        inventory,
        &workspace,
        manifest_output,
        dataset,
        bucket,
        prefix,
        observed_at,
        list_requests,
        limits,
    );
    let cleanup = std::fs::remove_dir_all(&workspace);
    match (result, cleanup) {
        (Ok(observation), Ok(())) => Ok(observation),
        (Err(error), _) => Err(error),
        (Ok(_), Err(error)) => Err(SnapshotError::Io(error)),
    }
}

fn validate_external_seal_inputs(
    dataset: &str,
    bucket: &str,
    observed_at: &str,
    list_requests: u64,
    listing_complete: bool,
    limits: ExternalSealLimits,
) -> Result<(), SnapshotError> {
    require_nonempty("dataset", dataset)?;
    require_nonempty("bucket", bucket)?;
    require_nonempty("observed_at", observed_at)?;
    if !listing_complete {
        return Err(SnapshotError::IncompleteListing);
    }
    if list_requests == 0 {
        return Err(SnapshotError::InvalidField {
            field: "list_requests",
            reason: "must be positive".to_owned(),
        });
    }
    if limits.maximum_objects == 0
        || limits.maximum_memory_bytes < 64 * 1_024
        || limits.maximum_temporary_bytes < limits.maximum_memory_bytes
    {
        return Err(SnapshotError::InvalidExternalSealLimits);
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "the workspace implementation retains the fully frozen scan scope"
)]
fn seal_inventory_in_workspace(
    inventory: &Path,
    workspace: &Path,
    manifest_output: &Path,
    dataset: &str,
    bucket: &str,
    prefix: &str,
    observed_at: &str,
    list_requests: u64,
    limits: ExternalSealLimits,
) -> Result<SourceObservation, SnapshotError> {
    let (runs, run_bytes) = write_sorted_runs(inventory, workspace, bucket, prefix, limits)?;
    if runs.is_empty() {
        return Err(SnapshotError::EmptyInventory);
    }
    merge_sorted_runs(
        &runs,
        run_bytes,
        manifest_output,
        dataset,
        bucket,
        prefix,
        observed_at,
        list_requests,
        limits.maximum_temporary_bytes,
    )
}

fn estimated_memory_bytes(object: &CanonicalSourceObject, encoded_bytes: usize) -> u64 {
    let strings = object
        .bucket
        .capacity()
        .saturating_add(object.key.capacity())
        .saturating_add(object.etag.as_ref().map_or(0, String::capacity))
        .saturating_add(object.last_modified.as_ref().map_or(0, String::capacity))
        .saturating_add(object.version_id.as_ref().map_or(0, String::capacity));
    u64::try_from(
        std::mem::size_of::<CanonicalSourceObject>()
            .saturating_add(strings)
            .saturating_add(encoded_bytes)
            .saturating_add(128),
    )
    .unwrap_or(u64::MAX)
}

fn write_sorted_runs(
    inventory: &Path,
    workspace: &Path,
    bucket: &str,
    prefix: &str,
    limits: ExternalSealLimits,
) -> Result<(Vec<PathBuf>, u64), SnapshotError> {
    let reader = BufReader::new(File::open(inventory)?);
    let mut chunk = Vec::new();
    let mut chunk_memory_bytes = 0_u64;
    let mut object_count = 0_u64;
    let mut run_bytes = 0_u64;
    let mut runs = Vec::new();
    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        let source: SourceObject =
            serde_json::from_str(&line).map_err(|source| SnapshotError::InvalidRecord {
                line: index + 1,
                source,
            })?;
        let object = CanonicalSourceObject::from(source);
        validate_object(&object, bucket, prefix)?;
        let encoded_bytes = serde_json::to_vec(&object)?.len().saturating_add(1);
        let object_memory = estimated_memory_bytes(&object, encoded_bytes);
        if object_memory
            > limits.maximum_memory_bytes
                / u64::try_from(MAX_EXTERNAL_SORT_RUNS).unwrap_or(u64::MAX)
        {
            return Err(SnapshotError::ResourceLimitExceeded("maximum_record_bytes"));
        }
        if !chunk.is_empty()
            && chunk_memory_bytes
                .checked_add(object_memory)
                .is_none_or(|value| value > limits.maximum_memory_bytes)
        {
            run_bytes = write_sorted_run(
                workspace,
                &mut runs,
                &mut chunk,
                run_bytes,
                limits.maximum_temporary_bytes,
            )?;
            chunk_memory_bytes = 0;
        }
        object_count = object_count
            .checked_add(1)
            .ok_or(SnapshotError::ObjectCountOverflow)?;
        if object_count > limits.maximum_objects {
            return Err(SnapshotError::ResourceLimitExceeded(
                "maximum_listed_objects",
            ));
        }
        chunk_memory_bytes = chunk_memory_bytes
            .checked_add(object_memory)
            .ok_or(SnapshotError::ResourceLimitExceeded("maximum_memory_bytes"))?;
        chunk.push(object);
    }
    if !chunk.is_empty() {
        run_bytes = write_sorted_run(
            workspace,
            &mut runs,
            &mut chunk,
            run_bytes,
            limits.maximum_temporary_bytes,
        )?;
    }
    Ok((runs, run_bytes))
}

fn write_sorted_run(
    workspace: &Path,
    runs: &mut Vec<PathBuf>,
    chunk: &mut Vec<CanonicalSourceObject>,
    mut run_bytes: u64,
    maximum_temporary_bytes: u64,
) -> Result<u64, SnapshotError> {
    if runs.len() >= MAX_EXTERNAL_SORT_RUNS {
        return Err(SnapshotError::ResourceLimitExceeded("maximum_sort_runs"));
    }
    chunk.sort_by(|left, right| (&left.bucket, &left.key).cmp(&(&right.bucket, &right.key)));
    let path = workspace.join(format!("run-{:08}.jsonl", runs.len()));
    let mut writer = BufWriter::new(File::create(&path)?);
    for object in chunk.iter() {
        let encoded = serde_json::to_vec(object)?;
        let written = u64::try_from(encoded.len().saturating_add(1))
            .map_err(|_| SnapshotError::ResourceLimitExceeded("maximum_temporary_bytes"))?;
        run_bytes = run_bytes
            .checked_add(written)
            .filter(|value| *value <= maximum_temporary_bytes)
            .ok_or(SnapshotError::ResourceLimitExceeded(
                "maximum_temporary_bytes",
            ))?;
        writer.write_all(&encoded)?;
        writer.write_all(b"\n")?;
    }
    writer.flush()?;
    writer.get_ref().sync_all()?;
    chunk.clear();
    runs.push(path);
    Ok(run_bytes)
}

#[expect(
    clippy::too_many_arguments,
    reason = "the output observation binds every frozen source-scope field"
)]
#[expect(
    clippy::too_many_lines,
    reason = "the atomic merge keeps output bytes, all three digests, and filesystem durability in one failure scope"
)]
fn merge_sorted_runs(
    runs: &[PathBuf],
    run_bytes: u64,
    manifest_output: &Path,
    dataset: &str,
    bucket: &str,
    prefix: &str,
    observed_at: &str,
    list_requests: u64,
    maximum_temporary_bytes: u64,
) -> Result<SourceObservation, SnapshotError> {
    let parent = manifest_output
        .parent()
        .ok_or_else(|| SnapshotError::InvalidPath(manifest_output.display().to_string()))?;
    std::fs::create_dir_all(parent)?;
    if manifest_output.exists() {
        return Err(SnapshotError::OutputAlreadyExists(
            manifest_output.display().to_string(),
        ));
    }
    let temporary = parent.join(format!(
        ".{}.tmp-{}",
        manifest_output
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("manifest"),
        std::process::id()
    ));
    let output_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|source| {
            if source.kind() == std::io::ErrorKind::AlreadyExists {
                SnapshotError::OutputAlreadyExists(temporary.display().to_string())
            } else {
                SnapshotError::Io(source)
            }
        })?;
    let result = (|| {
        let mut readers = runs
            .iter()
            .map(File::open)
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(BufReader::new)
            .collect::<Vec<_>>();
        let mut heap = BinaryHeap::new();
        for (run_index, reader) in readers.iter_mut().enumerate() {
            if let Some(object) = read_run_object(reader)? {
                heap.push(RunHead { object, run_index });
            }
        }
        let mut writer = BufWriter::new(output_file);
        let mut manifest_digest = Sha256::new();
        let mut object_digest = Sha256::new();
        object_digest.update(SOURCE_OBJECT_SET_SCHEMA);
        object_digest.update(b"\0");
        let mut metadata_digest = Sha256::new();
        metadata_digest.update(SOURCE_METADATA_SET_SCHEMA);
        metadata_digest.update(b"\0");
        let mut previous_key: Option<(String, String)> = None;
        let mut output_bytes = 0_u64;
        let mut objects = 0_u64;
        let mut bytes = 0_u64;
        while let Some(head) = heap.pop() {
            let key = (head.object.bucket.clone(), head.object.key.clone());
            if previous_key.as_ref() == Some(&key) {
                return Err(SnapshotError::DuplicateKey(format!("{}/{}", key.0, key.1)));
            }
            let encoded = serde_json::to_vec(&head.object)?;
            let encoded_length = u64::try_from(encoded.len().saturating_add(1))
                .map_err(|_| SnapshotError::ResourceLimitExceeded("maximum_temporary_bytes"))?;
            output_bytes = output_bytes
                .checked_add(encoded_length)
                .filter(|value| {
                    run_bytes
                        .checked_add(*value)
                        .is_some_and(|total| total <= maximum_temporary_bytes)
                })
                .ok_or(SnapshotError::ResourceLimitExceeded(
                    "maximum_temporary_bytes",
                ))?;
            writer.write_all(&encoded)?;
            writer.write_all(b"\n")?;
            manifest_digest.update(&encoded);
            manifest_digest.update(b"\n");
            update_object_digest(&mut object_digest, &head.object, false)?;
            update_object_digest(&mut metadata_digest, &head.object, true)?;
            objects = objects
                .checked_add(1)
                .ok_or(SnapshotError::ObjectCountOverflow)?;
            bytes = bytes
                .checked_add(head.object.size)
                .ok_or(SnapshotError::ByteCountOverflow)?;
            previous_key = Some(key);
            if let Some(object) = read_run_object(&mut readers[head.run_index])? {
                heap.push(RunHead {
                    object,
                    run_index: head.run_index,
                });
            }
        }
        if objects == 0 {
            return Err(SnapshotError::EmptyInventory);
        }
        writer.flush()?;
        writer.get_ref().sync_all()?;
        std::fs::rename(&temporary, manifest_output)?;
        File::open(parent)?.sync_all()?;
        Ok(SourceObservation {
            schema: SOURCE_OBSERVATION_SCHEMA.to_owned(),
            dataset: dataset.to_owned(),
            observed_at: observed_at.to_owned(),
            bucket: bucket.to_owned(),
            prefix: prefix.to_owned(),
            listing_complete: true,
            list_requests,
            objects,
            bytes,
            manifest_schema: SOURCE_MANIFEST_SCHEMA.to_owned(),
            canonical_manifest_sha256: hex::encode(manifest_digest.finalize()),
            object_set_schema: SOURCE_OBJECT_SET_SCHEMA.to_owned(),
            object_set_sha256: hex::encode(object_digest.finalize()),
            metadata_schema: SOURCE_METADATA_SET_SCHEMA.to_owned(),
            metadata_sha256: hex::encode(metadata_digest.finalize()),
        })
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

fn read_run_object(
    reader: &mut BufReader<File>,
) -> Result<Option<CanonicalSourceObject>, SnapshotError> {
    let mut line = String::new();
    if reader.read_line(&mut line)? == 0 {
        return Ok(None);
    }
    let line = line
        .strip_suffix('\n')
        .ok_or(SnapshotError::NonCanonicalManifest)?;
    let object = serde_json::from_str::<CanonicalSourceObject>(line)?;
    validate_canonical_object(&object)?;
    Ok(Some(object))
}

fn update_object_digest(
    digest: &mut Sha256,
    object: &CanonicalSourceObject,
    include_metadata: bool,
) -> Result<(), SnapshotError> {
    update_field(digest, object.bucket.as_bytes())?;
    update_field(digest, object.key.as_bytes())?;
    digest.update(object.size.to_be_bytes());
    update_field(digest, object.etag.as_deref().unwrap_or("").as_bytes())?;
    update_field(
        digest,
        object.version_id.as_deref().unwrap_or("").as_bytes(),
    )?;
    if include_metadata {
        update_field(
            digest,
            object.last_modified.as_deref().unwrap_or("").as_bytes(),
        )?;
    }
    Ok(())
}

/// Writes canonical JSONL bytes without observation-only fields.
///
/// # Errors
///
/// Returns an I/O or serialization error.
pub fn write_canonical_manifest(
    path: &Path,
    objects: &[CanonicalSourceObject],
) -> Result<(), SnapshotError> {
    let parent = path
        .parent()
        .ok_or_else(|| SnapshotError::InvalidPath(path.display().to_string()))?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("manifest"),
        std::process::id()
    ));
    let result = (|| {
        let mut writer = BufWriter::new(File::create(&temporary)?);
        for object in objects {
            serde_json::to_writer(&mut writer, object)?;
            writer.write_all(b"\n")?;
        }
        writer.flush()?;
        writer.get_ref().sync_all()?;
        std::fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok(())
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

/// Loads a canonical manifest and rejects duplicates or invalid records.
///
/// # Errors
///
/// Returns an error for malformed input.
pub fn load_canonical_manifest(path: &Path) -> Result<Vec<CanonicalSourceObject>, SnapshotError> {
    let reader = BufReader::new(File::open(path)?);
    let mut objects = Vec::new();
    for (index, line) in reader.lines().enumerate() {
        let line = line?;
        if line.is_empty() {
            return Err(SnapshotError::NonCanonicalManifest);
        }
        let object = serde_json::from_str::<CanonicalSourceObject>(&line).map_err(|source| {
            SnapshotError::InvalidRecord {
                line: index + 1,
                source,
            }
        })?;
        validate_canonical_object(&object)?;
        objects.push(object);
    }
    for pair in objects.windows(2) {
        if pair[0].bucket == pair[1].bucket && pair[0].key == pair[1].key {
            return Err(SnapshotError::DuplicateKey(format!(
                "{}/{}",
                pair[0].bucket, pair[0].key
            )));
        }
        if (&pair[0].bucket, &pair[0].key) > (&pair[1].bucket, &pair[1].key) {
            return Err(SnapshotError::NonCanonicalManifest);
        }
    }
    if objects.is_empty() || std::fs::read(path)? != canonical_jsonl(&objects)? {
        return Err(SnapshotError::NonCanonicalManifest);
    }
    Ok(objects)
}

/// Independently rebuilds and verifies every observation claim from the exact
/// canonical manifest bytes.
///
/// # Errors
///
/// Returns an error for an unsupported schema, non-canonical manifest, scope
/// mismatch, or any count or digest mismatch.
pub fn verify_canonical_snapshot(
    manifest: &Path,
    observation: &SourceObservation,
) -> Result<SnapshotVerification, SnapshotError> {
    require_schema(
        "observation.schema",
        &observation.schema,
        SOURCE_OBSERVATION_SCHEMA,
    )?;
    require_schema(
        "observation.manifest_schema",
        &observation.manifest_schema,
        SOURCE_MANIFEST_SCHEMA,
    )?;
    require_schema(
        "observation.object_set_schema",
        &observation.object_set_schema,
        SOURCE_OBJECT_SET_SCHEMA,
    )?;
    require_schema(
        "observation.metadata_schema",
        &observation.metadata_schema,
        SOURCE_METADATA_SET_SCHEMA,
    )?;
    require_nonempty("dataset", &observation.dataset)?;
    require_nonempty("bucket", &observation.bucket)?;
    require_nonempty("observed_at", &observation.observed_at)?;
    if !observation.listing_complete {
        return Err(SnapshotError::IncompleteListing);
    }
    if observation.list_requests == 0 {
        return Err(SnapshotError::InvalidField {
            field: "list_requests",
            reason: "must be positive".to_owned(),
        });
    }

    let objects = load_canonical_manifest(manifest)?;
    for object in &objects {
        validate_object(object, &observation.bucket, &observation.prefix)?;
    }
    let canonical_manifest_sha256 = hex::encode(Sha256::digest(std::fs::read(manifest)?));
    let object_set_sha256 = object_set_root(&objects, false)?;
    let metadata_sha256 = object_set_root(&objects, true)?;
    let bytes = objects.iter().try_fold(0_u64, |total, object| {
        total
            .checked_add(object.size)
            .ok_or(SnapshotError::ByteCountOverflow)
    })?;
    let object_count =
        u64::try_from(objects.len()).map_err(|_| SnapshotError::ObjectCountOverflow)?;
    for (field, matches) in [
        (
            "canonical_manifest_sha256",
            canonical_manifest_sha256 == observation.canonical_manifest_sha256,
        ),
        (
            "object_set_sha256",
            object_set_sha256 == observation.object_set_sha256,
        ),
        (
            "metadata_sha256",
            metadata_sha256 == observation.metadata_sha256,
        ),
        ("objects", object_count == observation.objects),
        ("bytes", bytes == observation.bytes),
    ] {
        if !matches {
            return Err(SnapshotError::ObservationMismatch(field));
        }
    }
    Ok(SnapshotVerification {
        schema: VERIFICATION_SCHEMA.to_owned(),
        dataset: observation.dataset.clone(),
        manifest_schema: observation.manifest_schema.clone(),
        canonical_manifest_sha256,
        object_set_schema: observation.object_set_schema.clone(),
        object_set_sha256,
        metadata_schema: observation.metadata_schema.clone(),
        metadata_sha256,
        objects: object_count,
        bytes,
        exact: true,
    })
}

/// Compares two complete canonical snapshots and optionally writes the exact
/// added-object manifest consumed by bounded workers.
///
/// # Errors
///
/// Returns an error when serialization or delta output fails.
pub fn diff_snapshots(
    previous: &[CanonicalSourceObject],
    current: &[CanonicalSourceObject],
    delta_output: Option<&Path>,
) -> Result<SnapshotDiff, SnapshotError> {
    let previous_by_key = index_by_key(previous)?;
    let current_by_key = index_by_key(current)?;
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut replaced = Vec::new();
    let mut metadata_changed = Vec::new();
    let mut unchanged = 0_u64;
    for (key, object) in &current_by_key {
        match previous_by_key.get(key) {
            None => added.push((*object).clone()),
            Some(prior) if transfer_identity(prior) != transfer_identity(object) => {
                replaced.push(key.clone());
            }
            Some(prior) if *prior != *object => metadata_changed.push(key.clone()),
            Some(_) => unchanged += 1,
        }
    }
    for key in previous_by_key.keys() {
        if !current_by_key.contains_key(key) {
            removed.push(key.clone());
        }
    }
    if let Some(path) = delta_output {
        write_canonical_manifest(path, &added)?;
    }
    let added_bytes = added.iter().try_fold(0_u64, |total, object| {
        total
            .checked_add(object.size)
            .ok_or(SnapshotError::ByteCountOverflow)
    })?;
    let transition = if !removed.is_empty() || !replaced.is_empty() {
        Transition::NonAppend
    } else if !added.is_empty() {
        Transition::AppendOnly
    } else if !metadata_changed.is_empty() {
        Transition::MetadataOnly
    } else {
        Transition::Identical
    };
    let examples = ChangeExamples {
        added: sample_keys(added.iter().map(object_key)),
        removed: sample_keys(removed.iter().cloned()),
        replaced: sample_keys(replaced.iter().cloned()),
        metadata_changed: sample_keys(metadata_changed.iter().cloned()),
    };
    Ok(SnapshotDiff {
        schema: DIFF_SCHEMA.to_owned(),
        transition,
        object_set_schema: SOURCE_OBJECT_SET_SCHEMA.to_owned(),
        previous_object_set_sha256: object_set_root(previous, false)?,
        current_object_set_sha256: object_set_root(current, false)?,
        added_objects: u64::try_from(added.len())
            .map_err(|_| SnapshotError::ObjectCountOverflow)?,
        added_bytes,
        removed_objects: u64::try_from(removed.len())
            .map_err(|_| SnapshotError::ObjectCountOverflow)?,
        replaced_objects: u64::try_from(replaced.len())
            .map_err(|_| SnapshotError::ObjectCountOverflow)?,
        metadata_changed_objects: u64::try_from(metadata_changed.len())
            .map_err(|_| SnapshotError::ObjectCountOverflow)?,
        unchanged_objects: unchanged,
        examples,
    })
}

fn canonical_jsonl(objects: &[CanonicalSourceObject]) -> Result<Vec<u8>, SnapshotError> {
    let mut bytes = Vec::new();
    for object in objects {
        serde_json::to_writer(&mut bytes, object)?;
        bytes.push(b'\n');
    }
    Ok(bytes)
}

fn object_set_root(
    objects: &[CanonicalSourceObject],
    include_metadata: bool,
) -> Result<String, SnapshotError> {
    let mut ordered = objects.to_vec();
    ordered.sort_by(|left, right| (&left.bucket, &left.key).cmp(&(&right.bucket, &right.key)));
    let mut digest = Sha256::new();
    digest.update(if include_metadata {
        SOURCE_METADATA_SET_SCHEMA
    } else {
        SOURCE_OBJECT_SET_SCHEMA
    });
    digest.update(b"\0");
    for object in &ordered {
        update_field(&mut digest, object.bucket.as_bytes())?;
        update_field(&mut digest, object.key.as_bytes())?;
        digest.update(object.size.to_be_bytes());
        update_field(&mut digest, object.etag.as_deref().unwrap_or("").as_bytes())?;
        update_field(
            &mut digest,
            object.version_id.as_deref().unwrap_or("").as_bytes(),
        )?;
        if include_metadata {
            update_field(
                &mut digest,
                object.last_modified.as_deref().unwrap_or("").as_bytes(),
            )?;
        }
    }
    Ok(hex::encode(digest.finalize()))
}

fn update_field(digest: &mut Sha256, bytes: &[u8]) -> Result<(), SnapshotError> {
    let length = u64::try_from(bytes.len()).map_err(|_| SnapshotError::FieldLengthOverflow)?;
    digest.update(length.to_be_bytes());
    digest.update(bytes);
    Ok(())
}

fn index_by_key(
    objects: &[CanonicalSourceObject],
) -> Result<BTreeMap<String, &CanonicalSourceObject>, SnapshotError> {
    let mut indexed = BTreeMap::new();
    for object in objects {
        let key = object_key(object);
        if indexed.insert(key.clone(), object).is_some() {
            return Err(SnapshotError::DuplicateKey(key));
        }
    }
    Ok(indexed)
}

fn transfer_identity(
    object: &CanonicalSourceObject,
) -> (&str, &str, u64, Option<&str>, Option<&str>) {
    (
        &object.bucket,
        &object.key,
        object.size,
        object.etag.as_deref(),
        object.version_id.as_deref(),
    )
}

fn validate_object(
    object: &CanonicalSourceObject,
    bucket: &str,
    prefix: &str,
) -> Result<(), SnapshotError> {
    validate_canonical_object(object)?;
    if object.bucket != bucket {
        return Err(SnapshotError::MixedBucket {
            expected: bucket.to_owned(),
            actual: object.bucket.clone(),
        });
    }
    if !prefix.is_empty() && !object.key.starts_with(prefix) {
        return Err(SnapshotError::OutsidePrefix(object.key.clone()));
    }
    Ok(())
}

fn validate_canonical_object(object: &CanonicalSourceObject) -> Result<(), SnapshotError> {
    require_nonempty("object.bucket", &object.bucket)?;
    require_nonempty("object.key", &object.key)?;
    for (field, value) in [
        ("object.etag", &object.etag),
        ("object.last_modified", &object.last_modified),
        ("object.version_id", &object.version_id),
    ] {
        if value.as_ref().is_some_and(|value| {
            value.is_empty()
                || value == "null"
                || value.trim() != value
                || value.starts_with('"')
                || value.ends_with('"')
        }) {
            return Err(SnapshotError::InvalidField {
                field,
                reason: "must use the normalized canonical representation".to_owned(),
            });
        }
    }
    Ok(())
}

fn require_schema(
    field: &'static str,
    actual: &str,
    expected: &'static str,
) -> Result<(), SnapshotError> {
    if actual != expected {
        return Err(SnapshotError::UnsupportedSchema {
            field,
            expected,
            actual: actual.to_owned(),
        });
    }
    Ok(())
}

fn normalize_optional(value: Option<String>) -> Option<String> {
    value.and_then(|value| {
        let value = value.trim().trim_matches('"').to_owned();
        (!value.is_empty() && value != "null").then_some(value)
    })
}

fn object_key(object: &CanonicalSourceObject) -> String {
    format!("{}/{}", object.bucket, object.key)
}

fn sample_keys(iterator: impl Iterator<Item = String>) -> Vec<String> {
    iterator.take(20).collect()
}

fn require_nonempty(field: &'static str, value: &str) -> Result<(), SnapshotError> {
    if value.is_empty() {
        return Err(SnapshotError::InvalidField {
            field,
            reason: "must not be empty".to_owned(),
        });
    }
    Ok(())
}

/// Snapshot construction and comparison failures.
#[derive(Debug, Error)]
pub enum SnapshotError {
    /// Underlying I/O failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// JSON serialization failure.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Invalid typed field.
    #[error("invalid {field}: {reason}")]
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Rejection reason.
        reason: String,
    },
    /// Malformed JSONL record.
    #[error("invalid inventory record at line {line}: {source}")]
    InvalidRecord {
        /// One-based JSONL line number.
        line: usize,
        /// JSON decoder failure.
        source: serde_json::Error,
    },
    /// A listing must be complete before it can become a snapshot.
    #[error("incomplete listing cannot become a source snapshot")]
    IncompleteListing,
    /// Empty inventories are rejected to prevent accidental scope mistakes.
    #[error("inventory is empty")]
    EmptyInventory,
    /// Two records used the same bucket and key.
    #[error("duplicate source key: {0}")]
    DuplicateKey(String),
    /// A record came from another bucket.
    #[error("mixed source bucket: expected {expected}, got {actual}")]
    MixedBucket {
        /// Declared snapshot bucket.
        expected: String,
        /// Bucket found in the record.
        actual: String,
    },
    /// A record escaped the declared prefix.
    #[error("source key is outside the declared prefix: {0}")]
    OutsidePrefix(String),
    /// Output path has no usable parent.
    #[error("invalid output path: {0}")]
    InvalidPath(String),
    /// Aggregate body length overflowed.
    #[error("snapshot byte count overflow")]
    ByteCountOverflow,
    /// Object count overflowed the external representation.
    #[error("snapshot object count overflow")]
    ObjectCountOverflow,
    /// A canonical field cannot be length-prefixed.
    #[error("snapshot field length overflow")]
    FieldLengthOverflow,
    /// External sealing limits are internally inconsistent.
    #[error("external catalog seal limits are invalid")]
    InvalidExternalSealLimits,
    /// A frozen executor resource ceiling was exceeded.
    #[error("catalog seal exceeded {0}")]
    ResourceLimitExceeded(&'static str),
    /// The unique owned sort workspace already exists.
    #[error("catalog sort workspace already exists: {0}")]
    SortWorkspaceExists(String),
    /// Immutable external-seal output must never be replaced.
    #[error("catalog seal output already exists: {0}")]
    OutputAlreadyExists(String),
    /// Canonical JSONL bytes were not exact, sorted, and normalized.
    #[error("source manifest is not in its exact canonical JSONL representation")]
    NonCanonicalManifest,
    /// Observation or root schema is not supported.
    #[error("unsupported {field}: expected {expected}, got {actual}")]
    UnsupportedSchema {
        /// Field containing the schema.
        field: &'static str,
        /// Supported schema.
        expected: &'static str,
        /// Observed schema.
        actual: String,
    },
    /// A recomputed observation field differed from its descriptor.
    #[error("source observation does not match its canonical manifest: {0}")]
    ObservationMismatch(&'static str),
}

#[cfg(test)]
mod tests {
    use super::{
        CatalogVersionReport, ExternalSealLimits, SOURCE_MANIFEST_SCHEMA,
        SOURCE_METADATA_SET_SCHEMA, SOURCE_OBJECT_SET_SCHEMA, SOURCE_OBSERVATION_SCHEMA,
        SnapshotError, Transition, canonicalize_inventory, diff_snapshots, load_canonical_manifest,
        seal_inventory_external, verify_canonical_snapshot, write_canonical_manifest,
    };
    use std::fs;

    fn inventory(path: &std::path::Path, observed_at: &str, suffix: &str) {
        fs::write(
            path,
            format!(
                "{{\"bucket\":\"bucket\",\"key\":\"prefix/a\",\"size\":3,\"etag\":\"\\\"aaa\\\"\",\"last_modified\":\"2026-07-01T00:00:00Z\",\"version_id\":null,\"observed_at\":\"{observed_at}\"}}\n{suffix}"
            ),
        )
        .expect("inventory");
    }

    #[test]
    fn repeated_observations_share_canonical_identity() {
        let directory = tempfile::tempdir().expect("tempdir");
        let first = directory.path().join("first.jsonl");
        let second = directory.path().join("second.jsonl");
        inventory(&first, "2026-07-01T01:00:00Z", "");
        inventory(&second, "2026-07-02T01:00:00Z", "");
        let first = canonicalize_inventory(&first, "dataset", "bucket", "prefix", "one", 1, true)
            .expect("first");
        let second = canonicalize_inventory(&second, "dataset", "bucket", "prefix", "two", 1, true)
            .expect("second");
        assert_eq!(first.objects, second.objects);
        assert_eq!(
            first.observation.object_set_sha256,
            second.observation.object_set_sha256
        );
        assert_eq!(
            first.observation.canonical_manifest_sha256,
            second.observation.canonical_manifest_sha256
        );
        assert_eq!(first.observation.schema, SOURCE_OBSERVATION_SCHEMA);
        assert_eq!(first.observation.manifest_schema, SOURCE_MANIFEST_SCHEMA);
        assert_eq!(
            first.observation.object_set_schema,
            SOURCE_OBJECT_SET_SCHEMA
        );
        assert_eq!(
            first.observation.metadata_schema,
            SOURCE_METADATA_SET_SCHEMA
        );
        assert_eq!(
            first.observation.object_set_sha256,
            "07aa617d3542cdbb612e7a085707e8f6ae20fe75931ae7b4b97a0e058b421475"
        );
        assert_eq!(
            first.observation.metadata_sha256,
            "ee8af28cb79b64db17b2a329e4353dd9cb1778e6f992d208b2d0798003db163f"
        );
    }

    #[test]
    fn external_seal_matches_in_memory_canonical_identity() {
        let directory = tempfile::tempdir().expect("tempdir");
        let inventory_path = directory.path().join("inventory.jsonl");
        let manifest_path = directory.path().join("external/objects.jsonl");
        let temporary = directory.path().join("sort");
        let records = (0..500)
            .rev()
            .map(|key| {
                format!(
                    "{{\"bucket\":\"bucket\",\"key\":\"prefix/{key:04}\",\"size\":3,\"etag\":\"{key:04}\",\"last_modified\":\"2026-07-01T00:00:00Z\",\"version_id\":null,\"observed_at\":\"one\"}}"
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&inventory_path, format!("{records}\n")).expect("inventory");
        let expected = canonicalize_inventory(
            &inventory_path,
            "dataset",
            "bucket",
            "prefix",
            "one",
            3,
            true,
        )
        .expect("in-memory seal");
        let actual = seal_inventory_external(
            &inventory_path,
            &temporary,
            &manifest_path,
            "dataset",
            "bucket",
            "prefix",
            "one",
            3,
            true,
            ExternalSealLimits {
                maximum_objects: 500,
                maximum_memory_bytes: 64 * 1_024,
                maximum_temporary_bytes: 1_024 * 1_024,
            },
        )
        .expect("external seal");
        assert_eq!(
            load_canonical_manifest(&manifest_path).expect("manifest"),
            expected.objects
        );
        assert_eq!(actual, expected.observation);
        assert_eq!(fs::read_dir(&temporary).expect("temporary").count(), 0);
        let original = fs::read(&manifest_path).expect("original manifest");
        let error = seal_inventory_external(
            &inventory_path,
            &temporary,
            &manifest_path,
            "dataset",
            "bucket",
            "prefix",
            "one",
            3,
            true,
            ExternalSealLimits {
                maximum_objects: 500,
                maximum_memory_bytes: 64 * 1_024,
                maximum_temporary_bytes: 1_024 * 1_024,
            },
        )
        .expect_err("immutable output cannot be replaced");
        assert!(matches!(error, SnapshotError::OutputAlreadyExists(_)));
        assert_eq!(fs::read(&manifest_path).expect("manifest"), original);
        assert_eq!(fs::read_dir(&temporary).expect("temporary").count(), 0);
    }

    #[test]
    fn external_seal_fails_closed_and_cleans_owned_runs_at_object_limit() {
        let directory = tempfile::tempdir().expect("tempdir");
        let inventory_path = directory.path().join("inventory.jsonl");
        let manifest_path = directory.path().join("objects.jsonl");
        let temporary = directory.path().join("sort");
        let records = ["a", "b", "c", "d", "e"]
            .into_iter()
            .map(|key| {
                format!(
                    "{{\"bucket\":\"bucket\",\"key\":\"prefix/{key}\",\"size\":3,\"etag\":\"{key}\",\"last_modified\":\"2026-07-01T00:00:00Z\",\"version_id\":null,\"observed_at\":\"one\"}}"
                )
            })
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&inventory_path, format!("{records}\n")).expect("inventory");
        let error = seal_inventory_external(
            &inventory_path,
            &temporary,
            &manifest_path,
            "dataset",
            "bucket",
            "prefix",
            "one",
            1,
            true,
            ExternalSealLimits {
                maximum_objects: 4,
                maximum_memory_bytes: 64 * 1_024,
                maximum_temporary_bytes: 64 * 1_024,
            },
        )
        .expect_err("the frozen object ceiling must stop the seal");
        assert!(matches!(
            error,
            SnapshotError::ResourceLimitExceeded("maximum_listed_objects")
        ));
        assert!(!manifest_path.exists());
        assert_eq!(fs::read_dir(&temporary).expect("temporary").count(), 0);
    }

    #[test]
    fn worker_and_rust_share_catalog_version_report_v1() {
        let report: CatalogVersionReport =
            serde_json::from_str(include_str!("../testdata/catalog-version-report-v1.json"))
                .expect("shared catalog report");
        report.validate().expect("valid catalog report");
        assert_eq!(report.sequence, 2);
        assert_eq!(report.predecessor_sequence, 1);
        assert!(report.delta.is_some());
    }

    #[test]
    fn append_diff_writes_exact_worker_delta() {
        let directory = tempfile::tempdir().expect("tempdir");
        let previous_path = directory.path().join("previous.jsonl");
        let current_path = directory.path().join("current.jsonl");
        let delta_path = directory.path().join("delta.jsonl");
        inventory(&previous_path, "one", "");
        inventory(
            &current_path,
            "two",
            "{\"bucket\":\"bucket\",\"key\":\"prefix/b\",\"size\":5,\"etag\":\"bbb\",\"last_modified\":null,\"version_id\":null,\"observed_at\":\"two\"}\n",
        );
        let previous = canonicalize_inventory(
            &previous_path,
            "dataset",
            "bucket",
            "prefix",
            "one",
            1,
            true,
        )
        .expect("previous");
        let current =
            canonicalize_inventory(&current_path, "dataset", "bucket", "prefix", "two", 1, true)
                .expect("current");
        let diff =
            diff_snapshots(&previous.objects, &current.objects, Some(&delta_path)).expect("diff");
        assert_eq!(diff.transition, Transition::AppendOnly);
        assert_eq!(diff.added_objects, 1);
        assert_eq!(diff.added_bytes, 5);
        let delta = load_canonical_manifest(&delta_path).expect("delta");
        assert_eq!(delta.len(), 1);
        assert_eq!(delta[0].key, "prefix/b");
    }

    #[test]
    fn replacement_is_not_automatic_append() {
        let directory = tempfile::tempdir().expect("tempdir");
        let inventory_path = directory.path().join("inventory.jsonl");
        inventory(&inventory_path, "one", "");
        let previous = canonicalize_inventory(
            &inventory_path,
            "dataset",
            "bucket",
            "prefix",
            "one",
            1,
            true,
        )
        .expect("previous");
        let mut current = previous.objects.clone();
        current[0].etag = Some("changed".to_owned());
        let diff = diff_snapshots(&previous.objects, &current, None).expect("diff");
        assert_eq!(diff.transition, Transition::NonAppend);
        assert_eq!(diff.replaced_objects, 1);
    }

    #[test]
    fn canonical_writer_is_round_trippable() {
        let directory = tempfile::tempdir().expect("tempdir");
        let inventory_path = directory.path().join("inventory.jsonl");
        let output = directory.path().join("nested/objects.jsonl");
        inventory(&inventory_path, "one", "");
        let snapshot = canonicalize_inventory(
            &inventory_path,
            "dataset",
            "bucket",
            "prefix",
            "one",
            1,
            true,
        )
        .expect("snapshot");
        write_canonical_manifest(&output, &snapshot.objects).expect("write");
        assert_eq!(
            load_canonical_manifest(&output).expect("load"),
            snapshot.objects
        );
        let verification = verify_canonical_snapshot(&output, &snapshot.observation)
            .expect("verify canonical snapshot");
        assert!(verification.exact);
        assert_eq!(verification.objects, 1);

        let bytes = fs::read(&output).expect("canonical bytes");
        fs::write(&output, &bytes[..bytes.len() - 1]).expect("remove final newline");
        assert!(matches!(
            load_canonical_manifest(&output),
            Err(SnapshotError::NonCanonicalManifest)
        ));
    }

    #[test]
    fn verification_rejects_observation_drift() {
        let directory = tempfile::tempdir().expect("tempdir");
        let inventory_path = directory.path().join("inventory.jsonl");
        let output = directory.path().join("objects.jsonl");
        inventory(&inventory_path, "one", "");
        let mut snapshot = canonicalize_inventory(
            &inventory_path,
            "dataset",
            "bucket",
            "prefix",
            "one",
            1,
            true,
        )
        .expect("snapshot");
        write_canonical_manifest(&output, &snapshot.objects).expect("write");
        snapshot.observation.bytes += 1;
        assert!(matches!(
            verify_canonical_snapshot(&output, &snapshot.observation),
            Err(SnapshotError::ObservationMismatch("bytes"))
        ));
    }
}
