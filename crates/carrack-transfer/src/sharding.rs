//! Deterministic byte-balanced planning for finite Lightsail jobs.

use chrono::{DateTime, NaiveDate, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, BufWriter, Write as _};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use thiserror::Error;

/// Current finite shard-plan schema.
pub const SHARD_PLAN_SCHEMA: &str = "carrack-shard-plan/v1";

static KEY_DATE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?:^|[/=_-])(20[0-9]{2})-?([01][0-9])-?([0-3][0-9])(?:[T/_.-]|$)")
        .expect("static key-date regex")
});

/// Source object representation accepted by the finite transfer worker.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct WorkerSourceObject {
    /// Source bucket.
    pub bucket: String,
    /// Exact source key.
    pub key: String,
    /// Advertised body size.
    pub size: u64,
    /// Source `ETag` when present.
    #[serde(default)]
    pub etag: Option<String>,
    /// Source last-modified timestamp when present.
    #[serde(default)]
    pub last_modified: Option<String>,
    /// Source version identity when present.
    #[serde(default)]
    pub version_id: Option<String>,
    /// Observation timestamp. Historical worker manifests may omit it.
    #[serde(default)]
    pub observed_at: String,
}

/// Exact totals and immutable manifest identity for one worker shard.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ShardSummary {
    /// Zero-based shard index.
    pub index: usize,
    /// Objects assigned to this shard.
    pub objects: usize,
    /// Aggregate source bytes assigned to this shard.
    pub bytes: u64,
    /// First key in newest-first processing order.
    pub first_priority_key: String,
    /// Last key in newest-first processing order.
    pub last_priority_key: String,
    /// Written exact shard manifest, when requested.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub manifest_path: String,
    /// SHA-256 of the exact shard manifest bytes, when written.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub manifest_sha256: String,
}

/// Deterministic plan shared by hawk and finite workers.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ShardPlan {
    /// Stable schema discriminator.
    pub schema: String,
    /// SHA-256 of the exact input manifest bytes.
    pub manifest_sha256: String,
    /// Optional newest-object limit; zero selects all objects.
    pub newest: usize,
    /// Selected object count.
    pub objects: usize,
    /// Selected aggregate bytes.
    pub bytes: u64,
    /// Per-worker finite assignments.
    pub shards: Vec<ShardSummary>,
}

/// Builds a deterministic byte-balanced plan without writing shard manifests.
///
/// # Errors
///
/// Returns an error for malformed or empty input, invalid planner arguments,
/// aggregate overflow, or I/O failure.
pub fn build_shard_plan(
    manifest: &Path,
    newest: usize,
    shard_count: usize,
) -> Result<ShardPlan, ShardingError> {
    build(manifest, newest, shard_count, None)
}

/// Builds a plan and atomically writes one exact immutable manifest per shard.
///
/// # Errors
///
/// Returns an error for the same conditions as [`build_shard_plan`] or when an
/// output already exists and would otherwise be overwritten.
pub fn write_shard_manifests(
    manifest: &Path,
    newest: usize,
    shard_count: usize,
    output_directory: &Path,
) -> Result<ShardPlan, ShardingError> {
    if output_directory.as_os_str().is_empty() {
        return Err(ShardingError::InvalidArgument(
            "output directory must not be empty",
        ));
    }
    build(manifest, newest, shard_count, Some(output_directory))
}

fn build(
    manifest: &Path,
    newest: usize,
    shard_count: usize,
    output_directory: Option<&Path>,
) -> Result<ShardPlan, ShardingError> {
    if shard_count == 0 {
        return Err(ShardingError::InvalidArgument(
            "shard count must be positive",
        ));
    }
    let (manifest_sha256, mut objects) = read_manifest(manifest)?;
    objects.sort_by(|left, right| {
        priority_time(right)
            .cmp(&priority_time(left))
            .then_with(|| right.key.cmp(&left.key))
    });
    if newest > 0 && newest < objects.len() {
        objects.truncate(newest);
    }
    if shard_count > objects.len() {
        return Err(ShardingError::TooManyShards {
            shards: shard_count,
            objects: objects.len(),
        });
    }
    if let Some(directory) = output_directory {
        std::fs::create_dir_all(directory)?;
    }

    let bytes = sum_bytes(&objects)?;
    let assignments = assign_shards(&objects, shard_count)?;
    let mut summaries = Vec::with_capacity(shard_count);
    for (index, selected) in assignments.iter().enumerate() {
        let mut manifest_path = String::new();
        let mut manifest_digest = String::new();
        if let Some(directory) = output_directory {
            let path = directory.join(format!("shard-{index:03}.jsonl"));
            manifest_digest = write_manifest(&path, selected)?;
            manifest_path = path.to_string_lossy().into_owned();
        }
        summaries.push(ShardSummary {
            index,
            objects: selected.len(),
            bytes: sum_bytes(selected)?,
            first_priority_key: selected
                .first()
                .map_or_else(String::new, |object| object.key.clone()),
            last_priority_key: selected
                .last()
                .map_or_else(String::new, |object| object.key.clone()),
            manifest_path,
            manifest_sha256: manifest_digest,
        });
    }
    Ok(ShardPlan {
        schema: SHARD_PLAN_SCHEMA.to_owned(),
        manifest_sha256,
        newest,
        objects: objects.len(),
        bytes,
        shards: summaries,
    })
}

fn read_manifest(path: &Path) -> Result<(String, Vec<WorkerSourceObject>), ShardingError> {
    let content = std::fs::read(path)?;
    let digest = hex::encode(Sha256::digest(&content));
    let mut objects = Vec::new();
    for (index, line) in BufReader::new(content.as_slice()).lines().enumerate() {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        let object: WorkerSourceObject =
            serde_json::from_str(&line).map_err(|source| ShardingError::InvalidManifestRecord {
                line: index + 1,
                source,
            })?;
        if object.bucket.is_empty() || object.key.is_empty() {
            return Err(ShardingError::InvalidObject(index + 1));
        }
        objects.push(object);
    }
    if objects.is_empty() {
        return Err(ShardingError::EmptyManifest);
    }
    Ok((digest, objects))
}

fn assign_shards(
    objects: &[WorkerSourceObject],
    shard_count: usize,
) -> Result<Vec<Vec<WorkerSourceObject>>, ShardingError> {
    let mut shards = vec![Vec::new(); shard_count];
    let mut shard_bytes = vec![0_u64; shard_count];
    for object in objects {
        let selected = shard_bytes
            .iter()
            .enumerate()
            .min_by_key(|(_, bytes)| *bytes)
            .map_or(0, |(index, _)| index);
        shard_bytes[selected] = shard_bytes[selected]
            .checked_add(object.size)
            .ok_or(ShardingError::ByteCountOverflow)?;
        shards[selected].push(object.clone());
    }
    Ok(shards)
}

fn sum_bytes(objects: &[WorkerSourceObject]) -> Result<u64, ShardingError> {
    objects.iter().try_fold(0_u64, |total, object| {
        total
            .checked_add(object.size)
            .ok_or(ShardingError::ByteCountOverflow)
    })
}

fn priority_time(object: &WorkerSourceObject) -> i64 {
    if let Some(captures) = KEY_DATE.captures(&object.key) {
        let year = captures
            .get(1)
            .and_then(|value| value.as_str().parse().ok());
        let month = captures
            .get(2)
            .and_then(|value| value.as_str().parse().ok());
        let day = captures
            .get(3)
            .and_then(|value| value.as_str().parse().ok());
        if let (Some(year), Some(month), Some(day)) = (year, month, day)
            && let Some(date) = NaiveDate::from_ymd_opt(year, month, day)
        {
            return date
                .and_hms_opt(0, 0, 0)
                .expect("midnight is valid")
                .and_utc()
                .timestamp();
        }
    }
    object
        .last_modified
        .as_deref()
        .and_then(|value| DateTime::parse_from_rfc3339(value).ok())
        .map_or(0, |value| value.with_timezone(&Utc).timestamp())
}

fn write_manifest(path: &Path, objects: &[WorkerSourceObject]) -> Result<String, ShardingError> {
    if path.try_exists()? {
        return Err(ShardingError::RefuseOverwrite(path.to_path_buf()));
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let temporary = parent.join(format!(
        ".{}.tmp-{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("shard"),
        std::process::id()
    ));
    let result = (|| -> Result<String, ShardingError> {
        let file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary)?;
        let mut writer = BufWriter::new(file);
        let mut digest = Sha256::new();
        for object in objects {
            let encoded = serde_json::to_vec(object)?;
            writer.write_all(&encoded)?;
            writer.write_all(b"\n")?;
            digest.update(&encoded);
            digest.update(b"\n");
        }
        writer.flush()?;
        writer.get_ref().sync_all()?;
        drop(writer);
        std::fs::rename(&temporary, path)?;
        File::open(parent)?.sync_all()?;
        Ok(hex::encode(digest.finalize()))
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

/// Invalid deterministic finite-shard plan.
#[derive(Debug, Error)]
pub enum ShardingError {
    /// Filesystem failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Malformed JSON record.
    #[error("invalid manifest JSON on line {line}: {source}")]
    InvalidManifestRecord {
        /// One-based line number.
        line: usize,
        /// JSON parser error.
        source: serde_json::Error,
    },
    /// JSON serialization failure.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// The manifest had no objects.
    #[error("manifest is empty")]
    EmptyManifest,
    /// A manifest object lacks its required source identity.
    #[error("invalid manifest object on line {0}")]
    InvalidObject(usize),
    /// Planner argument is invalid.
    #[error("invalid shard plan: {0}")]
    InvalidArgument(&'static str),
    /// More exact workers were requested than selected objects.
    #[error("exact worker count {shards} exceeds selected object count {objects}")]
    TooManyShards {
        /// Requested shard count.
        shards: usize,
        /// Selected object count.
        objects: usize,
    },
    /// Aggregate bytes overflowed a checked `u64` counter.
    #[error("selected object bytes overflow u64")]
    ByteCountOverflow,
    /// Immutable output already exists.
    #[error("refusing to overwrite immutable shard manifest: {0}")]
    RefuseOverwrite(PathBuf),
}

#[cfg(test)]
mod tests {
    use super::{build_shard_plan, write_shard_manifests};
    use std::io::Write as _;

    const INPUT: &str = concat!(
        "{\"bucket\":\"b\",\"key\":\"x/20260703.bin\",\"size\":9}\n",
        "{\"bucket\":\"b\",\"key\":\"x/20260702.bin\",\"size\":8}\n",
        "{\"bucket\":\"b\",\"key\":\"x/20260701.bin\",\"size\":7}\n",
    );

    #[test]
    fn matches_frozen_fleet_planner_golden_vectors() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let manifest = directory.path().join("objects.jsonl");
        let mut file = std::fs::File::create(&manifest).expect("create manifest");
        file.write_all(INPUT.as_bytes()).expect("write manifest");
        file.sync_all().expect("sync manifest");

        let output = directory.path().join("shards");
        let plan = write_shard_manifests(&manifest, 0, 2, &output).expect("write shards");
        assert_eq!(
            plan.manifest_sha256,
            "34865c0869e04a9fbea49721da55271dcdac291bea309613cbd8d6ca37ed9135"
        );
        assert_eq!(plan.objects, 3);
        assert_eq!(plan.bytes, 24);
        assert_eq!(plan.shards[0].objects, 1);
        assert_eq!(plan.shards[0].bytes, 9);
        assert_eq!(
            plan.shards[0].manifest_sha256,
            "fbab1dd68c799783fc32d35a651f5199c7cf2d8f186151e75513ebfa0e33720a"
        );
        assert_eq!(plan.shards[1].objects, 2);
        assert_eq!(plan.shards[1].bytes, 15);
        assert_eq!(
            plan.shards[1].manifest_sha256,
            "a32b24dfe4dcf2e5e2248a327a15d63e46f3d017ce636c56b8bfe62e6fc7e5fc"
        );
    }

    #[test]
    fn dry_plan_and_written_plan_have_identical_assignments() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let manifest = directory.path().join("objects.jsonl");
        std::fs::write(&manifest, INPUT).expect("write manifest");
        let dry = build_shard_plan(&manifest, 2, 2).expect("build plan");
        let written = write_shard_manifests(&manifest, 2, 2, &directory.path().join("shards"))
            .expect("write plan");
        assert_eq!(dry.objects, written.objects);
        assert_eq!(dry.bytes, written.bytes);
        assert_eq!(dry.shards[0].bytes, written.shards[0].bytes);
        assert_eq!(dry.shards[1].bytes, written.shards[1].bytes);
    }

    #[test]
    fn refuses_to_overwrite_an_immutable_shard() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let manifest = directory.path().join("objects.jsonl");
        std::fs::write(&manifest, INPUT).expect("write manifest");
        let output = directory.path().join("shards");
        write_shard_manifests(&manifest, 0, 2, &output).expect("first write");
        assert!(write_shard_manifests(&manifest, 0, 2, &output).is_err());
    }
}
