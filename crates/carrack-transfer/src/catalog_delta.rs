//! Constant-memory adjacent catalog delta generation.

use crate::snapshot::{
    CATALOG_DELTA_SCHEMA, CanonicalSourceObject, SOURCE_METADATA_SET_SCHEMA, SnapshotError,
};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use std::cmp::Ordering;
use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, BufWriter, Write as _};
use std::path::{Path, PathBuf};

/// Hard ceilings for one adjacent catalog comparison.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeltaLimits {
    /// Maximum records read from either complete manifest.
    pub maximum_input_records: u64,
    /// Maximum exact delta bytes written.
    pub maximum_output_bytes: u64,
}

/// Exact result of a complete adjacent comparison.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DeltaSummary {
    /// Stable delta encoding.
    pub schema: &'static str,
    /// Root of the complete predecessor transfer identities.
    pub predecessor_state_root_hex: String,
    /// Root of the complete result transfer identities.
    pub result_state_root_hex: String,
    /// Objects added by the transition.
    pub added_count: u64,
    /// Objects whose retained canonical record changed.
    pub updated_count: u64,
    /// Objects removed by the transition.
    pub deleted_count: u64,
    /// Objects unchanged by the transition.
    pub unchanged_count: u64,
    /// Exact result object count.
    pub result_object_count: u64,
    /// Sum of advertised result source bytes.
    pub result_source_bytes: u64,
    /// Exact uncompressed delta bytes.
    pub delta_bytes: u64,
}

#[derive(Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum DeltaRecord<'a> {
    Add {
        key: &'a str,
        new: &'a CanonicalSourceObject,
    },
    Update {
        key: &'a str,
        old: &'a CanonicalSourceObject,
        new: &'a CanonicalSourceObject,
    },
    Delete {
        key: &'a str,
        old: &'a CanonicalSourceObject,
    },
}

struct ManifestReader {
    lines: std::io::Lines<BufReader<File>>,
    line_number: usize,
    previous_identity: Option<(String, String)>,
    input_records: u64,
}

impl ManifestReader {
    fn open(path: &Path) -> Result<Self, SnapshotError> {
        Ok(Self {
            lines: BufReader::new(File::open(path)?).lines(),
            line_number: 0,
            previous_identity: None,
            input_records: 0,
        })
    }

    fn next(
        &mut self,
        limits: DeltaLimits,
    ) -> Result<Option<CanonicalSourceObject>, SnapshotError> {
        let Some(line) = self.lines.next() else {
            return Ok(None);
        };
        self.line_number += 1;
        let line = line?;
        if line.is_empty() {
            return Err(SnapshotError::NonCanonicalManifest);
        }
        let object = serde_json::from_str::<CanonicalSourceObject>(&line).map_err(|source| {
            SnapshotError::InvalidRecord {
                line: self.line_number,
                source,
            }
        })?;
        let canonical = serde_json::to_string(&object)?;
        if canonical != line || object.bucket.is_empty() || object.key.is_empty() {
            return Err(SnapshotError::NonCanonicalManifest);
        }
        let identity = (object.bucket.clone(), object.key.clone());
        if self
            .previous_identity
            .as_ref()
            .is_some_and(|previous| previous >= &identity)
        {
            return Err(SnapshotError::NonCanonicalManifest);
        }
        self.previous_identity = Some(identity);
        self.input_records = self
            .input_records
            .checked_add(1)
            .ok_or(SnapshotError::ObjectCountOverflow)?;
        if self.input_records > limits.maximum_input_records {
            return Err(SnapshotError::ResourceLimitExceeded(
                "maximum_delta_input_records",
            ));
        }
        Ok(Some(object))
    }
}

struct StateAccumulator {
    digest: Sha256,
    objects: u64,
    bytes: u64,
}

impl StateAccumulator {
    fn new() -> Self {
        let mut digest = Sha256::new();
        digest.update(SOURCE_METADATA_SET_SCHEMA);
        digest.update(b"\0");
        Self {
            digest,
            objects: 0,
            bytes: 0,
        }
    }

    fn add(&mut self, object: &CanonicalSourceObject) -> Result<(), SnapshotError> {
        update_field(&mut self.digest, object.bucket.as_bytes())?;
        update_field(&mut self.digest, object.key.as_bytes())?;
        self.digest.update(object.size.to_be_bytes());
        update_field(
            &mut self.digest,
            object.etag.as_deref().unwrap_or("").as_bytes(),
        )?;
        update_field(
            &mut self.digest,
            object.version_id.as_deref().unwrap_or("").as_bytes(),
        )?;
        update_field(
            &mut self.digest,
            object.last_modified.as_deref().unwrap_or("").as_bytes(),
        )?;
        self.objects = self
            .objects
            .checked_add(1)
            .ok_or(SnapshotError::ObjectCountOverflow)?;
        self.bytes = self
            .bytes
            .checked_add(object.size)
            .ok_or(SnapshotError::ByteCountOverflow)?;
        Ok(())
    }

    fn finish(self) -> String {
        hex::encode(self.digest.finalize())
    }
}

fn update_field(digest: &mut Sha256, bytes: &[u8]) -> Result<(), SnapshotError> {
    let length = u64::try_from(bytes.len()).map_err(|_| SnapshotError::FieldLengthOverflow)?;
    digest.update(length.to_be_bytes());
    digest.update(bytes);
    Ok(())
}

fn identity(object: &CanonicalSourceObject) -> (&str, &str) {
    (&object.bucket, &object.key)
}

fn create_output(path: &Path) -> Result<(PathBuf, File), SnapshotError> {
    if path.exists() {
        return Err(SnapshotError::OutputAlreadyExists(
            path.display().to_string(),
        ));
    }
    let parent = path
        .parent()
        .ok_or_else(|| SnapshotError::InvalidPath(path.display().to_string()))?;
    std::fs::create_dir_all(parent)?;
    let temporary = parent.join(format!(
        ".{}.delta-tmp-{}",
        path.file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("catalog"),
        std::process::id()
    ));
    let file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)
        .map_err(|error| {
            if error.kind() == std::io::ErrorKind::AlreadyExists {
                SnapshotError::OutputAlreadyExists(temporary.display().to_string())
            } else {
                SnapshotError::Io(error)
            }
        })?;
    Ok((temporary, file))
}

fn write_delta(
    writer: &mut BufWriter<File>,
    record: &DeltaRecord<'_>,
    written: &mut u64,
    maximum: u64,
) -> Result<(), SnapshotError> {
    let encoded = serde_json::to_vec(record)?;
    let record_bytes = u64::try_from(encoded.len())
        .map_err(|_| SnapshotError::ResourceLimitExceeded("maximum_delta_bytes"))?
        .checked_add(1)
        .ok_or(SnapshotError::ResourceLimitExceeded("maximum_delta_bytes"))?;
    let next = written
        .checked_add(record_bytes)
        .ok_or(SnapshotError::ResourceLimitExceeded("maximum_delta_bytes"))?;
    if next > maximum {
        return Err(SnapshotError::ResourceLimitExceeded("maximum_delta_bytes"));
    }
    writer.write_all(&encoded)?;
    writer.write_all(b"\n")?;
    *written = next;
    Ok(())
}

fn finish_summary(
    previous_state: StateAccumulator,
    current_state: StateAccumulator,
    counts: [u64; 4],
    delta_bytes: u64,
) -> Result<DeltaSummary, SnapshotError> {
    if previous_state.objects == 0 || current_state.objects == 0 {
        return Err(SnapshotError::EmptyInventory);
    }
    let result_object_count = current_state.objects;
    let result_source_bytes = current_state.bytes;
    Ok(DeltaSummary {
        schema: CATALOG_DELTA_SCHEMA,
        predecessor_state_root_hex: previous_state.finish(),
        result_state_root_hex: current_state.finish(),
        added_count: counts[0],
        updated_count: counts[1],
        deleted_count: counts[2],
        unchanged_count: counts[3],
        result_object_count,
        result_source_bytes,
        delta_bytes,
    })
}

fn compare(
    previous_path: &Path,
    current_path: &Path,
    file: File,
    limits: DeltaLimits,
) -> Result<DeltaSummary, SnapshotError> {
    let mut previous_reader = ManifestReader::open(previous_path)?;
    let mut current_reader = ManifestReader::open(current_path)?;
    let mut previous = previous_reader.next(limits)?;
    let mut current = current_reader.next(limits)?;
    let mut previous_state = StateAccumulator::new();
    let mut current_state = StateAccumulator::new();
    let mut writer = BufWriter::new(file);
    let mut added_count = 0_u64;
    let mut updated_count = 0_u64;
    let mut deleted_count = 0_u64;
    let mut unchanged_count = 0_u64;
    let mut delta_bytes = 0_u64;

    while previous.is_some() || current.is_some() {
        match (&previous, &current) {
            (Some(old), Some(new)) => match identity(old).cmp(&identity(new)) {
                Ordering::Less => {
                    previous_state.add(old)?;
                    write_delta(
                        &mut writer,
                        &DeltaRecord::Delete { key: &old.key, old },
                        &mut delta_bytes,
                        limits.maximum_output_bytes,
                    )?;
                    deleted_count += 1;
                    previous = previous_reader.next(limits)?;
                }
                Ordering::Greater => {
                    current_state.add(new)?;
                    write_delta(
                        &mut writer,
                        &DeltaRecord::Add { key: &new.key, new },
                        &mut delta_bytes,
                        limits.maximum_output_bytes,
                    )?;
                    added_count += 1;
                    current = current_reader.next(limits)?;
                }
                Ordering::Equal => {
                    previous_state.add(old)?;
                    current_state.add(new)?;
                    if old == new {
                        unchanged_count += 1;
                    } else {
                        write_delta(
                            &mut writer,
                            &DeltaRecord::Update {
                                key: &new.key,
                                old,
                                new,
                            },
                            &mut delta_bytes,
                            limits.maximum_output_bytes,
                        )?;
                        updated_count += 1;
                    }
                    previous = previous_reader.next(limits)?;
                    current = current_reader.next(limits)?;
                }
            },
            (Some(old), None) => {
                previous_state.add(old)?;
                write_delta(
                    &mut writer,
                    &DeltaRecord::Delete { key: &old.key, old },
                    &mut delta_bytes,
                    limits.maximum_output_bytes,
                )?;
                deleted_count += 1;
                previous = previous_reader.next(limits)?;
            }
            (None, Some(new)) => {
                current_state.add(new)?;
                write_delta(
                    &mut writer,
                    &DeltaRecord::Add { key: &new.key, new },
                    &mut delta_bytes,
                    limits.maximum_output_bytes,
                )?;
                added_count += 1;
                current = current_reader.next(limits)?;
            }
            (None, None) => break,
        }
    }
    writer.flush()?;
    writer.get_ref().sync_all()?;
    finish_summary(
        previous_state,
        current_state,
        [added_count, updated_count, deleted_count, unchanged_count],
        delta_bytes,
    )
}

/// Generates the exact `N -> N+1` delta with constant object memory.
///
/// Both inputs must be exact sorted canonical manifests. The output is
/// published by atomic rename only after both inputs reach EOF and all limits
/// remain satisfied.
///
/// # Errors
///
/// Returns an error for malformed or unordered manifests, resource-limit
/// exhaustion, arithmetic overflow, or filesystem failure.
pub fn diff_canonical_manifests(
    previous_path: &Path,
    current_path: &Path,
    delta_output: &Path,
    limits: DeltaLimits,
) -> Result<DeltaSummary, SnapshotError> {
    if limits.maximum_input_records == 0 || limits.maximum_output_bytes == 0 {
        return Err(SnapshotError::InvalidExternalSealLimits);
    }
    let (temporary, file) = create_output(delta_output)?;
    let result = compare(previous_path, current_path, file, limits).and_then(|summary| {
        std::fs::rename(&temporary, delta_output)?;
        File::open(
            delta_output
                .parent()
                .ok_or_else(|| SnapshotError::InvalidPath(delta_output.display().to_string()))?,
        )?
        .sync_all()?;
        Ok(summary)
    });
    if result.is_err() {
        let _ = std::fs::remove_file(&temporary);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(key: &str, size: u64, modified: &str) -> CanonicalSourceObject {
        CanonicalSourceObject {
            bucket: "bucket".to_owned(),
            key: key.to_owned(),
            size,
            etag: Some(format!("etag-{size}")),
            last_modified: Some(modified.to_owned()),
            version_id: None,
        }
    }

    fn write_manifest(path: &Path, objects: &[CanonicalSourceObject]) {
        let mut bytes = Vec::new();
        for object in objects {
            serde_json::to_writer(&mut bytes, object).expect("encode");
            bytes.push(b'\n');
        }
        std::fs::write(path, bytes).expect("manifest");
    }

    #[test]
    fn emits_exact_add_update_delete_records_and_roots() {
        let directory = tempfile::tempdir().expect("tempdir");
        let previous = directory.path().join("previous.jsonl");
        let current = directory.path().join("current.jsonl");
        let delta = directory.path().join("delta.jsonl");
        write_manifest(
            &previous,
            &[
                object("a", 1, "old"),
                object("b", 2, "same"),
                object("d", 4, "gone"),
            ],
        );
        write_manifest(
            &current,
            &[
                object("a", 3, "new"),
                object("b", 2, "same"),
                object("c", 5, "added"),
            ],
        );
        let summary = diff_canonical_manifests(
            &previous,
            &current,
            &delta,
            DeltaLimits {
                maximum_input_records: 10,
                maximum_output_bytes: 16 * 1_024,
            },
        )
        .expect("diff");
        assert_eq!(summary.added_count, 1);
        assert_eq!(summary.updated_count, 1);
        assert_eq!(summary.deleted_count, 1);
        assert_eq!(summary.unchanged_count, 1);
        assert_eq!(summary.result_object_count, 3);
        let records = std::fs::read_to_string(delta).expect("delta");
        assert!(records.contains(r#""op":"update""#));
        assert!(records.contains(r#""op":"add""#));
        assert!(records.contains(r#""op":"delete""#));
        assert!(records.contains(r#""old":{"bucket":"bucket","key":"a""#));
    }

    #[test]
    fn limit_failure_removes_partial_and_does_not_publish() {
        let directory = tempfile::tempdir().expect("tempdir");
        let previous = directory.path().join("previous.jsonl");
        let current = directory.path().join("current.jsonl");
        let delta = directory.path().join("delta.jsonl");
        write_manifest(&previous, &[object("a", 1, "old")]);
        write_manifest(&current, &[object("b", 2, "new")]);
        let error = diff_canonical_manifests(
            &previous,
            &current,
            &delta,
            DeltaLimits {
                maximum_input_records: 4,
                maximum_output_bytes: 1,
            },
        )
        .expect_err("limit");
        assert!(matches!(
            error,
            SnapshotError::ResourceLimitExceeded("maximum_delta_bytes")
        ));
        assert!(!delta.exists());
        assert_eq!(
            std::fs::read_dir(directory.path())
                .expect("dir")
                .filter_map(Result::ok)
                .filter(|entry| entry.file_name().to_string_lossy().contains("delta-tmp"))
                .count(),
            0
        );
    }
}
