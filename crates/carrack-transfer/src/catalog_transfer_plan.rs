//! Streaming conversion of committed catalog artifacts into bounded raw-transfer batches.

use crate::sharding::WorkerSourceObject;
use crate::snapshot::CanonicalSourceObject;
use carrack_core::catalog_batch_set::{BatchDescriptor, Hasher as CoreBatchSetHasher};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::io::{BufRead, BufReader, Read};
use thiserror::Error;

/// Schema of exact JSONL manifests emitted for one finite raw-transfer batch.
pub const CATALOG_TRANSFER_BATCH_SCHEMA: &str = "carrack-catalog-transfer-batch/v1";
const MAX_LINE_BYTES: usize = 4 * 1024 * 1024;

/// Hard limits chosen by the control plane before catalog expansion starts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BatchLimits {
    /// Maximum objects in one finite transfer task.
    pub maximum_objects: u64,
    /// Maximum advertised source bytes in one finite transfer task.
    pub maximum_source_bytes: u64,
    /// Maximum exact manifest bytes held for one finite transfer task.
    pub maximum_manifest_bytes: u64,
    /// Maximum records accepted from the catalog artifact.
    pub maximum_input_records: u64,
}

/// One immutable transfer-batch artifact ready for staging.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransferBatch {
    /// Zero-based order within the catalog transition.
    pub batch_sequence: u64,
    /// Exact canonical worker-manifest bytes.
    pub manifest_bytes: Vec<u8>,
    /// SHA-256 over `manifest_bytes`.
    pub manifest_sha256_hex: String,
    /// Number of selected source objects.
    pub object_count: u64,
    /// Sum of advertised source body bytes.
    pub source_bytes: u64,
}

/// Complete bounded planning result.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanSummary {
    /// Stable planner schema.
    pub schema: &'static str,
    /// Input records consumed from the complete artifact.
    pub input_records: u64,
    /// Added or transfer-relevant updated objects selected.
    pub selected_objects: u64,
    /// Transfer-relevant source bytes selected.
    pub selected_source_bytes: u64,
    /// Metadata-only updates ignored.
    pub metadata_only_updates: u64,
    /// Upstream deletions retained as raw history and not copied again.
    pub upstream_deletions: u64,
    /// Number of finite batches emitted.
    pub batch_count: u64,
}

#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case")]
enum DeltaRecord {
    Add {
        key: String,
        new: CanonicalSourceObject,
    },
    Update {
        key: String,
        old: CanonicalSourceObject,
        new: CanonicalSourceObject,
    },
    Delete {
        key: String,
        old: CanonicalSourceObject,
    },
}

/// Closed planning failure. No caller should publish partial batches after an error.
#[derive(Debug, Error)]
pub enum Error {
    /// Limits cannot produce a finite nonempty batch.
    #[error("catalog transfer batch limits are invalid")]
    InvalidLimits,
    /// The catalog artifact is malformed, noncanonical, or unordered.
    #[error("catalog transfer artifact is invalid at record {record}: {reason}")]
    InvalidArtifact {
        /// One-based input record.
        record: u64,
        /// Stable rejection reason.
        reason: &'static str,
    },
    /// One input line exceeds the frozen parser ceiling.
    #[error("catalog transfer record exceeds the line ceiling")]
    LineTooLarge,
    /// One source object cannot fit into a finite batch.
    #[error("source object exceeds the batch byte ceiling")]
    ObjectTooLarge,
    /// A checked counter overflowed.
    #[error("catalog transfer counter overflow")]
    CounterOverflow,
    /// Emitted batch sequences were not contiguous from zero.
    #[error("catalog transfer batch sequence is not contiguous")]
    NoncontiguousBatchSequence,
    /// Input or emitted JSON failed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// Reading the artifact failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

/// Streaming content identity for one complete ordered batch set.
#[derive(Default)]
pub struct BatchSetHasher {
    inner: CoreBatchSetHasher,
}

impl BatchSetHasher {
    /// Adds exactly the next descriptor without retaining its manifest bytes.
    ///
    /// # Errors
    ///
    /// Returns an error for a noncontiguous sequence, malformed digest, or
    /// checked counter overflow.
    pub fn update(&mut self, batch: &TransferBatch) -> Result<(), Error> {
        self.inner
            .update(&BatchDescriptor {
                sequence: batch.batch_sequence,
                manifest_bytes: u64::try_from(batch.manifest_bytes.len())
                    .map_err(|_| Error::CounterOverflow)?,
                manifest_sha256_hex: &batch.manifest_sha256_hex,
                object_count: batch.object_count,
                source_bytes: batch.source_bytes,
            })
            .map_err(|_| Error::NoncontiguousBatchSequence)
    }

    /// Returns a root bound to every descriptor and the final batch count.
    #[must_use]
    pub fn finalize(self) -> String {
        self.inner.finalize()
    }
}

struct Planner<F> {
    limits: BatchLimits,
    emit: F,
    batch_sequence: u64,
    batch: Vec<u8>,
    batch_objects: u64,
    batch_bytes: u64,
    input_records: u64,
    selected_objects: u64,
    selected_source_bytes: u64,
    metadata_only_updates: u64,
    upstream_deletions: u64,
    previous_identity: Option<(String, String)>,
}

impl<F> Planner<F>
where
    F: FnMut(TransferBatch) -> Result<(), Error>,
{
    fn new(limits: BatchLimits, emit: F) -> Result<Self, Error> {
        if limits.maximum_objects == 0
            || limits.maximum_source_bytes == 0
            || limits.maximum_manifest_bytes == 0
            || limits.maximum_input_records == 0
        {
            return Err(Error::InvalidLimits);
        }
        Ok(Self {
            limits,
            emit,
            batch_sequence: 0,
            batch: Vec::new(),
            batch_objects: 0,
            batch_bytes: 0,
            input_records: 0,
            selected_objects: 0,
            selected_source_bytes: 0,
            metadata_only_updates: 0,
            upstream_deletions: 0,
            previous_identity: None,
        })
    }

    fn observe_record(&mut self) -> Result<u64, Error> {
        self.input_records = self
            .input_records
            .checked_add(1)
            .ok_or(Error::CounterOverflow)?;
        if self.input_records > self.limits.maximum_input_records {
            return Err(Error::InvalidArtifact {
                record: self.input_records,
                reason: "input record ceiling exceeded",
            });
        }
        Ok(self.input_records)
    }

    fn validate_order(&mut self, object: &CanonicalSourceObject, record: u64) -> Result<(), Error> {
        if object.bucket.is_empty() || object.key.is_empty() {
            return Err(Error::InvalidArtifact {
                record,
                reason: "source identity is empty",
            });
        }
        let identity = (object.bucket.clone(), object.key.clone());
        if self
            .previous_identity
            .as_ref()
            .is_some_and(|previous| previous >= &identity)
        {
            return Err(Error::InvalidArtifact {
                record,
                reason: "source identities are not strictly ordered",
            });
        }
        self.previous_identity = Some(identity);
        Ok(())
    }

    fn select(&mut self, object: CanonicalSourceObject) -> Result<(), Error> {
        if object.size > self.limits.maximum_source_bytes {
            return Err(Error::ObjectTooLarge);
        }
        let worker = WorkerSourceObject {
            bucket: object.bucket,
            key: object.key,
            size: object.size,
            etag: object.etag,
            last_modified: object.last_modified,
            version_id: object.version_id,
            observed_at: String::new(),
        };
        let mut encoded = serde_json::to_vec(&worker)?;
        encoded.push(b'\n');
        let encoded_bytes = u64::try_from(encoded.len()).map_err(|_| Error::ObjectTooLarge)?;
        if encoded_bytes > self.limits.maximum_manifest_bytes {
            return Err(Error::ObjectTooLarge);
        }
        let next_objects = self
            .batch_objects
            .checked_add(1)
            .ok_or(Error::CounterOverflow)?;
        let next_bytes = self
            .batch_bytes
            .checked_add(object.size)
            .ok_or(Error::CounterOverflow)?;
        let next_manifest_bytes = u64::try_from(self.batch.len())
            .ok()
            .and_then(|bytes| bytes.checked_add(encoded_bytes))
            .ok_or(Error::CounterOverflow)?;
        if self.batch_objects > 0
            && (next_objects > self.limits.maximum_objects
                || next_bytes > self.limits.maximum_source_bytes
                || next_manifest_bytes > self.limits.maximum_manifest_bytes)
        {
            self.flush()?;
        }
        self.batch.extend_from_slice(&encoded);
        self.batch_objects = self
            .batch_objects
            .checked_add(1)
            .ok_or(Error::CounterOverflow)?;
        self.batch_bytes = self
            .batch_bytes
            .checked_add(worker.size)
            .ok_or(Error::CounterOverflow)?;
        self.selected_objects = self
            .selected_objects
            .checked_add(1)
            .ok_or(Error::CounterOverflow)?;
        self.selected_source_bytes = self
            .selected_source_bytes
            .checked_add(worker.size)
            .ok_or(Error::CounterOverflow)?;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), Error> {
        if self.batch_objects == 0 {
            return Ok(());
        }
        let bytes = std::mem::take(&mut self.batch);
        let digest = hex::encode(Sha256::digest(&bytes));
        (self.emit)(TransferBatch {
            batch_sequence: self.batch_sequence,
            manifest_bytes: bytes,
            manifest_sha256_hex: digest,
            object_count: self.batch_objects,
            source_bytes: self.batch_bytes,
        })?;
        self.batch_sequence += 1;
        self.batch_objects = 0;
        self.batch_bytes = 0;
        Ok(())
    }

    fn finish(mut self) -> Result<PlanSummary, Error> {
        self.flush()?;
        Ok(PlanSummary {
            schema: CATALOG_TRANSFER_BATCH_SCHEMA,
            input_records: self.input_records,
            selected_objects: self.selected_objects,
            selected_source_bytes: self.selected_source_bytes,
            metadata_only_updates: self.metadata_only_updates,
            upstream_deletions: self.upstream_deletions,
            batch_count: self.batch_sequence,
        })
    }
}

fn canonical_line<T: serde::Serialize>(value: &T, line: &str) -> Result<bool, Error> {
    Ok(serde_json::to_string(value)? == line)
}

fn transfer_identity_equal(old: &CanonicalSourceObject, new: &CanonicalSourceObject) -> bool {
    old.bucket == new.bucket
        && old.key == new.key
        && old.size == new.size
        && old.etag == new.etag
        && old.version_id == new.version_id
}

fn read_lines<R: Read>(reader: R) -> impl Iterator<Item = Result<String, std::io::Error>> {
    BufReader::new(reader).split(b'\n').map(|line| {
        let bytes = line?;
        if bytes.len() > MAX_LINE_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "catalog line exceeds ceiling",
            ));
        }
        String::from_utf8(bytes)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "non-UTF-8 catalog"))
    })
}

/// Plans an initial catalog snapshot into bounded transfer batches.
///
/// The callback must stage each batch privately. It must not publish any batch
/// until this function returns success, because a later record can invalidate
/// the complete artifact.
///
/// # Errors
///
/// Returns an error when limits are invalid, the snapshot is malformed or
/// noncanonical, counters overflow, one object exceeds the batch ceiling, or
/// the staging callback rejects a batch.
pub fn plan_snapshot<R, F>(reader: R, limits: BatchLimits, emit: F) -> Result<PlanSummary, Error>
where
    R: Read,
    F: FnMut(TransferBatch) -> Result<(), Error>,
{
    let mut planner = Planner::new(limits, emit)?;
    let mut lines = read_lines(reader).peekable();
    while let Some(line) = lines.next() {
        let line = line?;
        if line.is_empty() {
            if lines.peek().is_none() {
                break;
            }
            return Err(Error::InvalidArtifact {
                record: planner.input_records.saturating_add(1),
                reason: "snapshot contains an empty record",
            });
        }
        let record = planner.observe_record()?;
        let object: CanonicalSourceObject = serde_json::from_str(&line)?;
        if !canonical_line(&object, &line)? {
            return Err(Error::InvalidArtifact {
                record,
                reason: "snapshot record is not canonical JSON",
            });
        }
        planner.validate_order(&object, record)?;
        planner.select(object)?;
    }
    if planner.input_records == 0 {
        return Err(Error::InvalidArtifact {
            record: 0,
            reason: "snapshot is empty",
        });
    }
    planner.finish()
}

/// Plans one adjacent catalog delta into bounded transfer batches.
///
/// Adds and transfer-relevant updates are selected. Metadata-only updates and
/// upstream deletes remain catalog evidence but never cause another raw copy
/// or removal of preserved raw history.
///
/// # Errors
///
/// Returns an error when limits are invalid, the delta is malformed or
/// noncanonical, transition identities disagree, counters overflow, one object
/// exceeds the batch ceiling, or the staging callback rejects a batch.
pub fn plan_delta<R, F>(reader: R, limits: BatchLimits, emit: F) -> Result<PlanSummary, Error>
where
    R: Read,
    F: FnMut(TransferBatch) -> Result<(), Error>,
{
    let mut planner = Planner::new(limits, emit)?;
    let mut lines = read_lines(reader).peekable();
    while let Some(line) = lines.next() {
        let line = line?;
        if line.is_empty() {
            if lines.peek().is_none() {
                break;
            }
            return Err(Error::InvalidArtifact {
                record: planner.input_records.saturating_add(1),
                reason: "delta contains an empty record",
            });
        }
        let record_number = planner.observe_record()?;
        let record: DeltaRecord = serde_json::from_str(&line)?;
        if !canonical_line(&record, &line)? {
            return Err(Error::InvalidArtifact {
                record: record_number,
                reason: "delta record is not canonical JSON",
            });
        }
        match record {
            DeltaRecord::Add { key, new } => {
                if key != new.key {
                    return Err(Error::InvalidArtifact {
                        record: record_number,
                        reason: "add key disagrees with source object",
                    });
                }
                planner.validate_order(&new, record_number)?;
                planner.select(new)?;
            }
            DeltaRecord::Update { key, old, new } => {
                if key != old.key
                    || key != new.key
                    || old.bucket != new.bucket
                    || old.key != new.key
                {
                    return Err(Error::InvalidArtifact {
                        record: record_number,
                        reason: "update identities disagree",
                    });
                }
                planner.validate_order(&new, record_number)?;
                if transfer_identity_equal(&old, &new) {
                    planner.metadata_only_updates += 1;
                } else {
                    planner.select(new)?;
                }
            }
            DeltaRecord::Delete { key, old } => {
                if key != old.key {
                    return Err(Error::InvalidArtifact {
                        record: record_number,
                        reason: "delete key disagrees with source object",
                    });
                }
                planner.validate_order(&old, record_number)?;
                planner.upstream_deletions += 1;
            }
        }
    }
    planner.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn object(key: &str, size: u64, etag: &str, modified: &str) -> CanonicalSourceObject {
        CanonicalSourceObject {
            bucket: "source".to_owned(),
            key: key.to_owned(),
            size,
            etag: Some(etag.to_owned()),
            last_modified: Some(modified.to_owned()),
            version_id: None,
        }
    }

    fn lines<T: serde::Serialize>(records: &[T]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for record in records {
            serde_json::to_writer(&mut bytes, record).unwrap();
            bytes.push(b'\n');
        }
        bytes
    }

    fn limits() -> BatchLimits {
        BatchLimits {
            maximum_objects: 2,
            maximum_source_bytes: 25,
            maximum_manifest_bytes: 1_024,
            maximum_input_records: 10,
        }
    }

    #[test]
    fn snapshot_batches_are_exact_and_bounded() {
        let input = lines(&[
            object("a", 10, "a", "2026-01-01"),
            object("b", 10, "b", "2026-01-02"),
            object("c", 10, "c", "2026-01-03"),
        ]);
        let mut batches = Vec::new();
        let summary = plan_snapshot(input.as_slice(), limits(), |batch| {
            batches.push(batch);
            Ok(())
        })
        .unwrap();
        assert_eq!(summary.selected_objects, 3);
        assert_eq!(summary.selected_source_bytes, 30);
        assert_eq!(summary.batch_count, 2);
        assert_eq!(batches[0].object_count, 2);
        assert_eq!(batches[0].source_bytes, 20);
        assert_eq!(batches[1].object_count, 1);
        assert_eq!(
            batches[0].manifest_sha256_hex,
            hex::encode(Sha256::digest(&batches[0].manifest_bytes))
        );
    }

    #[test]
    fn delta_selects_body_changes_and_preserves_deletes_as_evidence() {
        let records = [
            DeltaRecord::Add {
                key: "a".to_owned(),
                new: object("a", 10, "a", "1"),
            },
            DeltaRecord::Update {
                key: "b".to_owned(),
                old: object("b", 10, "b", "1"),
                new: object("b", 10, "b", "2"),
            },
            DeltaRecord::Update {
                key: "c".to_owned(),
                old: object("c", 10, "c", "1"),
                new: object("c", 11, "d", "2"),
            },
            DeltaRecord::Delete {
                key: "d".to_owned(),
                old: object("d", 4, "d", "1"),
            },
        ];
        let input = lines(&records);
        let mut batches = Vec::new();
        let summary = plan_delta(input.as_slice(), limits(), |batch| {
            batches.push(batch);
            Ok(())
        })
        .unwrap();
        assert_eq!(summary.input_records, 4);
        assert_eq!(summary.selected_objects, 2);
        assert_eq!(summary.selected_source_bytes, 21);
        assert_eq!(summary.metadata_only_updates, 1);
        assert_eq!(summary.upstream_deletions, 1);
        assert_eq!(batches.len(), 1);
    }

    #[test]
    fn later_invalid_order_prevents_success() {
        let input = lines(&[object("b", 1, "b", "1"), object("a", 1, "a", "1")]);
        let mut emitted = Vec::new();
        let error = plan_snapshot(input.as_slice(), limits(), |batch| {
            emitted.push(batch);
            Ok(())
        })
        .unwrap_err();
        assert!(matches!(error, Error::InvalidArtifact { record: 2, .. }));
    }

    #[test]
    fn batch_set_root_is_ordered_and_descriptor_bound() {
        let batch = TransferBatch {
            batch_sequence: 0,
            manifest_bytes: b"one\n".to_vec(),
            manifest_sha256_hex: hex::encode(Sha256::digest(b"one\n")),
            object_count: 1,
            source_bytes: 3,
        };
        let mut first = BatchSetHasher::default();
        first.update(&batch).unwrap();
        let root = first.finalize();
        let mut second = BatchSetHasher::default();
        second.update(&batch).unwrap();
        assert_eq!(root, second.finalize());

        let mut invalid = batch;
        invalid.batch_sequence = 1;
        assert!(matches!(
            BatchSetHasher::default().update(&invalid),
            Err(Error::NoncontiguousBatchSequence)
        ));
    }
}
