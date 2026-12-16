//! Source-neutral contracts for byte-faithful raw object mirroring.

pub mod accounting;
pub mod adaptive;
pub mod catalog_artifact;
pub mod catalog_delta;
pub mod catalog_list;
pub mod catalog_run;
pub mod catalog_transfer_plan;
pub mod evidence;
pub mod fleet;
pub mod framework;
pub mod hawk_queue;
pub mod job;
mod ledger;
pub mod lightsail;
pub mod materialize;
pub mod mixed;
pub mod report;
pub mod resume;
pub mod retained_manifest;
pub mod s3;
pub mod segment_materialize;
pub mod segment_upload;
pub mod sharding;
pub mod snapshot;
pub mod worker;
pub mod worker_io;
pub mod worker_metrics;

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, Write as _};
use std::path::PathBuf;
use thiserror::Error;

/// Canonical encoding used for roots over destination key, size, and full
/// body SHA-256.
pub const DESTINATION_OBJECT_SET_SCHEMA: &str = "carrack-object-set/v1";

/// Immutable identity observed for one source object.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SourceObject {
    /// Source bucket name.
    pub bucket: String,
    /// Exact source object key.
    pub key: String,
    /// Advertised source body length.
    pub size: u64,
    /// Source `ETag` when advertised.
    pub etag: Option<String>,
    /// Source last-modified timestamp as reported by its API.
    pub last_modified: Option<String>,
    /// Immutable provider version identity when available.
    pub version_id: Option<String>,
    /// UTC observation timestamp for this inventory record.
    pub observed_at: String,
}

/// One completed multipart range and its digest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VerifiedPart {
    /// One-based multipart part number.
    pub number: u32,
    /// Inclusive byte offset in the source body.
    pub offset: u64,
    /// Number of bytes in the part.
    pub size: u64,
    /// Lowercase SHA-256 of the part body.
    pub sha256: String,
    /// Destination `ETag` returned for this part.
    pub destination_etag: String,
}

/// Durable evidence for one byte-identical destination object.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct VerifiedObject {
    /// Frozen source identity.
    pub source: SourceObject,
    /// Exact key written below the destination source namespace.
    pub destination_key: String,
    /// Destination body length proven after upload.
    pub destination_size: u64,
    /// Lowercase full-object SHA-256 observed from source bytes.
    pub sha256: String,
    /// Destination `ETag`, recorded as evidence but not compared to source `ETag`.
    pub destination_etag: Option<String>,
    /// Multipart evidence in ascending byte order.
    pub parts: Vec<VerifiedPart>,
    /// UTC completion timestamp.
    pub completed_at: String,
}

/// Hard application-level transfer limits approved for one run.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransferLimits {
    /// Maximum attempted source response bytes, including retries.
    pub maximum_source_bytes: u64,
    /// Maximum attempted destination request bytes, including retries.
    pub maximum_destination_bytes: u64,
    /// Maximum source list operations.
    pub maximum_list_requests: u64,
    /// Maximum source get operations.
    pub maximum_get_requests: u64,
    /// Maximum destination write operations.
    pub maximum_write_requests: u64,
}

/// Conservatively accounted transfer use. Bytes are reserved before I/O.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransferCounters {
    /// Attempted source response bytes.
    pub source_bytes: u64,
    /// Attempted destination request bytes.
    pub destination_bytes: u64,
    /// Source list operations.
    pub list_requests: u64,
    /// Source get operations.
    pub get_requests: u64,
    /// Destination write operations.
    pub write_requests: u64,
}

impl TransferCounters {
    /// Reserves one source list request before it is sent.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LimitExceeded`] without modifying counters when the
    /// reservation would exceed the approved limit.
    pub fn reserve_list(&mut self, limits: TransferLimits) -> Result<(), Error> {
        reserve(
            &mut self.list_requests,
            1,
            limits.maximum_list_requests,
            "list_requests",
        )
    }

    /// Reserves one source GET and its maximum response bytes.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LimitExceeded`] atomically when either limit would be
    /// exceeded.
    pub fn reserve_get(&mut self, bytes: u64, limits: TransferLimits) -> Result<(), Error> {
        checked_pair(
            (self.get_requests, 1, limits.maximum_get_requests),
            (self.source_bytes, bytes, limits.maximum_source_bytes),
            ("get_requests", "source_bytes"),
        )?;
        self.get_requests += 1;
        self.source_bytes += bytes;
        Ok(())
    }

    /// Reserves one destination write and its complete request body.
    ///
    /// # Errors
    ///
    /// Returns [`Error::LimitExceeded`] atomically when either limit would be
    /// exceeded.
    pub fn reserve_write(&mut self, bytes: u64, limits: TransferLimits) -> Result<(), Error> {
        checked_pair(
            (self.write_requests, 1, limits.maximum_write_requests),
            (
                self.destination_bytes,
                bytes,
                limits.maximum_destination_bytes,
            ),
            ("write_requests", "destination_bytes"),
        )?;
        self.write_requests += 1;
        self.destination_bytes += bytes;
        Ok(())
    }
}

/// One directional throughput observation.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct BenchmarkRecord {
    /// Stable schema discriminator.
    pub schema: String,
    /// Transfer run identifier.
    pub run_id: String,
    /// `s3_to_r2`, `r2_to_hawk`, or a test-specific operation.
    pub direction: String,
    /// Network path such as `omega` or `direct`.
    pub network_path: String,
    /// Logical body bytes successfully verified.
    pub verified_bytes: u64,
    /// Attempted wire body bytes including conservative retry accounting.
    pub attempted_bytes: u64,
    /// Whole operation duration in nanoseconds.
    pub duration_ns: u64,
    /// Number of retried requests.
    pub retries: u64,
}

impl BenchmarkRecord {
    /// Returns effective verified bytes per second.
    #[must_use]
    pub fn verified_bytes_per_second(&self) -> u64 {
        if self.duration_ns == 0 {
            return 0;
        }
        u64::try_from(
            u128::from(self.verified_bytes) * 1_000_000_000 / u128::from(self.duration_ns),
        )
        .unwrap_or(u64::MAX)
    }
}

/// Append-only, fsync-backed JSONL run ledger.
pub struct Ledger {
    path: PathBuf,
}

impl Ledger {
    /// Opens or creates a private ledger file.
    ///
    /// # Errors
    ///
    /// Returns an I/O error when the parent or ledger cannot be created.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, Error> {
        let path = path.into();
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut options = OpenOptions::new();
        options.create(true).append(true).read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        options.open(&path)?;
        Ok(Self { path })
    }

    /// Appends one record and synchronizes it before returning.
    ///
    /// # Errors
    ///
    /// Returns serialization or I/O errors. A returned success is durable at
    /// the file level.
    pub fn append<T: Serialize>(&self, value: &T) -> Result<(), Error> {
        let mut file = OpenOptions::new().append(true).open(&self.path)?;
        serde_json::to_writer(&mut file, value)?;
        file.write_all(b"\n")?;
        file.sync_data()?;
        Ok(())
    }

    /// Loads every complete verified-object record in order.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed JSONL rather than silently skipping run
    /// evidence.
    pub fn verified_objects(&self) -> Result<Vec<VerifiedObject>, Error> {
        let file = File::open(&self.path)?;
        BufReader::new(file)
            .lines()
            .filter(|line| line.as_ref().is_ok_and(|value| !value.is_empty()))
            .map(|line| Ok(serde_json::from_str(&line?)?))
            .collect()
    }
}

/// Computes a deterministic root over a complete verified object set.
///
/// The input is sorted by destination key and encoded with length prefixes so
/// distinct key/size/digest tuples cannot collide through concatenation.
#[must_use]
pub fn object_set_root(objects: &[VerifiedObject]) -> String {
    destination_object_set_root(objects.iter().map(|object| {
        (
            object.destination_key.as_str(),
            object.destination_size,
            object.sha256.as_str(),
        )
    }))
}

/// Computes the canonical destination-object root without requiring a
/// transfer-ledger record.
///
/// The input is sorted by destination key. Every variable-width field is
/// prefixed by an unsigned 64-bit big-endian length, while the object size is
/// encoded directly as an unsigned 64-bit big-endian integer. The schema and
/// terminating NUL domain-separate this digest from other object-set roots.
#[must_use]
pub fn destination_object_set_root<'a>(
    objects: impl IntoIterator<Item = (&'a str, u64, &'a str)>,
) -> String {
    let mut ordered = objects.into_iter().collect::<Vec<_>>();
    ordered.sort_by(|left, right| left.0.cmp(right.0));
    let mut digest = Sha256::new();
    digest.update(DESTINATION_OBJECT_SET_SCHEMA.as_bytes());
    digest.update(b"\0");
    for (key, size, sha256) in ordered {
        update_field(&mut digest, key.as_bytes());
        digest.update(size.to_be_bytes());
        update_field(&mut digest, sha256.as_bytes());
    }
    hex::encode(digest.finalize())
}

fn update_field(digest: &mut Sha256, value: &[u8]) {
    digest.update(u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
    digest.update(value);
}

fn reserve(current: &mut u64, amount: u64, maximum: u64, field: &'static str) -> Result<(), Error> {
    let next = current
        .checked_add(amount)
        .ok_or(Error::LimitExceeded { field, maximum })?;
    if next > maximum {
        return Err(Error::LimitExceeded { field, maximum });
    }
    *current = next;
    Ok(())
}

fn checked_pair(
    first: (u64, u64, u64),
    second: (u64, u64, u64),
    fields: (&'static str, &'static str),
) -> Result<(), Error> {
    for ((current, amount, maximum), field) in [(first, fields.0), (second, fields.1)] {
        if current
            .checked_add(amount)
            .is_none_or(|next| next > maximum)
        {
            return Err(Error::LimitExceeded { field, maximum });
        }
    }
    Ok(())
}

/// Transfer policy or durable-ledger failure.
#[derive(Debug, Error)]
pub enum Error {
    /// An operation would exceed an approved hard limit.
    #[error("transfer limit exceeded: {field} maximum is {maximum}")]
    LimitExceeded {
        /// Counter that would exceed its limit.
        field: &'static str,
        /// Approved maximum.
        maximum: u64,
    },
    /// Ledger filesystem operation failed.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Ledger record serialization or parsing failed.
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

#[cfg(test)]
mod tests {
    use super::{
        BenchmarkRecord, DESTINATION_OBJECT_SET_SCHEMA, Error, Ledger, SourceObject,
        TransferCounters, TransferLimits, VerifiedObject, destination_object_set_root,
        object_set_root,
    };

    fn limits() -> TransferLimits {
        TransferLimits {
            maximum_source_bytes: 10,
            maximum_destination_bytes: 10,
            maximum_list_requests: 1,
            maximum_get_requests: 1,
            maximum_write_requests: 1,
        }
    }

    fn object(key: &str, sha256: &str) -> VerifiedObject {
        VerifiedObject {
            source: SourceObject {
                bucket: "source".to_owned(),
                key: key.to_owned(),
                size: 1,
                etag: None,
                last_modified: None,
                version_id: None,
                observed_at: "2026-07-16T00:00:00Z".to_owned(),
            },
            destination_key: key.to_owned(),
            destination_size: 1,
            sha256: sha256.to_owned(),
            destination_etag: None,
            parts: Vec::new(),
            completed_at: "2026-07-16T00:01:00Z".to_owned(),
        }
    }

    #[test]
    fn reservations_are_atomic_and_count_retries_conservatively() {
        let mut counters = TransferCounters::default();
        counters.reserve_list(limits()).expect("first list");
        counters.reserve_get(10, limits()).expect("first get");
        assert!(matches!(
            counters.reserve_get(1, limits()),
            Err(Error::LimitExceeded { .. })
        ));
        assert_eq!(counters.get_requests, 1);
        assert_eq!(counters.source_bytes, 10);
        counters.reserve_write(10, limits()).expect("first write");
        assert!(counters.reserve_write(1, limits()).is_err());
        assert_eq!(counters.destination_bytes, 10);
    }

    #[test]
    fn ledger_round_trips_verified_objects_durably() {
        let directory = tempfile::tempdir().expect("temp directory");
        let ledger = Ledger::open(directory.path().join("ledger.jsonl")).expect("ledger");
        let expected = object("a", "00");
        ledger.append(&expected).expect("append");
        assert_eq!(ledger.verified_objects().expect("load"), vec![expected]);
    }

    #[test]
    fn object_set_root_is_order_independent_and_content_sensitive() {
        let a = object("a", "00");
        let b = object("b", "11");
        assert_eq!(
            object_set_root(&[a.clone(), b.clone()]),
            object_set_root(&[b.clone(), a.clone()])
        );
        assert_ne!(
            object_set_root(&[a, b]),
            object_set_root(&[object("a", "ff")])
        );
    }

    #[test]
    fn canonical_destination_object_set_root_has_a_cross_language_vector() {
        let root = destination_object_set_root([
            (
                "line\nkey",
                9,
                "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            ),
            (
                "a\tb",
                1,
                "0000000000000000000000000000000000000000000000000000000000000000",
            ),
        ]);
        assert_eq!(DESTINATION_OBJECT_SET_SCHEMA, "carrack-object-set/v1");
        assert_eq!(
            root,
            "8fe87722eb127aa0feca46681f269ad7e6f0df297d7c30a50b91abd1a844768a"
        );
    }

    #[test]
    fn benchmark_reports_effective_verified_throughput() {
        let record = BenchmarkRecord {
            schema: "carrack-transfer-benchmark/v1".to_owned(),
            run_id: "run".to_owned(),
            direction: "r2_to_hawk".to_owned(),
            network_path: "direct".to_owned(),
            verified_bytes: 10,
            attempted_bytes: 20,
            duration_ns: 2_000_000_000,
            retries: 1,
        };
        assert_eq!(record.verified_bytes_per_second(), 5);
    }
}
