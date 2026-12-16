//! Crash-safe Hawk `SQLite` replica for committed source catalogs.

use carrack_transfer::snapshot::{
    CATALOG_DELTA_SCHEMA, CATALOG_SNAPSHOT_SCHEMA, CanonicalSourceObject,
    SOURCE_METADATA_SET_SCHEMA,
};
use rusqlite::{Connection, OptionalExtension as _, Transaction, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::fs::{File, OpenOptions};
use std::io::{BufRead as _, BufReader, Read as _};
use std::path::{Path, PathBuf};
use thiserror::Error;

const SCHEMA_VERSION: u64 = 1;

/// Exact committed catalog state expected after a replica transition.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExpectedVersion {
    /// Stable catalog identity.
    pub catalog_id: String,
    /// Scope generation.
    pub generation: u64,
    /// Adjacent committed sequence.
    pub sequence: u64,
    /// Complete result metadata root.
    pub state_root_hex: String,
    /// Complete result object count.
    pub object_count: u64,
    /// Exact compressed artifact SHA-256.
    pub artifact_sha256_hex: String,
}

/// Durable state read from one accepted Hawk replica.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicaState {
    /// Stable catalog identity.
    pub catalog_id: String,
    /// Scope generation.
    pub generation: u64,
    /// Accepted sequence.
    pub sequence: u64,
    /// Accepted complete metadata root.
    pub state_root_hex: String,
    /// Accepted object count.
    pub object_count: u64,
}

/// Failure that leaves the prior accepted replica unchanged.
#[derive(Debug, Error)]
pub enum ReplicaError {
    /// Filesystem or compressed stream failure.
    #[error("catalog replica I/O failed: {0}")]
    Io(#[from] std::io::Error),
    /// `SQLite` operation failed and its transaction was rolled back.
    #[error("catalog replica SQLite failed: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Artifact or logical content did not match the committed version.
    #[error("catalog replica rejected invalid evidence: {0}")]
    Invalid(&'static str),
    /// JSONL contained an invalid or non-canonical record.
    #[error("catalog replica record failed validation: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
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

struct Root {
    digest: Sha256,
    count: u64,
}

impl Root {
    fn new() -> Self {
        let mut digest = Sha256::new();
        digest.update(SOURCE_METADATA_SET_SCHEMA);
        digest.update(b"\0");
        Self { digest, count: 0 }
    }

    fn add(&mut self, object: &CanonicalSourceObject) -> Result<(), ReplicaError> {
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
        self.count = self
            .count
            .checked_add(1)
            .ok_or(ReplicaError::Invalid("object count overflow"))?;
        Ok(())
    }

    fn finish(self) -> (String, u64) {
        (hex::encode(self.digest.finalize()), self.count)
    }
}

fn update_field(digest: &mut Sha256, bytes: &[u8]) -> Result<(), ReplicaError> {
    let length =
        u64::try_from(bytes.len()).map_err(|_| ReplicaError::Invalid("field too large"))?;
    digest.update(length.to_be_bytes());
    digest.update(bytes);
    Ok(())
}

fn validate_expected(expected: &ExpectedVersion) -> Result<(), ReplicaError> {
    if expected.catalog_id.is_empty()
        || expected.generation == 0
        || expected.sequence == 0
        || !valid_digest(&expected.state_root_hex)
        || !valid_digest(&expected.artifact_sha256_hex)
    {
        return Err(ReplicaError::Invalid("invalid expected version"));
    }
    Ok(())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn sqlite_integer(value: u64) -> Result<i64, ReplicaError> {
    i64::try_from(value).map_err(|_| ReplicaError::Invalid("integer exceeds SQLite range"))
}

fn verify_artifact(path: &Path, expected: &str) -> Result<(), ReplicaError> {
    let mut file = File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    if hex::encode(digest.finalize()) != expected {
        return Err(ReplicaError::Invalid("compressed artifact digest mismatch"));
    }
    Ok(())
}

fn initialize(connection: &Connection) -> Result<(), ReplicaError> {
    connection.execute_batch(
        "PRAGMA journal_mode = DELETE;
         PRAGMA synchronous = FULL;
         PRAGMA foreign_keys = ON;
         CREATE TABLE replica_state (
             singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
             schema_version INTEGER NOT NULL,
             catalog_id TEXT NOT NULL,
             generation INTEGER NOT NULL,
             sequence INTEGER NOT NULL,
             state_root_hex TEXT NOT NULL,
             object_count INTEGER NOT NULL
         );
         CREATE TABLE source_objects (
             bucket TEXT NOT NULL,
             key TEXT NOT NULL,
             size INTEGER NOT NULL,
             etag TEXT,
             last_modified TEXT,
             version_id TEXT,
             accepted_sequence INTEGER NOT NULL,
             PRIMARY KEY (bucket, key)
         ) WITHOUT ROWID;",
    )?;
    Ok(())
}

fn canonical(line: &str) -> Result<CanonicalSourceObject, ReplicaError> {
    let object = serde_json::from_str::<CanonicalSourceObject>(line)?;
    if line.is_empty()
        || object.bucket.is_empty()
        || object.key.is_empty()
        || serde_json::to_string(&object)? != line
    {
        return Err(ReplicaError::Invalid("non-canonical catalog record"));
    }
    Ok(object)
}

fn insert(
    transaction: &Transaction<'_>,
    object: &CanonicalSourceObject,
    sequence: u64,
) -> Result<(), ReplicaError> {
    let changed = transaction.execute(
        "INSERT INTO source_objects
            (bucket, key, size, etag, last_modified, version_id, accepted_sequence)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            object.bucket,
            object.key,
            sqlite_integer(object.size)?,
            object.etag,
            object.last_modified,
            object.version_id,
            sqlite_integer(sequence)?
        ],
    )?;
    if changed != 1 {
        return Err(ReplicaError::Invalid("catalog insert was not unique"));
    }
    Ok(())
}

fn same_predicate() -> &'static str {
    "bucket = ?1 AND key = ?2 AND size = ?3
     AND etag IS ?4 AND last_modified IS ?5 AND version_id IS ?6"
}

fn root_from_database(transaction: &Transaction<'_>) -> Result<(String, u64), ReplicaError> {
    let mut statement = transaction.prepare(
        "SELECT bucket, key, size, etag, last_modified, version_id
           FROM source_objects ORDER BY bucket, key",
    )?;
    let mut rows = statement.query([])?;
    let mut root = Root::new();
    while let Some(row) = rows.next()? {
        let size = row.get::<_, i64>(2)?;
        root.add(&CanonicalSourceObject {
            bucket: row.get(0)?,
            key: row.get(1)?,
            size: u64::try_from(size)
                .map_err(|_| ReplicaError::Invalid("negative source object size"))?,
            etag: row.get(3)?,
            last_modified: row.get(4)?,
            version_id: row.get(5)?,
        })?;
    }
    Ok(root.finish())
}

fn store_state(
    transaction: &Transaction<'_>,
    expected: &ExpectedVersion,
) -> Result<(), ReplicaError> {
    transaction.execute(
        "INSERT OR REPLACE INTO replica_state
            (singleton, schema_version, catalog_id, generation, sequence,
             state_root_hex, object_count)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            sqlite_integer(SCHEMA_VERSION)?,
            expected.catalog_id,
            sqlite_integer(expected.generation)?,
            sqlite_integer(expected.sequence)?,
            expected.state_root_hex,
            sqlite_integer(expected.object_count)?
        ],
    )?;
    Ok(())
}

fn check_result(
    transaction: &Transaction<'_>,
    expected: &ExpectedVersion,
) -> Result<(), ReplicaError> {
    let (root, count) = root_from_database(transaction)?;
    if root != expected.state_root_hex || count != expected.object_count {
        return Err(ReplicaError::Invalid("result count or state root mismatch"));
    }
    Ok(())
}

fn temporary_path(active: &Path) -> Result<PathBuf, ReplicaError> {
    let name = active
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or(ReplicaError::Invalid("replica path has no safe file name"))?;
    Ok(active.with_file_name(format!(".{name}.bootstrap")))
}

/// Build a complete new `SQLite` replica and atomically replace the active file.
///
/// # Errors
///
/// Returns an error without replacing the accepted database when artifact,
/// canonical-record, count, root, filesystem, or `SQLite` validation fails.
pub fn bootstrap(
    active: &Path,
    compressed_snapshot: &Path,
    expected: &ExpectedVersion,
) -> Result<ReplicaState, ReplicaError> {
    validate_expected(expected)?;
    verify_artifact(compressed_snapshot, &expected.artifact_sha256_hex)?;
    let temporary = temporary_path(active)?;
    if temporary.exists() {
        std::fs::remove_file(&temporary)?;
    }
    let mut connection = Connection::open(&temporary)?;
    initialize(&connection)?;
    let transaction = connection.transaction()?;
    let file = File::open(compressed_snapshot)?;
    let decoder = zstd::Decoder::new(file)?;
    let mut previous: Option<(String, String)> = None;
    for line in BufReader::new(decoder).lines() {
        let object = canonical(&line?)?;
        let identity = (object.bucket.clone(), object.key.clone());
        if previous.as_ref().is_some_and(|value| value >= &identity) {
            return Err(ReplicaError::Invalid(
                "snapshot ordering or uniqueness mismatch",
            ));
        }
        insert(&transaction, &object, expected.sequence)?;
        previous = Some(identity);
    }
    check_result(&transaction, expected)?;
    store_state(&transaction, expected)?;
    transaction.commit()?;
    connection.execute_batch("PRAGMA wal_checkpoint(FULL);")?;
    drop(connection);
    OpenOptions::new().read(true).open(&temporary)?.sync_all()?;
    std::fs::rename(&temporary, active)?;
    sync_parent(active)?;
    state(active)
}

fn apply_record(
    transaction: &Transaction<'_>,
    record: DeltaRecord,
    sequence: u64,
) -> Result<(), ReplicaError> {
    match record {
        DeltaRecord::Add { key, new } => {
            if key != new.key {
                return Err(ReplicaError::Invalid("delta add key mismatch"));
            }
            insert(transaction, &new, sequence)
        }
        DeltaRecord::Update { key, old, new } => {
            if key != old.key || key != new.key || old.bucket != new.bucket {
                return Err(ReplicaError::Invalid("delta update identity mismatch"));
            }
            let sql = format!(
                "UPDATE source_objects
                    SET size = ?7, etag = ?8, last_modified = ?9, version_id = ?10,
                        accepted_sequence = ?11
                  WHERE {}",
                same_predicate()
            );
            let changed = transaction.execute(
                &sql,
                params![
                    old.bucket,
                    old.key,
                    sqlite_integer(old.size)?,
                    old.etag,
                    old.last_modified,
                    old.version_id,
                    sqlite_integer(new.size)?,
                    new.etag,
                    new.last_modified,
                    new.version_id,
                    sqlite_integer(sequence)?
                ],
            )?;
            if changed != 1 {
                return Err(ReplicaError::Invalid("delta update compare-and-set failed"));
            }
            Ok(())
        }
        DeltaRecord::Delete { key, old } => {
            if key != old.key {
                return Err(ReplicaError::Invalid("delta delete key mismatch"));
            }
            let sql = format!("DELETE FROM source_objects WHERE {}", same_predicate());
            let changed = transaction.execute(
                &sql,
                params![
                    old.bucket,
                    old.key,
                    sqlite_integer(old.size)?,
                    old.etag,
                    old.last_modified,
                    old.version_id
                ],
            )?;
            if changed != 1 {
                return Err(ReplicaError::Invalid("delta delete compare-and-set failed"));
            }
            Ok(())
        }
    }
}

/// Apply one exact adjacent delta in a single rollback-safe transaction.
///
/// # Errors
///
/// Returns an error and rolls back the transaction when adjacency, artifact,
/// old-value compare-and-set, count, root, filesystem, or `SQLite` checks fail.
pub fn apply_delta(
    active: &Path,
    compressed_delta: &Path,
    expected: &ExpectedVersion,
) -> Result<ReplicaState, ReplicaError> {
    validate_expected(expected)?;
    verify_artifact(compressed_delta, &expected.artifact_sha256_hex)?;
    let mut connection = Connection::open(active)?;
    connection.execute_batch("PRAGMA synchronous = FULL; PRAGMA foreign_keys = ON;")?;
    let transaction = connection.transaction()?;
    let prior = read_state(&transaction)?;
    if prior.catalog_id != expected.catalog_id
        || prior.generation != expected.generation
        || prior.sequence.checked_add(1) != Some(expected.sequence)
    {
        return Err(ReplicaError::Invalid(
            "delta is not adjacent to accepted state",
        ));
    }
    let file = File::open(compressed_delta)?;
    let decoder = zstd::Decoder::new(file)?;
    let mut previous_key: Option<String> = None;
    for line in BufReader::new(decoder).lines() {
        let line = line?;
        let record = serde_json::from_str::<DeltaRecord>(&line)?;
        let key = match &record {
            DeltaRecord::Add { key, .. }
            | DeltaRecord::Update { key, .. }
            | DeltaRecord::Delete { key, .. } => key,
        };
        if previous_key
            .as_ref()
            .is_some_and(|previous| previous >= key)
        {
            return Err(ReplicaError::Invalid(
                "delta ordering or uniqueness mismatch",
            ));
        }
        previous_key = Some(key.clone());
        apply_record(&transaction, record, expected.sequence)?;
    }
    check_result(&transaction, expected)?;
    store_state(&transaction, expected)?;
    transaction.commit()?;
    connection.execute_batch("PRAGMA wal_checkpoint(FULL);")?;
    OpenOptions::new().read(true).open(active)?.sync_all()?;
    sync_parent(active)?;
    state(active)
}

fn read_state(transaction: &Transaction<'_>) -> Result<ReplicaState, ReplicaError> {
    let stored = transaction
        .query_row(
            "SELECT catalog_id, generation, sequence, state_root_hex, object_count
               FROM replica_state WHERE singleton = 1 AND schema_version = ?1",
            [sqlite_integer(SCHEMA_VERSION)?],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, i64>(4)?,
                ))
            },
        )
        .optional()?
        .ok_or(ReplicaError::Invalid("replica state is missing"))?;
    Ok(ReplicaState {
        catalog_id: stored.0,
        generation: u64::try_from(stored.1)
            .map_err(|_| ReplicaError::Invalid("negative replica generation"))?,
        sequence: u64::try_from(stored.2)
            .map_err(|_| ReplicaError::Invalid("negative replica sequence"))?,
        state_root_hex: stored.3,
        object_count: u64::try_from(stored.4)
            .map_err(|_| ReplicaError::Invalid("negative replica object count"))?,
    })
}

/// Read the currently accepted durable replica state.
///
/// # Errors
///
/// Returns an error when the database is absent, corrupt, unsupported, or
/// contains values outside the accepted state contract.
pub fn state(active: &Path) -> Result<ReplicaState, ReplicaError> {
    let mut connection =
        Connection::open_with_flags(active, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
    let transaction = connection.transaction()?;
    read_state(&transaction)
}

fn sync_parent(path: &Path) -> Result<(), ReplicaError> {
    let parent = path
        .parent()
        .ok_or(ReplicaError::Invalid("replica path has no parent"))?;
    File::open(parent)?.sync_all()?;
    Ok(())
}

/// Catalog artifact schema expected for a bootstrap operation.
#[must_use]
pub const fn bootstrap_schema() -> &'static str {
    CATALOG_SNAPSHOT_SCHEMA
}

/// Catalog artifact schema expected for an adjacent update.
#[must_use]
pub const fn delta_schema() -> &'static str {
    CATALOG_DELTA_SCHEMA
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write as _;
    use tempfile::tempdir;

    fn object(key: &str, size: u64, etag: &str) -> CanonicalSourceObject {
        CanonicalSourceObject {
            bucket: "bucket".to_owned(),
            key: key.to_owned(),
            size,
            etag: Some(etag.to_owned()),
            last_modified: Some("2026-07-25T00:00:00Z".to_owned()),
            version_id: None,
        }
    }

    fn root(objects: &[CanonicalSourceObject]) -> String {
        let mut root = Root::new();
        for object in objects {
            root.add(object).expect("add object");
        }
        root.finish().0
    }

    fn compressed(path: &Path, lines: &[String]) -> String {
        let file = File::create(path).expect("create compressed artifact");
        let mut encoder = zstd::Encoder::new(file, 3).expect("create encoder");
        for line in lines {
            writeln!(encoder, "{line}").expect("write line");
        }
        let mut file = encoder.finish().expect("finish compressed artifact");
        file.flush().expect("flush artifact");
        file.sync_all().expect("sync artifact");
        let mut bytes = Vec::new();
        File::open(path)
            .expect("open artifact")
            .read_to_end(&mut bytes)
            .expect("read artifact");
        hex::encode(Sha256::digest(bytes))
    }

    #[test]
    fn bootstrap_and_adjacent_delta_are_exact_and_durable() {
        let directory = tempdir().expect("temporary directory");
        let database = directory.path().join("catalog.sqlite");
        let snapshot = directory.path().join("snapshot.zst");
        let before = vec![object("a", 1, "a"), object("b", 2, "b")];
        let snapshot_lines = before
            .iter()
            .map(|object| serde_json::to_string(object).expect("encode object"))
            .collect::<Vec<_>>();
        let snapshot_digest = compressed(&snapshot, &snapshot_lines);
        let first = ExpectedVersion {
            catalog_id: "catalog".to_owned(),
            generation: 1,
            sequence: 1,
            state_root_hex: root(&before),
            object_count: 2,
            artifact_sha256_hex: snapshot_digest,
        };
        assert_eq!(
            bootstrap(&database, &snapshot, &first)
                .expect("bootstrap")
                .sequence,
            1
        );

        let after = vec![object("a", 3, "new"), object("c", 4, "c")];
        let delta = directory.path().join("delta.zst");
        let delta_lines = vec![
            serde_json::json!({"op":"update","key":"a","old":before[0],"new":after[0]}).to_string(),
            serde_json::json!({"op":"delete","key":"b","old":before[1]}).to_string(),
            serde_json::json!({"op":"add","key":"c","new":after[1]}).to_string(),
        ];
        let delta_digest = compressed(&delta, &delta_lines);
        let second = ExpectedVersion {
            sequence: 2,
            state_root_hex: root(&after),
            object_count: 2,
            artifact_sha256_hex: delta_digest,
            ..first
        };
        let accepted = apply_delta(&database, &delta, &second).expect("apply delta");
        assert_eq!(accepted, state(&database).expect("reopen accepted state"));
        assert_eq!(accepted.sequence, 2);
        assert_eq!(accepted.state_root_hex, root(&after));
    }

    #[test]
    fn failed_compare_and_set_rolls_back_every_delta_change() {
        let directory = tempdir().expect("temporary directory");
        let database = directory.path().join("catalog.sqlite");
        let snapshot = directory.path().join("snapshot.zst");
        let before = vec![object("a", 1, "a")];
        let snapshot_digest = compressed(
            &snapshot,
            &[serde_json::to_string(&before[0]).expect("encode object")],
        );
        let first = ExpectedVersion {
            catalog_id: "catalog".to_owned(),
            generation: 1,
            sequence: 1,
            state_root_hex: root(&before),
            object_count: 1,
            artifact_sha256_hex: snapshot_digest,
        };
        bootstrap(&database, &snapshot, &first).expect("bootstrap");

        let delta = directory.path().join("bad-delta.zst");
        let wrong = object("a", 99, "wrong");
        let replacement = object("a", 2, "new");
        let digest = compressed(
            &delta,
            &[serde_json::json!({
                "op":"update","key":"a","old":wrong,"new":replacement
            })
            .to_string()],
        );
        let invalid = ExpectedVersion {
            sequence: 2,
            state_root_hex: root(&[object("a", 2, "new")]),
            artifact_sha256_hex: digest,
            ..first
        };
        assert!(apply_delta(&database, &delta, &invalid).is_err());
        assert_eq!(state(&database).expect("unchanged state").sequence, 1);
    }
}
