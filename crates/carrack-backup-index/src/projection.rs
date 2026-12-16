use crate::hash::{canonical_bytes, canonical_digest};
use crate::replica::{storage_objects, validate_and_read as read_replica_records};
use crate::writer::validate_and_read as read_logical_records;
use crate::{
    IndexError, LogicalIndex, LogicalPartitionKey, MemberStorageLocation, ReplicaIndex,
    ReplicaLocationRecord,
};
use carrack_backup_layout::ScalarValue;
use rusqlite::{Connection, OptionalExtension as _, Transaction, TransactionBehavior, params};
use std::collections::BTreeMap;

const PROJECTION_SCHEMA_VERSION: i64 = 3;

const PROJECTION_SCHEMA: &str = r"
CREATE TABLE IF NOT EXISTS projection_state (
    singleton INTEGER PRIMARY KEY CHECK (singleton = 1),
    schema_version INTEGER NOT NULL CHECK (schema_version = 3),
    logical_root_sha256 TEXT NOT NULL CHECK (length(logical_root_sha256) = 64),
    replica_root_sha256 TEXT NOT NULL CHECK (length(replica_root_sha256) = 64),
    member_count INTEGER NOT NULL CHECK (member_count >= 0),
    logical_bytes INTEGER NOT NULL CHECK (logical_bytes >= 0),
    content_object_count INTEGER NOT NULL CHECK (content_object_count >= 0),
    stored_bytes INTEGER NOT NULL CHECK (stored_bytes >= 0)
) STRICT;

CREATE TABLE IF NOT EXISTS logical_members (
    logical_member_id TEXT PRIMARY KEY,
    provider_id TEXT NOT NULL,
    logical_path TEXT NOT NULL,
    source_dataset_id TEXT NOT NULL,
    physical_format TEXT NOT NULL,
    provider_schema_id TEXT NOT NULL,
    event_start_utc_ns INTEGER NOT NULL,
    event_end_utc_ns INTEGER NOT NULL,
    logical_bytes INTEGER NOT NULL CHECK (logical_bytes >= 0),
    member_sha256 TEXT NOT NULL CHECK (length(member_sha256) = 64),
    source_identity TEXT NOT NULL,
    layout_spec_digest TEXT NOT NULL CHECK (length(layout_spec_digest) = 64),
    layout_revision TEXT NOT NULL,
    index_partition_digest TEXT NOT NULL CHECK (length(index_partition_digest) = 64),
    index_partition_json TEXT NOT NULL,
    usage_batch_json TEXT NOT NULL,
    pack_affinity_json TEXT NOT NULL,
    batch_sort_json TEXT NOT NULL,
    batch_segment_digest TEXT NOT NULL CHECK (length(batch_segment_digest) = 64),
    standalone_hint INTEGER NOT NULL CHECK (standalone_hint IN (0, 1))
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS logical_members_partition
    ON logical_members(
        provider_id,
        source_dataset_id,
        provider_schema_id,
        layout_revision,
        index_partition_digest
    );
CREATE INDEX IF NOT EXISTS logical_members_event_window
    ON logical_members(source_dataset_id, event_start_utc_ns, event_end_utc_ns);
CREATE INDEX IF NOT EXISTS logical_members_batch_segment
    ON logical_members(batch_segment_digest);

CREATE TABLE IF NOT EXISTS access_keys (
    access_shape_name TEXT NOT NULL,
    exact_match_digest TEXT NOT NULL CHECK (length(exact_match_digest) = 64),
    exact_match_json TEXT NOT NULL,
    event_start_utc_ns INTEGER NOT NULL,
    event_end_utc_ns INTEGER NOT NULL,
    logical_member_id TEXT NOT NULL
        REFERENCES logical_members(logical_member_id) ON DELETE CASCADE,
    time_mode TEXT NOT NULL CHECK (time_mode = 'event_interval_overlap'),
    CHECK (event_start_utc_ns < event_end_utc_ns),
    PRIMARY KEY (
        access_shape_name,
        exact_match_digest,
        exact_match_json,
        logical_member_id
    )
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS access_keys_member
    ON access_keys(logical_member_id, access_shape_name);
CREATE INDEX IF NOT EXISTS access_keys_event_window
    ON access_keys(
        access_shape_name,
        exact_match_digest,
        exact_match_json,
        event_start_utc_ns,
        event_end_utc_ns,
        logical_member_id
    );

CREATE TABLE IF NOT EXISTS replica_locations (
    logical_member_id TEXT PRIMARY KEY
        REFERENCES logical_members(logical_member_id) ON DELETE CASCADE,
    logical_shard_stored_sha256 TEXT NOT NULL
        CHECK (length(logical_shard_stored_sha256) = 64),
    storage_kind TEXT NOT NULL
        CHECK (storage_kind IN ('empty', 'standalone', 'pack_range', 'ordered_extents')),
    storage_json TEXT NOT NULL
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS content_objects (
    stored_sha256 TEXT PRIMARY KEY CHECK (length(stored_sha256) = 64),
    stored_bytes INTEGER NOT NULL CHECK (stored_bytes > 0),
    remote_identity_digest TEXT NOT NULL CHECK (length(remote_identity_digest) = 64)
) STRICT, WITHOUT ROWID;

CREATE TABLE IF NOT EXISTS member_extents (
    logical_member_id TEXT NOT NULL
        REFERENCES replica_locations(logical_member_id) ON DELETE CASCADE,
    ordinal INTEGER NOT NULL CHECK (ordinal >= 0),
    content_object_sha256 TEXT NOT NULL
        REFERENCES content_objects(stored_sha256),
    object_offset INTEGER NOT NULL CHECK (object_offset >= 0),
    extent_length INTEGER NOT NULL CHECK (extent_length > 0),
    PRIMARY KEY (logical_member_id, ordinal)
) STRICT, WITHOUT ROWID;

CREATE INDEX IF NOT EXISTS member_extents_content_object
    ON member_extents(content_object_sha256, logical_member_id, ordinal);

PRAGMA user_version = 3;
";

/// Exact roots and totals currently represented by the disposable projection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionIdentity {
    /// Logical-index root projected into `SQLite`.
    pub logical_root_sha256: String,
    /// Destination replica root projected into `SQLite`.
    pub replica_root_sha256: String,
    /// Exact projected member count.
    pub member_count: u64,
    /// Sum of exact logical member bytes.
    pub logical_bytes: u64,
    /// Number of unique remote content objects.
    pub content_object_count: u64,
    /// Sum of unique remote content-object bytes.
    pub stored_bytes: u64,
}

/// Summary returned after one atomic projection replacement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionStats {
    /// Exact projected root identity and totals.
    pub identity: ProjectionIdentity,
    /// Number of normalized member extents written.
    pub extent_count: u64,
    /// Number of provider-declared executable access keys written.
    pub access_key_count: u64,
}

/// One member returned from an exact projected semantic partition.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectedMember {
    /// Stable logical member identity.
    pub logical_member_id: String,
    /// Portable logical path.
    pub logical_path: String,
    /// Inclusive event-time start in UTC nanoseconds.
    pub event_start_utc_ns: i64,
    /// Exclusive event-time end in UTC nanoseconds.
    pub event_end_utc_ns: i64,
    /// Exact logical member length.
    pub logical_bytes: u64,
    /// SHA-256 of exact logical member bytes.
    pub member_sha256: String,
    /// Verified destination-specific physical location.
    pub storage: MemberStorageLocation,
}

/// One exact provider-declared secondary lookup plus an event-overlap window.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectedAccessQuery {
    /// Provider identity.
    pub provider_id: String,
    /// Source dataset identity.
    pub source_dataset_id: String,
    /// Exact provider schema identity.
    pub provider_schema_id: String,
    /// Immutable layout revision that declared the access shape.
    pub layout_revision: String,
    /// Stable provider-declared access-shape name.
    pub access_shape_name: String,
    /// Exact evaluated match tuple declared by that access shape.
    pub exact_match_tuple: Vec<ScalarValue>,
    /// Inclusive requested event start in UTC nanoseconds.
    pub event_start_utc_ns: i64,
    /// Exclusive requested event end in UTC nanoseconds.
    pub event_end_utc_ns: i64,
}

/// Atomically replaces the disposable `SQLite` projection with one fully
/// validated logical and replica root pair.
///
/// The immutable remote indexes remain authoritative. A failed rebuild rolls
/// back the complete replacement and leaves the previous projection visible.
///
/// # Errors
///
/// Returns an error before commit for invalid indexes, unsupported projection
/// schema, integer overflow, canonical JSON failure, or any `SQLite` failure.
pub fn rebuild_sqlite_projection(
    connection: &mut Connection,
    logical: &LogicalIndex,
    replica: &ReplicaIndex,
) -> Result<ProjectionStats, IndexError> {
    let logical_records = read_logical_records(logical)?;
    crate::validate_replica_index(replica, logical)?;
    let replica_records = read_replica_records(replica)?;
    let locations: BTreeMap<&str, &ReplicaLocationRecord> = replica_records
        .iter()
        .map(|record| (record.logical_member_id.as_str(), record))
        .collect();
    if logical_records.len() != locations.len() {
        return Err(IndexError::CorruptArtifact(
            "projection input roots do not have exact member coverage".to_owned(),
        ));
    }

    connection.pragma_update(None, "foreign_keys", "ON")?;
    let existing_version: i64 =
        connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if !matches!(existing_version, 0 | 2 | PROJECTION_SCHEMA_VERSION) {
        return Err(IndexError::InvalidInput(format!(
            "unsupported backup projection schema version {existing_version}"
        )));
    }
    let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if existing_version == 2 {
        transaction.execute_batch(
            "DROP TABLE IF EXISTS member_extents;
             DROP TABLE IF EXISTS content_objects;
             DROP TABLE IF EXISTS replica_locations;
             DROP TABLE IF EXISTS access_keys;
             DROP TABLE IF EXISTS logical_members;
             DROP TABLE IF EXISTS projection_state;
             PRAGMA user_version = 0;",
        )?;
    }
    transaction.execute_batch(PROJECTION_SCHEMA)?;
    clear_projection(&transaction)?;
    let (extent_count, access_key_count) =
        insert_projection(&transaction, &logical_records, &locations)?;
    let identity = identity_from_roots(logical, replica);
    insert_projection_state(&transaction, &identity)?;
    validate_projected_counts(&transaction, &identity, extent_count, access_key_count)?;
    transaction.commit()?;
    Ok(ProjectionStats {
        identity,
        extent_count,
        access_key_count,
    })
}

/// Returns the exact immutable roots represented by the current projection.
///
/// # Errors
///
/// Returns an error for malformed stored totals, schema drift, or `SQLite`
/// failure.
pub fn projected_identity(
    connection: &Connection,
) -> Result<Option<ProjectionIdentity>, IndexError> {
    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if version == 0 {
        return Ok(None);
    }
    if version != PROJECTION_SCHEMA_VERSION {
        return Err(IndexError::CorruptArtifact(format!(
            "projection database has unsupported schema version {version}"
        )));
    }
    let row = connection
        .query_row(
            "SELECT schema_version, logical_root_sha256, replica_root_sha256, \
             member_count, logical_bytes, content_object_count, stored_bytes \
             FROM projection_state WHERE singleton = 1",
            [],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            },
        )
        .optional()?;
    let Some((version, logical_root, replica_root, members, logical_bytes, objects, stored_bytes)) =
        row
    else {
        return Ok(None);
    };
    if version != PROJECTION_SCHEMA_VERSION {
        return Err(IndexError::CorruptArtifact(format!(
            "projection state has unsupported schema version {version}"
        )));
    }
    Ok(Some(ProjectionIdentity {
        logical_root_sha256: logical_root,
        replica_root_sha256: replica_root,
        member_count: nonnegative_u64("projected member count", members)?,
        logical_bytes: nonnegative_u64("projected logical bytes", logical_bytes)?,
        content_object_count: nonnegative_u64("projected content object count", objects)?,
        stored_bytes: nonnegative_u64("projected stored bytes", stored_bytes)?,
    }))
}

/// Queries one exact provider-declared semantic partition from the current
/// disposable projection.
///
/// The digest narrows the indexed lookup and exact canonical JSON comparison
/// prevents a digest collision from changing query membership.
///
/// # Errors
///
/// Returns an error when no complete projection exists, stored rows are
/// malformed, canonical encoding fails, or `SQLite` fails.
pub fn query_projected_partition(
    connection: &Connection,
    partition: &LogicalPartitionKey,
) -> Result<Vec<ProjectedMember>, IndexError> {
    if projected_identity(connection)?.is_none() {
        return Err(IndexError::InvalidInput(
            "backup index projection is not initialized".to_owned(),
        ));
    }
    let (partition_digest, partition_json) = partition_identity(&partition.index_partition_tuple)?;
    let mut statement = connection.prepare(
        "SELECT m.logical_member_id, m.logical_path, m.event_start_utc_ns, \
         m.event_end_utc_ns, m.logical_bytes, m.member_sha256, l.storage_json \
         FROM logical_members AS m \
         JOIN replica_locations AS l USING (logical_member_id) \
         WHERE m.provider_id = ?1 AND m.source_dataset_id = ?2 \
           AND m.provider_schema_id = ?3 AND m.layout_revision = ?4 \
           AND m.index_partition_digest = ?5 AND m.index_partition_json = ?6 \
         ORDER BY m.event_start_utc_ns, m.logical_path, m.logical_member_id",
    )?;
    let rows = statement.query_map(
        params![
            partition.provider_id,
            partition.source_dataset_id,
            partition.provider_schema_id,
            partition.layout_revision,
            partition_digest,
            partition_json,
        ],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
            ))
        },
    )?;
    let mut projected = Vec::new();
    for row in rows {
        let (member_id, path, start, end, bytes, sha256, storage_json) = row?;
        projected.push(ProjectedMember {
            logical_member_id: member_id,
            logical_path: path,
            event_start_utc_ns: start,
            event_end_utc_ns: end,
            logical_bytes: nonnegative_u64("projected member bytes", bytes)?,
            member_sha256: sha256,
            storage: serde_json::from_str(&storage_json)
                .map_err(|error| IndexError::CanonicalDecoding(error.to_string()))?,
        });
    }
    Ok(projected)
}

/// Queries one provider-declared exact-match key and overlapping event window.
///
/// The immutable logical records carry evaluated access keys from the exact
/// registered provider extension. The disposable projection makes those keys
/// executable without duplicating any data object.
///
/// # Errors
///
/// Returns an error for an uninitialized projection, malformed query, corrupt
/// stored rows, canonical encoding failure, or `SQLite` failure.
pub fn query_projected_access(
    connection: &Connection,
    query: &ProjectedAccessQuery,
) -> Result<Vec<ProjectedMember>, IndexError> {
    if projected_identity(connection)?.is_none() {
        return Err(IndexError::InvalidInput(
            "backup index projection is not initialized".to_owned(),
        ));
    }
    for (name, value) in [
        ("provider_id", query.provider_id.as_str()),
        ("source_dataset_id", query.source_dataset_id.as_str()),
        ("provider_schema_id", query.provider_schema_id.as_str()),
        ("layout_revision", query.layout_revision.as_str()),
        ("access_shape_name", query.access_shape_name.as_str()),
    ] {
        crate::writer::validate_token(name, value)?;
    }
    if query.exact_match_tuple.is_empty() || query.event_start_utc_ns >= query.event_end_utc_ns {
        return Err(IndexError::InvalidInput(
            "projected access query requires a non-empty exact key and event window".to_owned(),
        ));
    }
    let access_shape_exists: i64 = connection.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM access_keys AS a
            JOIN logical_members AS m USING (logical_member_id)
            WHERE a.access_shape_name = ?1
              AND m.provider_id = ?2 AND m.source_dataset_id = ?3
              AND m.provider_schema_id = ?4 AND m.layout_revision = ?5
         )",
        params![
            query.access_shape_name,
            query.provider_id,
            query.source_dataset_id,
            query.provider_schema_id,
            query.layout_revision,
        ],
        |row| row.get(0),
    )?;
    if access_shape_exists != 1 {
        return Err(IndexError::InvalidInput(format!(
            "access shape {:?} is not projected for the exact layout scope",
            query.access_shape_name
        )));
    }
    let (key_digest, key_json) = access_key_identity(&query.exact_match_tuple)?;
    let mut statement = connection.prepare(
        "SELECT m.logical_member_id, m.logical_path, m.event_start_utc_ns, \
         m.event_end_utc_ns, m.logical_bytes, m.member_sha256, l.storage_json \
         FROM access_keys AS a \
         JOIN logical_members AS m USING (logical_member_id) \
         JOIN replica_locations AS l USING (logical_member_id) \
         WHERE a.access_shape_name = ?1 AND a.exact_match_digest = ?2 \
           AND a.exact_match_json = ?3 AND a.time_mode = 'event_interval_overlap' \
           AND m.provider_id = ?4 AND m.source_dataset_id = ?5 \
           AND m.provider_schema_id = ?6 AND m.layout_revision = ?7 \
           AND a.event_start_utc_ns < ?9 AND a.event_end_utc_ns > ?8 \
           AND a.event_start_utc_ns = m.event_start_utc_ns \
           AND a.event_end_utc_ns = m.event_end_utc_ns \
         ORDER BY m.event_start_utc_ns, m.logical_path, m.logical_member_id",
    )?;
    let rows = statement.query_map(
        params![
            query.access_shape_name,
            key_digest,
            key_json,
            query.provider_id,
            query.source_dataset_id,
            query.provider_schema_id,
            query.layout_revision,
            query.event_start_utc_ns,
            query.event_end_utc_ns,
        ],
        |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, i64>(2)?,
                row.get::<_, i64>(3)?,
                row.get::<_, i64>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
            ))
        },
    )?;
    let mut projected = Vec::new();
    for row in rows {
        let (member_id, path, start, end, bytes, sha256, storage_json) = row?;
        projected.push(ProjectedMember {
            logical_member_id: member_id,
            logical_path: path,
            event_start_utc_ns: start,
            event_end_utc_ns: end,
            logical_bytes: nonnegative_u64("projected member bytes", bytes)?,
            member_sha256: sha256,
            storage: serde_json::from_str(&storage_json)
                .map_err(|error| IndexError::CanonicalDecoding(error.to_string()))?,
        });
    }
    Ok(projected)
}

fn clear_projection(transaction: &Transaction<'_>) -> Result<(), IndexError> {
    transaction.execute_batch(
        "DELETE FROM member_extents;
         DELETE FROM replica_locations;
         DELETE FROM content_objects;
         DELETE FROM access_keys;
         DELETE FROM logical_members;
         DELETE FROM projection_state;",
    )?;
    Ok(())
}

fn insert_projection(
    transaction: &Transaction<'_>,
    logical_records: &[crate::LogicalMemberRecord],
    locations: &BTreeMap<&str, &ReplicaLocationRecord>,
) -> Result<(u64, u64), IndexError> {
    let mut logical_statement = transaction.prepare_cached(
        "INSERT INTO logical_members (
            logical_member_id, provider_id, logical_path, source_dataset_id,
            physical_format, provider_schema_id, event_start_utc_ns,
            event_end_utc_ns, logical_bytes, member_sha256, source_identity,
            layout_spec_digest, layout_revision, index_partition_digest,
            index_partition_json, usage_batch_json, pack_affinity_json,
            batch_sort_json, batch_segment_digest, standalone_hint
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10,
            ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20
         )",
    )?;
    let mut location_statement = transaction.prepare_cached(
        "INSERT INTO replica_locations (
            logical_member_id, logical_shard_stored_sha256, storage_kind, storage_json
         ) VALUES (?1, ?2, ?3, ?4)",
    )?;
    let mut access_statement = transaction.prepare_cached(
        "INSERT INTO access_keys (
            access_shape_name, exact_match_digest, exact_match_json,
            event_start_utc_ns, event_end_utc_ns, logical_member_id, time_mode
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
    )?;
    let mut object_statement = transaction.prepare_cached(
        "INSERT OR IGNORE INTO content_objects (
            stored_sha256, stored_bytes, remote_identity_digest
         ) VALUES (?1, ?2, ?3)",
    )?;
    let mut extent_statement = transaction.prepare_cached(
        "INSERT INTO member_extents (
            logical_member_id, ordinal, content_object_sha256,
            object_offset, extent_length
         ) VALUES (?1, ?2, ?3, ?4, ?5)",
    )?;
    let mut extent_count = 0_u64;
    let mut access_key_count = 0_u64;
    for logical in logical_records {
        let location = locations
            .get(logical.logical_member_id.as_str())
            .ok_or_else(|| {
                IndexError::CorruptArtifact(format!(
                    "projection has no location for logical member {:?}",
                    logical.logical_member_id
                ))
            })?;
        access_key_count = access_key_count
            .checked_add(insert_logical_record(
                &mut logical_statement,
                &mut access_statement,
                logical,
            )?)
            .ok_or_else(|| {
                IndexError::InvalidInput("projected access key count overflow".to_owned())
            })?;
        location_statement.execute(params![
            location.logical_member_id,
            location.logical_shard_stored_sha256,
            storage_kind(&location.storage),
            canonical_json(&location.storage)?,
        ])?;
        extent_count = extent_count
            .checked_add(insert_storage_extents(
                &mut object_statement,
                &mut extent_statement,
                location,
            )?)
            .ok_or_else(|| IndexError::InvalidInput("extent count overflow".to_owned()))?;
    }
    Ok((extent_count, access_key_count))
}

fn insert_logical_record(
    logical_statement: &mut rusqlite::CachedStatement<'_>,
    access_statement: &mut rusqlite::CachedStatement<'_>,
    logical: &crate::LogicalMemberRecord,
) -> Result<u64, IndexError> {
    let (partition_digest, partition_json) = partition_identity(&logical.index_partition_tuple)?;
    logical_statement.execute(params![
        logical.logical_member_id,
        logical.provider_id,
        logical.logical_path,
        logical.source_dataset_id,
        logical.physical_format,
        logical.provider_schema_id,
        logical.event_start_utc_ns,
        logical.event_end_utc_ns,
        sqlite_integer("logical member bytes", logical.bytes)?,
        logical.sha256,
        logical.source_identity,
        logical.layout_spec_digest,
        logical.layout_revision,
        partition_digest,
        partition_json,
        canonical_json(&logical.usage_batch_tuple)?,
        canonical_json(&logical.pack_affinity_tuple)?,
        canonical_json(&logical.batch_sort_tuple)?,
        logical.batch_segment_digest,
        i64::from(logical.standalone_hint),
    ])?;
    for access in &logical.access_keys {
        let (access_digest, access_json) = access_key_identity(&access.exact_match_tuple)?;
        access_statement.execute(params![
            access.name,
            access_digest,
            access_json,
            logical.event_start_utc_ns,
            logical.event_end_utc_ns,
            logical.logical_member_id,
            match access.time_mode {
                carrack_backup_layout::AccessTimeMode::EventIntervalOverlap => {
                    "event_interval_overlap"
                }
            },
        ])?;
    }
    u64::try_from(logical.access_keys.len()).map_err(|error| {
        IndexError::InvalidInput(format!("projected access key count conversion: {error}"))
    })
}

fn insert_storage_extents(
    object_statement: &mut rusqlite::CachedStatement<'_>,
    extent_statement: &mut rusqlite::CachedStatement<'_>,
    location: &ReplicaLocationRecord,
) -> Result<u64, IndexError> {
    for object in storage_objects(&location.storage) {
        object_statement.execute(params![
            object.stored_sha256,
            sqlite_integer("content object bytes", object.stored_bytes)?,
            object.remote_identity_digest,
        ])?;
    }
    match &location.storage {
        MemberStorageLocation::Empty => Ok(0),
        MemberStorageLocation::Standalone { object } => {
            insert_extent(
                extent_statement,
                location,
                0,
                object,
                0,
                location.logical_bytes,
            )?;
            Ok(1)
        }
        MemberStorageLocation::PackRange {
            object,
            offset,
            length,
        } => {
            insert_extent(extent_statement, location, 0, object, *offset, *length)?;
            Ok(1)
        }
        MemberStorageLocation::OrderedExtents { extents } => {
            for (ordinal, extent) in extents.iter().enumerate() {
                insert_extent(
                    extent_statement,
                    location,
                    ordinal,
                    &extent.object,
                    extent.offset,
                    extent.length,
                )?;
            }
            u64::try_from(extents.len()).map_err(|error| {
                IndexError::InvalidInput(format!("ordered extent count conversion: {error}"))
            })
        }
    }
}

fn insert_extent(
    statement: &mut rusqlite::CachedStatement<'_>,
    location: &ReplicaLocationRecord,
    ordinal: usize,
    object: &crate::ContentObjectRef,
    offset: u64,
    length: u64,
) -> Result<(), IndexError> {
    statement.execute(params![
        location.logical_member_id,
        i64::try_from(ordinal).map_err(|error| {
            IndexError::InvalidInput(format!("extent ordinal conversion: {error}"))
        })?,
        object.stored_sha256,
        sqlite_integer("extent offset", offset)?,
        sqlite_integer("extent length", length)?,
    ])?;
    Ok(())
}

fn insert_projection_state(
    transaction: &Transaction<'_>,
    identity: &ProjectionIdentity,
) -> Result<(), IndexError> {
    transaction.execute(
        "INSERT INTO projection_state (
            singleton, schema_version, logical_root_sha256, replica_root_sha256,
            member_count, logical_bytes, content_object_count, stored_bytes
         ) VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            PROJECTION_SCHEMA_VERSION,
            identity.logical_root_sha256,
            identity.replica_root_sha256,
            sqlite_integer("projection member count", identity.member_count)?,
            sqlite_integer("projection logical bytes", identity.logical_bytes)?,
            sqlite_integer(
                "projection content object count",
                identity.content_object_count
            )?,
            sqlite_integer("projection stored bytes", identity.stored_bytes)?,
        ],
    )?;
    Ok(())
}

fn validate_projected_counts(
    transaction: &Transaction<'_>,
    identity: &ProjectionIdentity,
    extent_count: u64,
    access_key_count: u64,
) -> Result<(), IndexError> {
    let (members, locations, objects, extents, access_keys): (i64, i64, i64, i64, i64) =
        transaction.query_row(
            "SELECT
                (SELECT COUNT(*) FROM logical_members),
                (SELECT COUNT(*) FROM replica_locations),
                (SELECT COUNT(*) FROM content_objects),
                (SELECT COUNT(*) FROM member_extents),
                (SELECT COUNT(*) FROM access_keys)",
            [],
            |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            },
        )?;
    if nonnegative_u64("inserted logical members", members)? != identity.member_count
        || nonnegative_u64("inserted replica locations", locations)? != identity.member_count
        || nonnegative_u64("inserted content objects", objects)? != identity.content_object_count
        || nonnegative_u64("inserted member extents", extents)? != extent_count
        || nonnegative_u64("inserted access keys", access_keys)? != access_key_count
    {
        return Err(IndexError::CorruptArtifact(
            "SQLite projection row counts do not match immutable roots".to_owned(),
        ));
    }
    Ok(())
}

fn identity_from_roots(logical: &LogicalIndex, replica: &ReplicaIndex) -> ProjectionIdentity {
    ProjectionIdentity {
        logical_root_sha256: logical.root_sha256.clone(),
        replica_root_sha256: replica.root_sha256.clone(),
        member_count: logical.root.member_count,
        logical_bytes: logical.root.total_logical_bytes,
        content_object_count: replica.root.content_object_count,
        stored_bytes: replica.root.total_stored_bytes,
    }
}

fn partition_identity(values: &[ScalarValue]) -> Result<(String, String), IndexError> {
    Ok((
        canonical_digest(b"carrack-backup-index-partition/v1", values)?,
        canonical_json(values)?,
    ))
}

fn access_key_identity(values: &[ScalarValue]) -> Result<(String, String), IndexError> {
    Ok((
        canonical_digest(b"carrack-backup-access-key/v1", values)?,
        canonical_json(values)?,
    ))
}

fn canonical_json<T: serde::Serialize + ?Sized>(value: &T) -> Result<String, IndexError> {
    String::from_utf8(canonical_bytes(value)?).map_err(|error| {
        IndexError::CanonicalEncoding(format!("canonical JSON was not UTF-8: {error}"))
    })
}

const fn storage_kind(storage: &MemberStorageLocation) -> &'static str {
    match storage {
        MemberStorageLocation::Empty => "empty",
        MemberStorageLocation::Standalone { .. } => "standalone",
        MemberStorageLocation::PackRange { .. } => "pack_range",
        MemberStorageLocation::OrderedExtents { .. } => "ordered_extents",
    }
}

fn sqlite_integer(name: &str, value: u64) -> Result<i64, IndexError> {
    i64::try_from(value).map_err(|error| {
        IndexError::InvalidInput(format!("{name} exceeds SQLite INTEGER: {error}"))
    })
}

fn nonnegative_u64(name: &str, value: i64) -> Result<u64, IndexError> {
    u64::try_from(value).map_err(|error| {
        IndexError::CorruptArtifact(format!("{name} is negative or invalid: {error}"))
    })
}
