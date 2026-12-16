//! Verification of exact finite-worker manifest and ledger unions.

use crate::ledger::{ObjectRecord, source_identity};
use crate::{DESTINATION_OBJECT_SET_SCHEMA, destination_object_set_root};
use crate::{report::FleetVerification, sharding::WorkerSourceObject};
use regex::Regex;
use serde::Deserialize;
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead as _, BufReader};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use thiserror::Error;

const MAX_JSONL_LINE_BYTES: usize = 4 * 1024 * 1024;

static SHA256_PATTERN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[0-9a-f]{64}$").expect("valid SHA-256 regex"));

/// One legacy deterministic shard ledger.
#[derive(Clone, Debug)]
pub struct FleetShardLedger {
    /// Zero-based shard index.
    pub index: usize,
    /// Exact finite worker run identity.
    pub run_id: String,
    /// Append-only worker ledger.
    pub ledger_path: PathBuf,
}

/// One exact finite shard manifest and its execution ledger.
#[derive(Clone, Debug)]
pub struct ExactFleetShardLedger {
    /// Zero-based shard index.
    pub index: usize,
    /// Exact finite worker run identity.
    pub run_id: String,
    /// Immutable shard manifest.
    pub manifest_path: PathBuf,
    /// SHA-256 of exact shard manifest bytes.
    pub manifest_sha256: String,
    /// Append-only worker ledger.
    pub ledger_path: PathBuf,
}

/// Fleet verification failure.
#[derive(Debug, Error)]
pub enum Error {
    /// Filesystem operation failed.
    #[error("fleet verification I/O: {0}")]
    Io(#[from] std::io::Error),
    /// JSONL input could not be decoded.
    #[error("fleet verification JSON: {0}")]
    Json(#[from] serde_json::Error),
    /// A shared finite-worker ledger contract was violated.
    #[error("fleet verification ledger: {0}")]
    Ledger(String),
    /// A manifest, shard, record, or destination violated the exact contract.
    #[error("fleet verification rejected: {0}")]
    Invalid(String),
}

/// Verify legacy deterministic shards derived from one full manifest.
///
/// # Errors
///
/// Returns an error for malformed inputs, incomplete or duplicate shard/object
/// coverage, identity drift, invalid checksums, or accounting overflow.
pub fn verify_fleet_ledgers(
    manifest_path: &Path,
    newest: usize,
    shard_count: usize,
    shards: &[FleetShardLedger],
) -> Result<FleetVerification, Error> {
    let (manifest_sha256, mut objects) = read_manifest(manifest_path)?;
    if shard_count == 0 || shards.len() != shard_count {
        return invalid("fleet must provide exactly one ledger for every shard");
    }
    sort_newest_first(&mut objects);
    if newest > 0 && newest < objects.len() {
        objects.truncate(newest);
    }
    let assignments = assign_shards(&objects, shard_count)?;
    let mut verification = empty_verification(
        "carrack-fleet-ledger-verification/v1",
        manifest_sha256.clone(),
        newest,
        shard_count,
        &objects,
    )?;
    let mut seen_shards = HashSet::new();
    let mut seen_objects = HashSet::new();
    let mut records = Vec::new();
    for shard in shards {
        if shard.index >= shard_count || !seen_shards.insert(shard.index) {
            return invalid(format!("invalid or duplicate shard index {}", shard.index));
        }
        if shard.run_id.is_empty() || shard.ledger_path.as_os_str().is_empty() {
            return invalid(format!("shard {} has incomplete identity", shard.index));
        }
        let expected = identity_map(&assignments[shard.index])?;
        let ledger = read_ledger(&shard.ledger_path)?;
        if ledger.len() != expected.len() {
            return invalid(format!(
                "shard {} has {} records, expected {}",
                shard.index,
                ledger.len(),
                expected.len()
            ));
        }
        for record in ledger {
            validate_record(&record, &shard.run_id, &manifest_sha256)?;
            let identity = source_identity(&record.source);
            if expected.get(&identity) != Some(&record.source) {
                return invalid(format!(
                    "shard {} contains unexpected source identity {identity}",
                    shard.index
                ));
            }
            if !seen_objects.insert(identity.clone()) {
                return invalid(format!(
                    "duplicate source identity across shard ledgers: {identity}"
                ));
            }
            accumulate(&mut verification, &record)?;
            records.push(record);
        }
    }
    if seen_objects.len() != objects.len() {
        return invalid(format!(
            "fleet covers {} objects, expected {}",
            seen_objects.len(),
            objects.len()
        ));
    }
    verification.object_set_sha256 = root(&records);
    Ok(verification)
}

/// Verify exact per-worker manifests as a duplicate-free execution of the full manifest.
///
/// # Errors
///
/// Returns an error for malformed inputs, manifest/digest drift, incomplete or
/// duplicate assignment, destination mismatch, invalid records, or overflow.
pub fn verify_exact_fleet_ledgers(
    manifest_path: &Path,
    destination_bucket: &str,
    destination_prefix: &str,
    shards: &[ExactFleetShardLedger],
) -> Result<FleetVerification, Error> {
    let (manifest_sha256, objects) = read_manifest(manifest_path)?;
    validate_destination(destination_bucket, destination_prefix)?;
    if shards.is_empty() {
        return invalid("exact fleet must provide at least one shard");
    }
    let full = identity_map(&objects)?;
    let mut accumulator = ExactAccumulator {
        full: &full,
        destination_bucket,
        destination_prefix,
        shard_count: shards.len(),
        seen_shards: HashSet::new(),
        assigned: HashSet::new(),
        verified: HashSet::new(),
        destination_keys: HashSet::new(),
        records: Vec::new(),
        verification: empty_verification(
            "carrack-fleet-ledger-verification/v2",
            manifest_sha256,
            0,
            shards.len(),
            &objects,
        )?,
    };
    for shard in shards {
        accumulator.verify_shard(shard)?;
    }
    if accumulator.assigned.len() != objects.len() {
        return invalid(format!(
            "exact shard manifests assign {} objects, expected {}",
            accumulator.assigned.len(),
            objects.len()
        ));
    }
    if accumulator.verified.len() != objects.len() {
        return invalid(format!(
            "exact shard ledgers cover {} objects, expected {}",
            accumulator.verified.len(),
            objects.len()
        ));
    }
    accumulator.verification.object_set_sha256 = root(&accumulator.records);
    Ok(accumulator.verification)
}

struct ExactAccumulator<'a> {
    full: &'a HashMap<String, WorkerSourceObject>,
    destination_bucket: &'a str,
    destination_prefix: &'a str,
    shard_count: usize,
    seen_shards: HashSet<usize>,
    assigned: HashSet<String>,
    verified: HashSet<String>,
    destination_keys: HashSet<String>,
    records: Vec<ObjectRecord>,
    verification: FleetVerification,
}

impl ExactAccumulator<'_> {
    fn verify_shard(&mut self, shard: &ExactFleetShardLedger) -> Result<(), Error> {
        self.validate_shard_identity(shard)?;
        let (shard_digest, shard_objects) = read_manifest(&shard.manifest_path)?;
        if shard_digest != shard.manifest_sha256 {
            return invalid(format!(
                "exact shard {} manifest digest mismatch",
                shard.index
            ));
        }
        let expected = identity_map(&shard_objects)?;
        self.accept_assignments(shard.index, &expected)?;
        let ledger = read_ledger(&shard.ledger_path)?;
        if ledger.len() != expected.len() {
            return invalid(format!(
                "exact shard {} has {} records, expected {}",
                shard.index,
                ledger.len(),
                expected.len()
            ));
        }
        for record in ledger {
            self.verify_record(shard, &shard_digest, &expected, record)?;
        }
        Ok(())
    }

    fn validate_shard_identity(&mut self, shard: &ExactFleetShardLedger) -> Result<(), Error> {
        if shard.index >= self.shard_count || !self.seen_shards.insert(shard.index) {
            return invalid(format!(
                "invalid or duplicate exact shard index {}",
                shard.index
            ));
        }
        if shard.run_id.is_empty()
            || shard.manifest_path.as_os_str().is_empty()
            || shard.ledger_path.as_os_str().is_empty()
            || !SHA256_PATTERN.is_match(&shard.manifest_sha256)
        {
            return invalid(format!(
                "exact shard {} has incomplete identity",
                shard.index
            ));
        }
        Ok(())
    }

    fn accept_assignments(
        &mut self,
        shard_index: usize,
        expected: &HashMap<String, WorkerSourceObject>,
    ) -> Result<(), Error> {
        for (identity, object) in expected {
            if self.full.get(identity) != Some(object) {
                return invalid(format!(
                    "exact shard {shard_index} manifest contains unexpected source identity {identity}"
                ));
            }
            if !self.assigned.insert(identity.clone()) {
                return invalid(format!(
                    "source identity assigned to multiple exact shard manifests: {identity}"
                ));
            }
        }
        Ok(())
    }

    fn verify_record(
        &mut self,
        shard: &ExactFleetShardLedger,
        shard_digest: &str,
        expected: &HashMap<String, WorkerSourceObject>,
        record: ObjectRecord,
    ) -> Result<(), Error> {
        validate_record(&record, &shard.run_id, shard_digest)?;
        let identity = source_identity(&record.source);
        if expected.get(&identity) != Some(&record.source) {
            return invalid(format!(
                "exact shard {} ledger contains unexpected source identity {identity}",
                shard.index
            ));
        }
        if !self.verified.insert(identity.clone()) {
            return invalid(format!(
                "duplicate source identity across exact shard ledgers: {identity}"
            ));
        }
        let expected_key = format!(
            "{}/{}/{}",
            self.destination_prefix, record.source.bucket, record.source.key
        );
        if record.destination_bucket != self.destination_bucket
            || record.destination_key != expected_key
        {
            return invalid(format!(
                "exact shard {} destination identity mismatch for {identity}",
                shard.index
            ));
        }
        if !self.destination_keys.insert(record.destination_key.clone()) {
            return invalid(format!(
                "duplicate destination key across exact shard ledgers: {}",
                record.destination_key
            ));
        }
        accumulate(&mut self.verification, &record)?;
        self.records.push(record);
        Ok(())
    }
}

fn empty_verification(
    schema: &str,
    manifest_sha256: String,
    newest: usize,
    shard_count: usize,
    objects: &[WorkerSourceObject],
) -> Result<FleetVerification, Error> {
    let bytes = objects.iter().try_fold(0_u64, |total, object| {
        if object.size > i64::MAX as u64 {
            return invalid("signed 64-bit byte total overflow");
        }
        total
            .checked_add(object.size)
            .ok_or_else(|| Error::Invalid("signed 64-bit byte total overflow".to_owned()))
    })?;
    if bytes > i64::MAX as u64 {
        return invalid("signed 64-bit byte total overflow");
    }
    Ok(FleetVerification {
        schema: schema.to_owned(),
        manifest_sha256,
        shard_count: u64::try_from(shard_count)
            .map_err(|_| Error::Invalid("shard count overflow".to_owned()))?,
        newest: u64::try_from(newest)
            .map_err(|_| Error::Invalid("newest count overflow".to_owned()))?,
        objects: u64::try_from(objects.len())
            .map_err(|_| Error::Invalid("object count overflow".to_owned()))?,
        bytes,
        source_bytes_read: 0,
        destination_bytes_sent: 0,
        object_set_schema: DESTINATION_OBJECT_SET_SCHEMA.to_owned(),
        object_set_sha256: String::new(),
        destination_actions: BTreeMap::new(),
    })
}

fn read_manifest(path: &Path) -> Result<(String, Vec<WorkerSourceObject>), Error> {
    let content = std::fs::read(path)?;
    let digest = hex::encode(Sha256::digest(&content));
    let objects = read_jsonl::<WorkerSourceObject>(&content)?;
    if objects.is_empty() {
        return invalid("manifest is empty");
    }
    for object in &objects {
        if object.bucket.is_empty() || object.key.is_empty() || object.size > i64::MAX as u64 {
            return invalid("invalid manifest object");
        }
    }
    Ok((digest, objects))
}

fn read_jsonl<T: for<'de> Deserialize<'de>>(content: &[u8]) -> Result<Vec<T>, Error> {
    let mut values = Vec::new();
    for line in BufReader::new(content).lines() {
        let line = line?;
        if line.is_empty() {
            continue;
        }
        if line.len() > MAX_JSONL_LINE_BYTES {
            return invalid("manifest record exceeds 4 MiB");
        }
        values.push(serde_json::from_str(&line)?);
    }
    Ok(values)
}

fn read_ledger(path: &Path) -> Result<Vec<ObjectRecord>, Error> {
    crate::ledger::read(path).map_err(|error| Error::Ledger(error.to_string()))
}

fn validate_record(record: &ObjectRecord, run_id: &str, digest: &str) -> Result<(), Error> {
    crate::ledger::validate(record, run_id, digest)
        .map_err(|error| Error::Ledger(error.to_string()))
}

fn identity_map(
    objects: &[WorkerSourceObject],
) -> Result<HashMap<String, WorkerSourceObject>, Error> {
    let mut result = HashMap::with_capacity(objects.len());
    for object in objects {
        let identity = source_identity(object);
        if result.insert(identity.clone(), object.clone()).is_some() {
            return invalid(format!("duplicate source identity {identity}"));
        }
    }
    Ok(result)
}

fn accumulate(verification: &mut FleetVerification, record: &ObjectRecord) -> Result<(), Error> {
    verification.source_bytes_read = checked_add(
        verification.source_bytes_read,
        record.source_bytes_read,
        "source byte accounting",
    )?;
    verification.destination_bytes_sent = checked_add(
        verification.destination_bytes_sent,
        record.destination_bytes_sent,
        "destination byte accounting",
    )?;
    let count = verification
        .destination_actions
        .entry(record.destination_action.clone())
        .or_default();
    *count = count
        .checked_add(1)
        .ok_or_else(|| Error::Invalid("destination action count overflow".to_owned()))?;
    Ok(())
}

fn checked_add(total: u64, value: u64, field: &str) -> Result<u64, Error> {
    let result = total
        .checked_add(value)
        .ok_or_else(|| Error::Invalid(format!("{field}: signed 64-bit total overflow")))?;
    if result > i64::MAX as u64 {
        return invalid(format!("{field}: signed 64-bit total overflow"));
    }
    Ok(result)
}

fn root(records: &[ObjectRecord]) -> String {
    destination_object_set_root(records.iter().map(|record| {
        (
            record.destination_key.as_str(),
            record.size,
            record.sha256.as_str(),
        )
    }))
}

fn validate_destination(bucket: &str, prefix: &str) -> Result<(), Error> {
    if bucket.is_empty()
        || prefix.is_empty()
        || prefix.starts_with('/')
        || prefix.ends_with('/')
        || prefix
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return invalid("exact fleet destination bucket and normalized prefix are required");
    }
    Ok(())
}

fn sort_newest_first(objects: &mut [WorkerSourceObject]) {
    objects.sort_by(|left, right| {
        priority_time(right)
            .cmp(&priority_time(left))
            .then_with(|| right.key.cmp(&left.key))
    });
}

fn priority_time(object: &WorkerSourceObject) -> Option<chrono::DateTime<chrono::Utc>> {
    static DATE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:^|[/=_-])(20[0-9]{2})-?([01][0-9])-?([0-3][0-9])(?:[T/_.-]|$)")
            .expect("valid date regex")
    });
    let key_time = DATE.captures(&object.key).and_then(|captures| {
        chrono::NaiveDate::parse_from_str(
            &format!("{}{}{}", &captures[1], &captures[2], &captures[3]),
            "%Y%m%d",
        )
        .ok()
        .and_then(|date| date.and_hms_opt(0, 0, 0))
        .map(|value| value.and_utc())
    });
    key_time.or_else(|| {
        object
            .last_modified
            .as_deref()
            .and_then(|value| chrono::DateTime::parse_from_rfc3339(value).ok())
            .map(|value| value.with_timezone(&chrono::Utc))
    })
}

fn assign_shards(
    objects: &[WorkerSourceObject],
    shard_count: usize,
) -> Result<Vec<Vec<WorkerSourceObject>>, Error> {
    let mut shards = vec![Vec::new(); shard_count];
    let mut bytes = vec![0_u64; shard_count];
    for object in objects {
        let selected = bytes
            .iter()
            .enumerate()
            .min_by_key(|(_, size)| *size)
            .map_or(0, |(index, _)| index);
        bytes[selected] = checked_add(bytes[selected], object.size, "shard byte accounting")?;
        shards[selected].push(object.clone());
    }
    Ok(shards)
}

fn invalid<T>(message: impl Into<String>) -> Result<T, Error> {
    Err(Error::Invalid(message.into()))
}

#[cfg(test)]
mod tests {
    use super::{ExactFleetShardLedger, read_manifest, verify_exact_fleet_ledgers};
    use crate::sharding::write_shard_manifests;
    use serde_json::json;
    use std::fs::{File, OpenOptions};
    use std::io::Write as _;

    #[test]
    fn exact_manifests_and_ledgers_form_one_verified_union() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let manifest = directory.path().join("objects.jsonl");
        let mut full = File::create(&manifest).expect("full manifest");
        for (key, size) in [
            ("x/20260703.bin", 5_u64),
            ("x/20260702.bin", 4),
            ("x/20260701.bin", 3),
        ] {
            writeln!(
                full,
                "{}",
                json!({ "bucket": "b", "key": key, "size": size })
            )
            .expect("manifest record");
        }
        full.sync_all().expect("sync manifest");
        let plan = write_shard_manifests(&manifest, 0, 2, &directory.path().join("shards"))
            .expect("shard plan");
        let mut shards = Vec::new();
        for shard in &plan.shards {
            let (_, objects) =
                read_manifest(std::path::Path::new(&shard.manifest_path)).expect("shard manifest");
            let run_id = format!("exact-s{:02}", shard.index);
            let ledger_path = directory
                .path()
                .join(format!("ledger-{}.jsonl", shard.index));
            let mut ledger = OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&ledger_path)
                .expect("ledger");
            for object in objects {
                writeln!(
                    ledger,
                    "{}",
                    json!({
                        "schema": "carrack-raw-mirror-object/v1",
                        "run_id": &run_id,
                        "source_manifest_sha256": &shard.manifest_sha256,
                        "source": &object,
                        "destination_bucket": "destination",
                        "destination_key": format!("sources/b/{}", object.key),
                        "destination_etag": "a".repeat(32),
                        "destination_action": "uploaded",
                        "size": object.size,
                        "md5": "a".repeat(32),
                        "sha256": "b".repeat(64),
                        "source_bytes_read": object.size,
                        "destination_bytes_sent": object.size,
                        "started_at": "2026-07-23T00:00:00Z",
                        "completed_at": "2026-07-23T00:00:01Z"
                    })
                )
                .expect("ledger record");
            }
            ledger.sync_all().expect("sync ledger");
            shards.push(ExactFleetShardLedger {
                index: shard.index,
                run_id,
                manifest_path: shard.manifest_path.as_str().into(),
                manifest_sha256: shard.manifest_sha256.clone(),
                ledger_path,
            });
        }
        let verification = verify_exact_fleet_ledgers(&manifest, "destination", "sources", &shards)
            .expect("fleet verification");
        assert_eq!(verification.schema, "carrack-fleet-ledger-verification/v2");
        assert_eq!(verification.objects, 3);
        assert_eq!(verification.bytes, 12);
        assert_eq!(verification.source_bytes_read, 12);
        assert_eq!(verification.destination_bytes_sent, 12);
        assert_eq!(verification.object_set_sha256.len(), 64);
        assert!(
            verify_exact_fleet_ledgers(&manifest, "destination", "sources", &shards[..1]).is_err()
        );
    }
}
