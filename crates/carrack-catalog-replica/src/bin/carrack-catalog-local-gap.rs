//! Build one conservative repair manifest from a committed catalog and local raw tree.

use anyhow::{Context as _, Result, bail};
use carrack_transfer::snapshot::CanonicalSourceObject;
use clap::Parser;
use md5::{Digest as _, Md5};
use rusqlite::{Connection, Row, types::Type};
use serde::Serialize;
use sha2::Sha256;
use std::{
    fs::{File, OpenOptions},
    io::{BufReader, Read as _, Write as _},
    os::unix::fs::OpenOptionsExt as _,
    path::{Component, Path, PathBuf},
};

const COPY_BUFFER_BYTES: usize = 1024 * 1024;
const MULTIPART_PART_SIZES: [u64; 8] = [
    5 * 1024 * 1024,
    8 * 1024 * 1024,
    16 * 1024 * 1024,
    32 * 1024 * 1024,
    64 * 1024 * 1024,
    128 * 1024 * 1024,
    256 * 1024 * 1024,
    512 * 1024 * 1024,
];

#[derive(Debug, Parser)]
#[command(about = "Compare a Hawk raw tree with one exact committed catalog replica")]
struct Arguments {
    #[arg(long)]
    database: PathBuf,
    #[arg(long)]
    local_root: PathBuf,
    #[arg(long)]
    output: PathBuf,
}

#[derive(Serialize)]
struct Summary {
    schema: &'static str,
    catalog_id: String,
    generation: u64,
    sequence: u64,
    state_root_hex: String,
    catalog_objects: u64,
    catalog_bytes: u64,
    verified_objects: u64,
    verified_bytes: u64,
    missing_objects: u64,
    size_mismatch_objects: u64,
    checksum_mismatch_objects: u64,
    unverifiable_etag_objects: u64,
    repair_objects: u64,
    repair_bytes: u64,
    repair_manifest_sha256_hex: String,
}

struct Counters {
    catalog_objects: u64,
    catalog_bytes: u64,
    verified_objects: u64,
    verified_bytes: u64,
    missing_objects: u64,
    size_mismatch_objects: u64,
    checksum_mismatch_objects: u64,
    unverifiable_etag_objects: u64,
    repair_objects: u64,
    repair_bytes: u64,
}

struct ReplicaState {
    catalog_id: String,
    generation: u64,
    sequence: u64,
    state_root_hex: String,
    object_count: u64,
}

fn main() -> Result<()> {
    let arguments = Arguments::parse();
    let summary = build_gap(&arguments)?;
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

fn build_gap(arguments: &Arguments) -> Result<Summary> {
    let local_root = arguments
        .local_root
        .canonicalize()
        .context("canonicalize local raw root")?;
    if !local_root.is_dir() {
        bail!("local raw root is not a directory");
    }
    let connection = Connection::open_with_flags(
        &arguments.database,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .context("open catalog replica")?;
    let state = replica_state(&connection)?;
    let parent = arguments
        .output
        .parent()
        .context("repair manifest output has no parent")?;
    std::fs::create_dir_all(parent).context("create repair manifest directory")?;
    let partial = parent.join(format!(
        ".{}.{}.partial",
        arguments
            .output
            .file_name()
            .and_then(|value| value.to_str())
            .context("repair manifest output name is invalid")?,
        std::process::id()
    ));
    let result = write_gap(&connection, &state, &local_root, &partial);
    let (counters, digest) = match result {
        Ok(value) => value,
        Err(error) => {
            let _ = std::fs::remove_file(&partial);
            return Err(error);
        }
    };
    if counters.catalog_objects != state.object_count {
        let _ = std::fs::remove_file(&partial);
        bail!("catalog replica object count changed during comparison");
    }
    std::fs::rename(&partial, &arguments.output).context("publish repair manifest")?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .context("sync repair manifest directory")?;
    Ok(Summary {
        schema: "carrack-catalog-local-gap/v1",
        catalog_id: state.catalog_id,
        generation: state.generation,
        sequence: state.sequence,
        state_root_hex: state.state_root_hex,
        catalog_objects: counters.catalog_objects,
        catalog_bytes: counters.catalog_bytes,
        verified_objects: counters.verified_objects,
        verified_bytes: counters.verified_bytes,
        missing_objects: counters.missing_objects,
        size_mismatch_objects: counters.size_mismatch_objects,
        checksum_mismatch_objects: counters.checksum_mismatch_objects,
        unverifiable_etag_objects: counters.unverifiable_etag_objects,
        repair_objects: counters.repair_objects,
        repair_bytes: counters.repair_bytes,
        repair_manifest_sha256_hex: hex::encode(digest),
    })
}

fn replica_state(connection: &Connection) -> Result<ReplicaState> {
    connection
        .query_row(
            "SELECT catalog_id, generation, sequence, state_root_hex, object_count
               FROM replica_state WHERE singleton = 1",
            [],
            |row| {
                Ok(ReplicaState {
                    catalog_id: row.get(0)?,
                    generation: unsigned(row, 1)?,
                    sequence: unsigned(row, 2)?,
                    state_root_hex: row.get(3)?,
                    object_count: unsigned(row, 4)?,
                })
            },
        )
        .context("read catalog replica state")
}

fn write_gap(
    connection: &Connection,
    state: &ReplicaState,
    local_root: &Path,
    partial: &Path,
) -> Result<(Counters, [u8; 32])> {
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(partial)
        .context("create repair manifest")?;
    let mut manifest_digest = Sha256::new();
    let mut counters = Counters {
        catalog_objects: 0,
        catalog_bytes: 0,
        verified_objects: 0,
        verified_bytes: 0,
        missing_objects: 0,
        size_mismatch_objects: 0,
        checksum_mismatch_objects: 0,
        unverifiable_etag_objects: 0,
        repair_objects: 0,
        repair_bytes: 0,
    };
    let mut statement = connection.prepare(
        "SELECT bucket, key, size, etag, last_modified, version_id
           FROM source_objects ORDER BY bucket, key",
    )?;
    let mut rows = statement.query([])?;
    while let Some(row) = rows.next()? {
        let object = CanonicalSourceObject {
            bucket: row.get(0)?,
            key: row.get(1)?,
            size: unsigned(row, 2)?,
            etag: row.get(3)?,
            last_modified: row.get(4)?,
            version_id: row.get(5)?,
        };
        counters.catalog_objects = checked_add(counters.catalog_objects, 1)?;
        counters.catalog_bytes = checked_add(counters.catalog_bytes, object.size)?;
        let path = object_path(local_root, &object.key)?;
        let reason = repair_reason(&path, &object)?;
        match reason {
            None => {
                counters.verified_objects = checked_add(counters.verified_objects, 1)?;
                counters.verified_bytes = checked_add(counters.verified_bytes, object.size)?;
            }
            Some(RepairReason::Missing) => {
                counters.missing_objects = checked_add(counters.missing_objects, 1)?;
            }
            Some(RepairReason::SizeMismatch) => {
                counters.size_mismatch_objects = checked_add(counters.size_mismatch_objects, 1)?;
            }
            Some(RepairReason::ChecksumMismatch) => {
                counters.checksum_mismatch_objects =
                    checked_add(counters.checksum_mismatch_objects, 1)?;
            }
            Some(RepairReason::UnverifiableEtag) => {
                counters.unverifiable_etag_objects =
                    checked_add(counters.unverifiable_etag_objects, 1)?;
            }
        }
        if reason.is_some() {
            counters.repair_objects = checked_add(counters.repair_objects, 1)?;
            counters.repair_bytes = checked_add(counters.repair_bytes, object.size)?;
            let mut record = serde_json::to_vec(&object)?;
            record.push(b'\n');
            output.write_all(&record)?;
            manifest_digest.update(&record);
        }
    }
    if counters.catalog_objects != state.object_count {
        bail!("catalog replica object count does not match its accepted state");
    }
    output.sync_all().context("sync repair manifest")?;
    Ok((counters, manifest_digest.finalize().into()))
}

#[derive(Clone, Copy)]
enum RepairReason {
    Missing,
    SizeMismatch,
    ChecksumMismatch,
    UnverifiableEtag,
}

fn repair_reason(path: &Path, object: &CanonicalSourceObject) -> Result<Option<RepairReason>> {
    let metadata = match path.symlink_metadata() {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Some(RepairReason::Missing));
        }
        Err(error) => return Err(error).context("inspect local raw object"),
    };
    if !metadata.file_type().is_file() || metadata.len() != object.size {
        return Ok(Some(RepairReason::SizeMismatch));
    }
    let Some(etag) = object.etag.as_deref() else {
        return Ok(Some(RepairReason::UnverifiableEtag));
    };
    if simple_md5(etag) {
        return if hex::encode(md5_file(path)?).eq_ignore_ascii_case(etag) {
            Ok(None)
        } else {
            Ok(Some(RepairReason::ChecksumMismatch))
        };
    }
    let Some((expected_digest, expected_parts)) = multipart_etag(etag) else {
        return Ok(Some(RepairReason::UnverifiableEtag));
    };
    let candidates = MULTIPART_PART_SIZES
        .into_iter()
        .filter(|part_size| object.size.div_ceil(*part_size) == expected_parts)
        .collect::<Vec<_>>();
    if candidates.is_empty() {
        return Ok(Some(RepairReason::UnverifiableEtag));
    }
    for part_size in candidates {
        if multipart_md5_file(path, part_size, expected_parts)? == expected_digest {
            return Ok(None);
        }
    }
    Ok(Some(RepairReason::ChecksumMismatch))
}

fn object_path(root: &Path, key: &str) -> Result<PathBuf> {
    let relative = Path::new(key);
    if key
        .split('/')
        .any(|segment| segment.is_empty() || matches!(segment, "." | ".."))
        || relative
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        bail!("catalog contains a key unsafe for local materialization");
    }
    Ok(root.join(relative))
}

fn simple_md5(etag: &str) -> bool {
    etag.len() == 32 && etag.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn multipart_etag(etag: &str) -> Option<([u8; 16], u64)> {
    let (digest, parts) = etag.split_once('-')?;
    if !simple_md5(digest) {
        return None;
    }
    let parts = parts.parse::<u64>().ok().filter(|parts| *parts > 1)?;
    let digest = hex::decode(digest).ok()?;
    Some((digest.try_into().ok()?, parts))
}

fn md5_file(path: &Path) -> Result<[u8; 16]> {
    let file = File::open(path).context("open local raw object")?;
    let mut reader = BufReader::with_capacity(COPY_BUFFER_BYTES, file);
    let mut digest = Md5::new();
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    loop {
        let read = reader.read(&mut buffer).context("read local raw object")?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    Ok(digest.finalize().into())
}

fn multipart_md5_file(path: &Path, part_size: u64, expected_parts: u64) -> Result<[u8; 16]> {
    let file = File::open(path).context("open multipart local raw object")?;
    let mut reader = BufReader::with_capacity(COPY_BUFFER_BYTES, file);
    let mut aggregate = Md5::new();
    let mut buffer = vec![0_u8; COPY_BUFFER_BYTES];
    let mut parts = 0_u64;
    loop {
        let mut remaining = part_size;
        let mut part = Md5::new();
        let mut part_bytes = 0_u64;
        while remaining > 0 {
            let maximum = usize::try_from(remaining.min(COPY_BUFFER_BYTES as u64))
                .context("multipart read size overflow")?;
            let read = reader
                .read(&mut buffer[..maximum])
                .context("read multipart local raw object")?;
            if read == 0 {
                break;
            }
            part.update(&buffer[..read]);
            let read = u64::try_from(read).context("multipart read counter overflow")?;
            remaining -= read;
            part_bytes = checked_add(part_bytes, read)?;
        }
        if part_bytes == 0 {
            break;
        }
        aggregate.update(part.finalize());
        parts = checked_add(parts, 1)?;
    }
    if parts != expected_parts {
        bail!("multipart object part count does not match its ETag");
    }
    Ok(aggregate.finalize().into())
}

fn checked_add(left: u64, right: u64) -> Result<u64> {
    left.checked_add(right).context("repair counter overflow")
}

fn unsigned(row: &Row<'_>, index: usize) -> rusqlite::Result<u64> {
    let value = row.get::<_, i64>(index)?;
    u64::try_from(value).map_err(|error| {
        rusqlite::Error::FromSqlConversionFailure(index, Type::Integer, Box::new(error))
    })
}

#[cfg(test)]
mod tests {
    use super::{multipart_etag, object_path, simple_md5};
    use std::path::Path;

    #[test]
    fn local_key_mapping_rejects_ambiguous_or_escaping_paths() {
        let root = Path::new("/srv/raw");
        assert_eq!(
            object_path(root, "date=2026-07-31/data.parquet").unwrap(),
            root.join("date=2026-07-31/data.parquet")
        );
        assert!(object_path(root, "../secret").is_err());
        assert!(object_path(root, "/absolute").is_err());
        assert!(object_path(root, "a/./b").is_err());
    }

    #[test]
    fn only_single_part_md5_etags_are_locally_verifiable() {
        assert!(simple_md5("d41d8cd98f00b204e9800998ecf8427e"));
        assert!(!simple_md5("d41d8cd98f00b204e9800998ecf8427e-2"));
        assert!(!simple_md5("unknown"));
        assert_eq!(
            multipart_etag("d41d8cd98f00b204e9800998ecf8427e-2")
                .unwrap()
                .1,
            2
        );
        assert!(multipart_etag("unknown-2").is_none());
        assert!(multipart_etag("d41d8cd98f00b204e9800998ecf8427e-1").is_none());
    }
}
