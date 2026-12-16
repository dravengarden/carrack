//! Secret-safe immutable indexes over retained operational evidence.

use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{BufReader, Read as _};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;
use walkdir::WalkDir;

/// Current evidence-index document schema.
pub const EVIDENCE_INDEX_SCHEMA: &str = "carrack-evidence-index/v1";
/// Canonical encoding used by [`EvidenceIndex::evidence_set_sha256`].
pub const EVIDENCE_SET_SCHEMA: &str = "carrack-evidence-set/v1";

/// One immutable, non-secret evidence file.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceEntry {
    /// UTF-8 path relative to the declared evidence root.
    pub path: String,
    /// Exact file length at index time.
    pub size: u64,
    /// Lowercase SHA-256 of the complete file.
    pub sha256: String,
}

/// Content-addressed inventory of retained operational evidence.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceIndex {
    /// Stable schema discriminator.
    pub schema: String,
    /// Canonical set-root encoding.
    pub evidence_set_schema: String,
    /// Operator-supplied observation time.
    pub observed_at: String,
    /// Immutable source revision or digest of the indexer binary.
    pub indexer_identity: String,
    /// Indexed roots, relative to the evidence root.
    pub inputs: Vec<String>,
    /// Exact file count.
    pub files: u64,
    /// Exact aggregate evidence bytes.
    pub bytes: u64,
    /// Root over sorted path, size, and file SHA-256 tuples.
    pub evidence_set_sha256: String,
    /// Sorted immutable evidence entries.
    pub entries: Vec<EvidenceEntry>,
}

/// Result of rehashing every file referenced by an evidence index.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceVerification {
    /// Stable schema discriminator.
    pub schema: String,
    /// Exact verified file count.
    pub files: u64,
    /// Exact verified aggregate bytes.
    pub bytes: u64,
    /// Rebuilt evidence-set root.
    pub evidence_set_sha256: String,
    /// Whether every retained claim matched.
    pub exact: bool,
}

/// Creates a secret-safe immutable index for explicit files or directories.
///
/// # Errors
///
/// Returns an error for paths outside `root`, symlinks, secret-bearing path
/// names, unsupported file types, duplicate files, files that change while
/// being hashed, invalid UTF-8 paths, counter overflow, or I/O failure.
pub fn create_evidence_index(
    root: &Path,
    inputs: &[PathBuf],
    observed_at: &str,
    indexer_identity: &str,
) -> Result<EvidenceIndex, EvidenceError> {
    if inputs.is_empty() {
        return Err(EvidenceError::EmptyInputs);
    }
    if observed_at.is_empty() {
        return Err(EvidenceError::EmptyField("observed_at"));
    }
    if indexer_identity.is_empty() {
        return Err(EvidenceError::EmptyField("indexer_identity"));
    }
    reject_symlink(root)?;
    let root = root.canonicalize()?;
    let mut relative_inputs = Vec::with_capacity(inputs.len());
    let mut files = BTreeSet::new();
    for input in inputs {
        reject_symlink(input)?;
        let input = input.canonicalize()?;
        let relative = relative_path(&root, &input)?;
        reject_sensitive(&relative)?;
        relative_inputs.push(path_string(&relative)?);
        let metadata = std::fs::symlink_metadata(&input)?;
        if metadata.is_file() {
            files.insert(input);
            continue;
        }
        if !metadata.is_dir() {
            return Err(EvidenceError::UnsupportedFileType(input));
        }
        for entry in WalkDir::new(&input).follow_links(false) {
            let entry = entry?;
            let path = entry.path();
            let file_type = entry.file_type();
            if file_type.is_symlink() {
                return Err(EvidenceError::Symlink(path.to_path_buf()));
            }
            if file_type.is_dir() {
                continue;
            }
            if !file_type.is_file() {
                return Err(EvidenceError::UnsupportedFileType(path.to_path_buf()));
            }
            let relative = relative_path(&root, path)?;
            reject_sensitive(&relative)?;
            files.insert(path.to_path_buf());
        }
    }
    relative_inputs.sort();
    relative_inputs.dedup();

    let mut entries = Vec::with_capacity(files.len());
    for file in files {
        let relative = relative_path(&root, &file)?;
        entries.push(hash_entry(&file, path_string(&relative)?)?);
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    let bytes = entries.iter().try_fold(0_u64, |total, entry| {
        total
            .checked_add(entry.size)
            .ok_or(EvidenceError::ByteCountOverflow)
    })?;
    let files = u64::try_from(entries.len()).map_err(|_| EvidenceError::FileCountOverflow)?;
    let evidence_set_sha256 = evidence_set_root(&entries)?;
    Ok(EvidenceIndex {
        schema: EVIDENCE_INDEX_SCHEMA.to_owned(),
        evidence_set_schema: EVIDENCE_SET_SCHEMA.to_owned(),
        observed_at: observed_at.to_owned(),
        indexer_identity: indexer_identity.to_owned(),
        inputs: relative_inputs,
        files,
        bytes,
        evidence_set_sha256,
        entries,
    })
}

/// Rehashes every indexed file and validates the complete evidence set.
///
/// # Errors
///
/// Returns an error for an invalid index, missing or changed evidence, unsafe
/// paths, secret-bearing paths, symlinks, or I/O failure.
pub fn verify_evidence_index(
    root: &Path,
    index: &EvidenceIndex,
) -> Result<EvidenceVerification, EvidenceError> {
    validate_index(index)?;
    reject_symlink(root)?;
    let root = root.canonicalize()?;
    let mut actual = Vec::with_capacity(index.entries.len());
    for expected in &index.entries {
        let relative = safe_index_path(&expected.path)?;
        reject_sensitive(&relative)?;
        let path = root.join(&relative);
        reject_symlink(&path)?;
        let entry = hash_entry(&path, expected.path.clone())?;
        if &entry != expected {
            return Err(EvidenceError::EvidenceChanged(expected.path.clone()));
        }
        actual.push(entry);
    }
    let bytes = actual.iter().try_fold(0_u64, |total, entry| {
        total
            .checked_add(entry.size)
            .ok_or(EvidenceError::ByteCountOverflow)
    })?;
    let files = u64::try_from(actual.len()).map_err(|_| EvidenceError::FileCountOverflow)?;
    let evidence_set_sha256 = evidence_set_root(&actual)?;
    if files != index.files
        || bytes != index.bytes
        || evidence_set_sha256 != index.evidence_set_sha256
    {
        return Err(EvidenceError::IndexClaimsChanged);
    }
    Ok(EvidenceVerification {
        schema: "carrack-evidence-verification/v1".to_owned(),
        files,
        bytes,
        evidence_set_sha256,
        exact: true,
    })
}

fn validate_index(index: &EvidenceIndex) -> Result<(), EvidenceError> {
    if index.schema != EVIDENCE_INDEX_SCHEMA {
        return Err(EvidenceError::UnsupportedSchema(index.schema.clone()));
    }
    if index.evidence_set_schema != EVIDENCE_SET_SCHEMA {
        return Err(EvidenceError::UnsupportedSetSchema(
            index.evidence_set_schema.clone(),
        ));
    }
    if index.observed_at.is_empty() {
        return Err(EvidenceError::EmptyField("observed_at"));
    }
    if index.indexer_identity.is_empty() {
        return Err(EvidenceError::EmptyField("indexer_identity"));
    }
    if index
        .entries
        .windows(2)
        .any(|pair| pair[0].path >= pair[1].path)
    {
        return Err(EvidenceError::EntriesNotCanonical);
    }
    if index
        .entries
        .iter()
        .any(|entry| !is_lower_hex(&entry.sha256, 64))
    {
        return Err(EvidenceError::InvalidDigest);
    }
    let files = u64::try_from(index.entries.len()).map_err(|_| EvidenceError::FileCountOverflow)?;
    let bytes = index.entries.iter().try_fold(0_u64, |total, entry| {
        total
            .checked_add(entry.size)
            .ok_or(EvidenceError::ByteCountOverflow)
    })?;
    if files != index.files || bytes != index.bytes {
        return Err(EvidenceError::IndexClaimsChanged);
    }
    if evidence_set_root(&index.entries)? != index.evidence_set_sha256 {
        return Err(EvidenceError::IndexClaimsChanged);
    }
    Ok(())
}

fn hash_entry(path: &Path, relative: String) -> Result<EvidenceEntry, EvidenceError> {
    let before = std::fs::metadata(path)?;
    if !before.is_file() {
        return Err(EvidenceError::UnsupportedFileType(path.to_path_buf()));
    }
    let before_modified = before.modified()?;
    let mut reader = BufReader::new(File::open(path)?);
    let mut digest = Sha256::new();
    let mut buffer = vec![0_u8; 1024 * 1024];
    loop {
        let read = reader.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        digest.update(&buffer[..read]);
    }
    let after = std::fs::metadata(path)?;
    if before.len() != after.len() || before_modified != after.modified()? {
        return Err(EvidenceError::ChangedDuringHash(relative));
    }
    Ok(EvidenceEntry {
        path: relative,
        size: after.len(),
        sha256: hex::encode(digest.finalize()),
    })
}

fn evidence_set_root(entries: &[EvidenceEntry]) -> Result<String, EvidenceError> {
    let mut digest = Sha256::new();
    digest.update(EVIDENCE_SET_SCHEMA.as_bytes());
    digest.update([0]);
    for entry in entries {
        let path = entry.path.as_bytes();
        let path_length = u64::try_from(path.len()).map_err(|_| EvidenceError::PathTooLong)?;
        digest.update(path_length.to_be_bytes());
        digest.update(path);
        digest.update(entry.size.to_be_bytes());
        let raw_digest = hex::decode(&entry.sha256).map_err(|_| EvidenceError::InvalidDigest)?;
        if raw_digest.len() != 32 {
            return Err(EvidenceError::InvalidDigest);
        }
        digest.update(raw_digest);
    }
    Ok(hex::encode(digest.finalize()))
}

fn relative_path(root: &Path, path: &Path) -> Result<PathBuf, EvidenceError> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| EvidenceError::OutsideRoot(path.to_path_buf()))?;
    if relative.as_os_str().is_empty() {
        return Err(EvidenceError::RootAsInput);
    }
    Ok(relative.to_path_buf())
}

fn safe_index_path(value: &str) -> Result<PathBuf, EvidenceError> {
    let path = PathBuf::from(value);
    if path.is_absolute()
        || path
            .components()
            .any(|component| !matches!(component, Component::Normal(_)))
    {
        return Err(EvidenceError::UnsafePath(value.to_owned()));
    }
    Ok(path)
}

fn path_string(path: &Path) -> Result<String, EvidenceError> {
    path.to_str()
        .map(|value| value.replace(std::path::MAIN_SEPARATOR, "/"))
        .ok_or_else(|| EvidenceError::NonUtf8Path(path.to_path_buf()))
}

fn reject_symlink(path: &Path) -> Result<(), EvidenceError> {
    let metadata = std::fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() {
        return Err(EvidenceError::Symlink(path.to_path_buf()));
    }
    Ok(())
}

fn reject_sensitive(path: &Path) -> Result<(), EvidenceError> {
    let components = path
        .components()
        .filter_map(|component| match component {
            Component::Normal(value) => value.to_str(),
            _ => None,
        })
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>();
    let file = components.last().map_or("", String::as_str);
    let sensitive_component = components
        .iter()
        .any(|component| matches!(component.as_str(), "private" | "secrets" | "credentials"));
    let sensitive_extension = Path::new(file)
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| matches!(extension, "env" | "pem" | "key"));
    let sensitive_file = sensitive_extension
        || file.contains(".tfstate")
        || file.contains(".tfplan")
        || file.contains("credential")
        || file.contains("secret")
        || file.contains("token")
        || matches!(
            file,
            "access-details.json"
                | "runtime.env"
                | "source-session.json"
                | "self-delete-session.json"
        );
    if sensitive_component || sensitive_file {
        return Err(EvidenceError::SensitivePath(path.to_path_buf()));
    }
    Ok(())
}

fn is_lower_hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Invalid or unsafe evidence inventory.
#[derive(Debug, Error)]
pub enum EvidenceError {
    /// Filesystem failure.
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// Directory traversal failure.
    #[error(transparent)]
    Walk(#[from] walkdir::Error),
    /// No evidence roots were supplied.
    #[error("at least one evidence input is required")]
    EmptyInputs,
    /// Required field is empty.
    #[error("evidence field {0} must not be empty")]
    EmptyField(&'static str),
    /// Input is not below the evidence root.
    #[error("evidence path is outside the declared root: {0}")]
    OutsideRoot(PathBuf),
    /// The root itself cannot be indexed recursively without a narrower scope.
    #[error("evidence root itself cannot be an input")]
    RootAsInput,
    /// Symlinks are never evidence.
    #[error("evidence path is a symbolic link: {0}")]
    Symlink(PathBuf),
    /// Only regular files and directories are supported.
    #[error("unsupported evidence file type: {0}")]
    UnsupportedFileType(PathBuf),
    /// Secret-bearing path was selected.
    #[error("refusing secret-bearing evidence path: {0}")]
    SensitivePath(PathBuf),
    /// Evidence path is not valid UTF-8.
    #[error("evidence path is not UTF-8: {0}")]
    NonUtf8Path(PathBuf),
    /// Indexed relative path is unsafe.
    #[error("unsafe indexed evidence path: {0}")]
    UnsafePath(String),
    /// File changed while its digest was computed.
    #[error("evidence changed while hashing: {0}")]
    ChangedDuringHash(String),
    /// Indexed file no longer matches its retained claim.
    #[error("retained evidence changed: {0}")]
    EvidenceChanged(String),
    /// Index schema is unsupported.
    #[error("unsupported evidence index schema: {0}")]
    UnsupportedSchema(String),
    /// Evidence-set root schema is unsupported.
    #[error("unsupported evidence set schema: {0}")]
    UnsupportedSetSchema(String),
    /// Entries are not strictly sorted and unique.
    #[error("evidence entries are not in canonical path order")]
    EntriesNotCanonical,
    /// Digest is not a lowercase SHA-256.
    #[error("invalid evidence SHA-256")]
    InvalidDigest,
    /// Stored totals or set root disagree with entries.
    #[error("evidence index totals or root disagree with its entries")]
    IndexClaimsChanged,
    /// Aggregate evidence bytes overflowed `u64`.
    #[error("evidence byte count overflow")]
    ByteCountOverflow,
    /// Evidence file count overflowed `u64`.
    #[error("evidence file count overflow")]
    FileCountOverflow,
    /// Relative path length overflowed `u64`.
    #[error("evidence path length overflow")]
    PathTooLong,
}

#[cfg(test)]
mod tests {
    use super::{create_evidence_index, verify_evidence_index};

    #[test]
    fn indexes_and_rehashes_non_secret_evidence() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let run = directory.path().join("runs/window/verification");
        std::fs::create_dir_all(&run).expect("create evidence directory");
        std::fs::write(run.join("completed.json"), b"{}\n").expect("write receipt");
        std::fs::write(run.join("events.jsonl"), b"{\"event\":1}\n").expect("write events");
        let index = create_evidence_index(
            directory.path(),
            &[directory.path().join("runs/window")],
            "2026-07-18T00:00:00Z",
            "revision",
        )
        .expect("create index");
        assert_eq!(index.files, 2);
        assert!(
            verify_evidence_index(directory.path(), &index)
                .expect("verify index")
                .exact
        );
    }

    #[test]
    fn rejects_secret_bearing_subtrees() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let private = directory.path().join("runs/window/private");
        std::fs::create_dir_all(&private).expect("create private directory");
        std::fs::write(private.join("worker.env"), b"SECRET=value\n").expect("write secret");
        assert!(
            create_evidence_index(
                directory.path(),
                &[directory.path().join("runs/window")],
                "2026-07-18T00:00:00Z",
                "revision",
            )
            .is_err()
        );
    }

    #[test]
    fn verification_detects_later_mutation() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let receipt = directory.path().join("completed.json");
        std::fs::write(&receipt, b"{}\n").expect("write receipt");
        let index = create_evidence_index(
            directory.path(),
            std::slice::from_ref(&receipt),
            "2026-07-18T00:00:00Z",
            "revision",
        )
        .expect("create index");
        std::fs::write(receipt, b"{\"changed\":true}\n").expect("change receipt");
        assert!(verify_evidence_index(directory.path(), &index).is_err());
    }
}
