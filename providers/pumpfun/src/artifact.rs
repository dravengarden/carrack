//! No-overwrite filesystem primitives for finite Pump.fun artifacts.

use sha2::{Digest as _, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::Read as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use thiserror::Error;
use uuid::Uuid;

/// Invalid artifact path or failed durable filesystem operation.
#[derive(Debug, Error)]
pub enum ArtifactError {
    /// The requested operation violates the finite artifact contract.
    #[error("invalid Pump.fun artifact operation: {0}")]
    Invalid(String),
    /// An exact filesystem operation failed.
    #[error("Pump.fun artifact I/O failed for {path}: {source}")]
    Io {
        /// Path associated with the failed operation.
        path: PathBuf,
        /// Underlying filesystem error.
        #[source]
        source: std::io::Error,
    },
}

/// Validates distinct absolute final paths below existing non-symlink parents.
///
/// # Errors
///
/// Returns an error for duplicate, relative, existing, or unsafe-parent paths.
pub fn validate_new_paths(paths: &[&Path]) -> Result<(), ArtifactError> {
    for (index, path) in paths.iter().copied().enumerate() {
        if !path.is_absolute() {
            return Err(ArtifactError::Invalid(format!(
                "final path must be absolute: {}",
                path.display()
            )));
        }
        if paths[..index].contains(&path) {
            return Err(ArtifactError::Invalid(format!(
                "final paths must be distinct: {}",
                path.display()
            )));
        }
        if path.exists() {
            return Err(ArtifactError::Invalid(format!(
                "refusing to overwrite {}",
                path.display()
            )));
        }
        let parent = path.parent().ok_or_else(|| {
            ArtifactError::Invalid(format!("path has no parent: {}", path.display()))
        })?;
        let metadata = fs::symlink_metadata(parent).map_err(|source| ArtifactError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(ArtifactError::Invalid(format!(
                "parent must be an existing non-symlink directory: {}",
                parent.display()
            )));
        }
    }
    Ok(())
}

/// Validates one absolute existing non-symlink regular input file.
///
/// # Errors
///
/// Returns an error when the source identity is ambiguous or not a regular file.
pub fn validate_input_file(path: &Path) -> Result<(), ArtifactError> {
    if !path.is_absolute() {
        return Err(ArtifactError::Invalid(format!(
            "input path must be absolute: {}",
            path.display()
        )));
    }
    let metadata = fs::symlink_metadata(path).map_err(|source| ArtifactError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Err(ArtifactError::Invalid(format!(
            "input must be a non-symlink regular file: {}",
            path.display()
        )));
    }
    Ok(())
}

/// Returns a unique hidden sibling used before no-replace publication.
///
/// # Errors
///
/// Returns an error when the final file name is absent or not UTF-8.
pub fn temporary_sibling(final_path: &Path) -> Result<PathBuf, ArtifactError> {
    let name = final_path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| {
            ArtifactError::Invalid(format!(
                "output file name must be UTF-8: {}",
                final_path.display()
            ))
        })?;
    Ok(final_path.with_file_name(format!(".{name}.partial-{}", Uuid::new_v4())))
}

/// Creates one mode-0600 file and never replaces an existing path.
///
/// # Errors
///
/// Returns the exact file-creation failure.
pub fn private_new_file(path: &Path) -> Result<File, ArtifactError> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|source| ArtifactError::Io {
            path: path.to_path_buf(),
            source,
        })
}

/// Publishes a temporary sibling atomically without replacing the final path.
///
/// # Errors
///
/// Returns an error when linking, retiring the temporary name, or syncing fails.
pub fn publish_no_replace(temporary: &Path, final_path: &Path) -> Result<(), ArtifactError> {
    fs::hard_link(temporary, final_path).map_err(|source| ArtifactError::Io {
        path: final_path.to_path_buf(),
        source,
    })?;
    fs::remove_file(temporary).map_err(|source| ArtifactError::Io {
        path: temporary.to_path_buf(),
        source,
    })?;
    sync_parent(final_path)
}

/// Synchronizes the directory entry containing one durable artifact.
///
/// # Errors
///
/// Returns an error when the parent cannot be opened or synchronized.
pub fn sync_parent(path: &Path) -> Result<(), ArtifactError> {
    let parent = path
        .parent()
        .ok_or_else(|| ArtifactError::Invalid(format!("path has no parent: {}", path.display())))?;
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| ArtifactError::Io {
            path: parent.to_path_buf(),
            source,
        })
}

/// Computes a lowercase SHA-256 digest of one exact file.
///
/// # Errors
///
/// Returns an error when the file cannot be read completely.
pub fn sha256_file(path: &Path) -> Result<String, ArtifactError> {
    let mut file = File::open(path).map_err(|source| ArtifactError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; 64 * 1024].into_boxed_slice();
    loop {
        let read = file.read(&mut buffer).map_err(|source| ArtifactError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::{private_new_file, publish_no_replace, sha256_file};
    use std::fs;
    use std::io::Write as _;
    use std::os::unix::fs::PermissionsExt as _;

    #[test]
    fn publishes_private_artifact_without_replacement() {
        let directory = std::env::temp_dir().join(format!(
            "carrack-pumpfun-artifact-test-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&directory).expect("create test directory");
        let temporary = directory.join(".receipt.partial");
        let final_path = directory.join("receipt.json");
        let mut file = private_new_file(&temporary).expect("create private temporary file");
        file.write_all(b"receipt\n").expect("write temporary file");
        file.sync_all().expect("sync temporary file");
        drop(file);

        publish_no_replace(&temporary, &final_path).expect("publish artifact");
        assert!(!temporary.exists());
        assert_eq!(fs::read(&final_path).expect("read artifact"), b"receipt\n");
        assert_eq!(
            fs::metadata(&final_path)
                .expect("artifact metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            sha256_file(&final_path).expect("artifact digest"),
            "6afd9c1cbf495f9221fe5f9d03d4f0e962babd83fd293c696e69686510611a63"
        );

        let competing = directory.join(".competing.partial");
        private_new_file(&competing).expect("create competing artifact");
        assert!(publish_no_replace(&competing, &final_path).is_err());
        assert!(competing.exists());

        fs::remove_file(competing).expect("remove competing artifact");
        fs::remove_file(final_path).expect("remove published artifact");
        fs::remove_dir(directory).expect("remove test directory");
    }
}
