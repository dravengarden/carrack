//! Source-neutral contracts for data acquisition, transformation, and publication.

pub mod catalog_batch_set;
pub mod generation;

use serde::{Deserialize, Serialize};
use std::path::{Component, Path};
use thiserror::Error;

/// Stable source identity and its logical dataset namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProviderSpec {
    /// Stable lowercase source identifier.
    pub id: &'static str,
}

impl ProviderSpec {
    /// Returns this source's logical dataset root.
    #[must_use]
    pub fn vfs_root(self) -> String {
        format!("/carrack/{}", self.id)
    }

    /// Returns the logical dataset directory for one artifact layer.
    #[must_use]
    pub fn layer_root(self, layer: ArtifactLayer) -> String {
        format!("{}/{}", self.vfs_root(), layer.as_str())
    }

    /// Resolves a safe provider-relative artifact path below one layer.
    ///
    /// # Errors
    ///
    /// Returns an error for empty, absolute, parent-relative, or platform-prefixed paths.
    pub fn artifact_path(self, layer: ArtifactLayer, relative: &Path) -> Result<String, PathError> {
        validate_relative_path(relative)?;
        Ok(format!(
            "{}/{}",
            self.layer_root(layer),
            slash_path(relative)?
        ))
    }
}

/// Immutable publication layer.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactLayer {
    /// Byte-faithful or losslessly decoded upstream material with complete provenance.
    Raw,
    /// Deterministically transformed, research-ready material.
    Derived,
}

impl ArtifactLayer {
    /// Returns the stable VFS directory name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Derived => "derived",
        }
    }
}

/// Invalid provider-relative artifact path.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum PathError {
    /// A file path is required.
    #[error("artifact path must not be empty")]
    Empty,
    /// Only normalized relative components are accepted.
    #[error("artifact path must contain only normalized relative components")]
    Unsafe,
    /// VFS names must have one portable Unicode representation.
    #[error("artifact path must be valid UTF-8")]
    NonUtf8,
}

fn validate_relative_path(path: &Path) -> Result<(), PathError> {
    let mut components = path.components().peekable();
    if components.peek().is_none() {
        return Err(PathError::Empty);
    }
    if components.all(|component| matches!(component, Component::Normal(_))) {
        Ok(())
    } else {
        Err(PathError::Unsafe)
    }
}

fn slash_path(path: &Path) -> Result<String, PathError> {
    path.components()
        .map(|component| {
            component
                .as_os_str()
                .to_str()
                .map(str::to_owned)
                .ok_or(PathError::NonUtf8)
        })
        .collect::<Result<Vec<_>, _>>()
        .map(|components| components.join("/"))
}

#[cfg(test)]
mod tests {
    use super::{ArtifactLayer, PathError, ProviderSpec};
    use std::path::Path;

    const PROVIDER: ProviderSpec = ProviderSpec { id: "example" };

    #[test]
    fn builds_source_neutral_vfs_paths() {
        assert_eq!(PROVIDER.vfs_root(), "/carrack/example");
        assert_eq!(
            PROVIDER
                .artifact_path(
                    ArtifactLayer::Derived,
                    Path::new("trades/date=2026-07-15/part-000.parquet"),
                )
                .expect("valid path"),
            "/carrack/example/derived/trades/date=2026-07-15/part-000.parquet"
        );
    }

    #[test]
    fn rejects_paths_that_escape_the_provider_namespace() {
        assert_eq!(
            PROVIDER.artifact_path(ArtifactLayer::Raw, Path::new("../secret")),
            Err(PathError::Unsafe)
        );
        assert_eq!(
            PROVIDER.artifact_path(ArtifactLayer::Raw, Path::new("")),
            Err(PathError::Empty)
        );
    }
}
