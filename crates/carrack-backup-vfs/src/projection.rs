use crate::{
    VFS_EVIDENCE_PAGE_SCHEMA, VfsArchive, VfsError, decode_archive_root, decode_directory_manifest,
    decode_entry_page, decode_page_index, validate_archive_namespace,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

const MAXIMUM_ARTIFACTS_PER_EVIDENCE_PAGE: usize = 256;
const MAXIMUM_EVIDENCE_PAGE_BYTES: usize = 768 * 1024;
const DIRECTORY_MANIFEST_SET_DOMAIN: &[u8] = b"carrack.backup.vfs.directory-manifest-set.v1\0";
const PAGE_INDEX_SET_DOMAIN: &[u8] = b"carrack.backup.vfs.page-index-set.v1\0";
const ENTRY_PAGE_SET_DOMAIN: &[u8] = b"carrack.backup.vfs.entry-page-set.v1\0";

/// Closed portable artifact roles accepted by the D1 VFS projection.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum VfsArtifactKind {
    /// Complete namespace root.
    ArchiveRoot,
    /// One directly traversable directory manifest.
    DirectoryManifest,
    /// One bounded page-index object.
    PageIndex,
    /// One bounded directory-entry page.
    EntryPage,
}

impl VfsArtifactKind {
    /// Returns the stable storage identity for this artifact role.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ArchiveRoot => "archive_root",
            Self::DirectoryManifest => "directory_manifest",
            Self::PageIndex => "page_index",
            Self::EntryPage => "entry_page",
        }
    }
}

/// One exact canonical VFS artifact transported to the D1 projection.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VfsProjectionArtifact {
    /// Closed artifact role.
    pub kind: VfsArtifactKind,
    /// SHA-256 of `canonical_json` bytes.
    pub sha256: String,
    /// Exact canonical compact JSON, retained as a string to preserve bytes.
    pub canonical_json: String,
}

/// One bounded, canonically ordered VFS evidence page.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VfsEvidencePage {
    /// Stable evidence schema identity.
    pub schema: String,
    /// Exact namespace root shared by every evidence page.
    pub archive_root_sha256: String,
    /// Contiguous zero-based page sequence.
    pub page_sequence: u32,
    /// Canonically ordered complete artifacts carried by this page.
    pub artifacts: Vec<VfsProjectionArtifact>,
}

/// Validated canonical evidence-page bytes and digest.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsEvidencePageArtifact {
    /// Parsed evidence page.
    pub page: VfsEvidencePage,
    /// Exact canonical compact JSON bytes.
    pub body: Vec<u8>,
    /// SHA-256 of `body`.
    pub sha256: String,
}

/// Produces bounded canonical evidence pages for one fully validated archive.
///
/// # Errors
///
/// Returns an error when the archive is incomplete or one artifact cannot fit
/// in a bounded control-plane evidence page.
pub fn compile_vfs_evidence_pages(
    archive: &VfsArchive,
) -> Result<Vec<VfsEvidencePageArtifact>, VfsError> {
    validate_archive_namespace(archive)?;
    let mut artifacts = Vec::with_capacity(
        archive
            .directories
            .len()
            .saturating_add(archive.page_indexes.len())
            .saturating_add(archive.entry_pages.len())
            .saturating_add(1),
    );
    artifacts.push(projection_artifact(
        VfsArtifactKind::ArchiveRoot,
        &archive.root.sha256,
        &archive.root.body,
    )?);
    artifacts.extend(
        archive
            .directories
            .iter()
            .map(|artifact| {
                projection_artifact(
                    VfsArtifactKind::DirectoryManifest,
                    &artifact.sha256,
                    &artifact.body,
                )
            })
            .collect::<Result<Vec<_>, _>>()?,
    );
    artifacts.extend(
        archive
            .page_indexes
            .iter()
            .map(|artifact| {
                projection_artifact(VfsArtifactKind::PageIndex, &artifact.sha256, &artifact.body)
            })
            .collect::<Result<Vec<_>, _>>()?,
    );
    artifacts.extend(
        archive
            .entry_pages
            .iter()
            .map(|artifact| {
                projection_artifact(VfsArtifactKind::EntryPage, &artifact.sha256, &artifact.body)
            })
            .collect::<Result<Vec<_>, _>>()?,
    );
    artifacts.sort_by(|left, right| {
        (left.kind, left.sha256.as_str()).cmp(&(right.kind, right.sha256.as_str()))
    });

    let mut pages = Vec::new();
    let mut current = Vec::new();
    for artifact in artifacts {
        current.push(artifact);
        let candidate = VfsEvidencePage {
            schema: VFS_EVIDENCE_PAGE_SCHEMA.to_owned(),
            archive_root_sha256: archive.root.sha256.clone(),
            page_sequence: u32::try_from(pages.len())
                .map_err(|_| input("evidence page sequence exceeds u32"))?,
            artifacts: current.clone(),
        };
        let candidate_bytes = canonical_bytes(&candidate)?;
        if current.len() > MAXIMUM_ARTIFACTS_PER_EVIDENCE_PAGE
            || candidate_bytes.len() > MAXIMUM_EVIDENCE_PAGE_BYTES
        {
            let overflow = current
                .pop()
                .ok_or_else(|| input("evidence page split lost its candidate"))?;
            if current.is_empty() {
                return input_result("one VFS artifact exceeds the evidence-page bound");
            }
            pages.push(evidence_page(
                &archive.root.sha256,
                u32::try_from(pages.len())
                    .map_err(|_| input("evidence page sequence exceeds u32"))?,
                std::mem::take(&mut current),
            )?);
            current.push(overflow);
        }
    }
    if !current.is_empty() {
        pages.push(evidence_page(
            &archive.root.sha256,
            u32::try_from(pages.len()).map_err(|_| input("evidence page sequence exceeds u32"))?,
            current,
        )?);
    }
    Ok(pages)
}

/// Strictly validates one canonical VFS projection evidence page.
///
/// # Errors
///
/// Returns an error for malformed, noncanonical, oversized, duplicated,
/// reordered, digest-divergent, or role-confused artifacts.
pub fn validate_vfs_evidence_page(
    page: &VfsEvidencePage,
) -> Result<VfsEvidencePageArtifact, VfsError> {
    if page.schema != VFS_EVIDENCE_PAGE_SCHEMA
        || page.artifacts.is_empty()
        || page.artifacts.len() > MAXIMUM_ARTIFACTS_PER_EVIDENCE_PAGE
        || !valid_sha256(&page.archive_root_sha256)
        || page.artifacts.windows(2).any(|pair| {
            (pair[0].kind, pair[0].sha256.as_str()) >= (pair[1].kind, pair[1].sha256.as_str())
        })
    {
        return input_result("VFS evidence page identity or ordering is invalid");
    }
    for artifact in &page.artifacts {
        validate_projection_artifact(artifact, &page.archive_root_sha256)?;
    }
    let body = canonical_bytes(page)?;
    if body.len() > MAXIMUM_EVIDENCE_PAGE_BYTES {
        return input_result("VFS evidence page exceeds its hard byte bound");
    }
    Ok(VfsEvidencePageArtifact {
        sha256: digest_bytes(&body),
        page: page.clone(),
        body,
    })
}

/// Computes the canonical root over one complete artifact digest set.
///
/// Only the three non-root artifact kinds have set roots in the archive root.
///
/// # Errors
///
/// Returns an error for the root kind, malformed digests, or duplicates.
pub fn artifact_set_root<'a>(
    kind: VfsArtifactKind,
    digests: impl Iterator<Item = &'a str>,
) -> Result<String, VfsError> {
    let domain = match kind {
        VfsArtifactKind::DirectoryManifest => DIRECTORY_MANIFEST_SET_DOMAIN,
        VfsArtifactKind::PageIndex => PAGE_INDEX_SET_DOMAIN,
        VfsArtifactKind::EntryPage => ENTRY_PAGE_SET_DOMAIN,
        VfsArtifactKind::ArchiveRoot => {
            return input_result("archive roots do not have an artifact-set root");
        }
    };
    let mut digests = digests.collect::<Vec<_>>();
    digests.sort_unstable();
    if digests.windows(2).any(|pair| pair[0] == pair[1]) {
        return input_result("artifact set contains a duplicate digest");
    }
    ordered_digest_root(domain, digests.into_iter())
}

fn validate_projection_artifact(
    artifact: &VfsProjectionArtifact,
    archive_root_sha256: &str,
) -> Result<(), VfsError> {
    let body = artifact.canonical_json.as_bytes();
    if digest_bytes(body) != artifact.sha256 {
        return input_result("VFS projection artifact digest differs");
    }
    match artifact.kind {
        VfsArtifactKind::ArchiveRoot => {
            if artifact.sha256 != archive_root_sha256 {
                return input_result("VFS evidence carries a different archive root");
            }
            decode_archive_root(body)?;
        }
        VfsArtifactKind::DirectoryManifest => {
            decode_directory_manifest(body)?;
        }
        VfsArtifactKind::PageIndex => {
            decode_page_index(body)?;
        }
        VfsArtifactKind::EntryPage => {
            decode_entry_page(body)?;
        }
    }
    Ok(())
}

fn projection_artifact(
    kind: VfsArtifactKind,
    sha256: &str,
    body: &[u8],
) -> Result<VfsProjectionArtifact, VfsError> {
    let canonical_json = String::from_utf8(body.to_vec())
        .map_err(|error| VfsError::CanonicalEncoding(error.to_string()))?;
    let artifact = VfsProjectionArtifact {
        kind,
        sha256: sha256.to_owned(),
        canonical_json,
    };
    validate_projection_artifact(&artifact, sha256)?;
    Ok(artifact)
}

fn evidence_page(
    archive_root_sha256: &str,
    page_sequence: u32,
    artifacts: Vec<VfsProjectionArtifact>,
) -> Result<VfsEvidencePageArtifact, VfsError> {
    validate_vfs_evidence_page(&VfsEvidencePage {
        schema: VFS_EVIDENCE_PAGE_SCHEMA.to_owned(),
        archive_root_sha256: archive_root_sha256.to_owned(),
        page_sequence,
        artifacts,
    })
}

fn ordered_digest_root<'a>(
    domain: &[u8],
    digests: impl Iterator<Item = &'a str>,
) -> Result<String, VfsError> {
    let values = digests.collect::<Vec<_>>();
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(
        u64::try_from(values.len())
            .map_err(|_| input("ordered root count exceeds u64"))?
            .to_be_bytes(),
    );
    for (ordinal, digest) in values.into_iter().enumerate() {
        let decoded = hex::decode(digest).map_err(|_| input("artifact digest is invalid"))?;
        if decoded.len() != 32 {
            return input_result("artifact digest has the wrong width");
        }
        hasher.update(
            u64::try_from(ordinal)
                .map_err(|_| input("artifact ordinal exceeds u64"))?
                .to_be_bytes(),
        );
        hasher.update(decoded);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, VfsError> {
    serde_json::to_vec(value).map_err(|error| VfsError::CanonicalEncoding(error.to_string()))
}

fn digest_bytes(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn input(message: &str) -> VfsError {
    VfsError::InvalidInput(message.to_owned())
}

fn input_result<T>(message: &str) -> Result<T, VfsError> {
    Err(input(message))
}
