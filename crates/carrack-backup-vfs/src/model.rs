use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Namespace construction or validation failure.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum VfsError {
    /// An identity, path, member, or policy is invalid.
    #[error("invalid backup VFS input: {0}")]
    InvalidInput(String),
    /// A content-addressed namespace artifact is malformed or inconsistent.
    #[error("corrupt backup VFS artifact: {0}")]
    CorruptArtifact(String),
    /// Canonical JSON encoding failed unexpectedly.
    #[error("encode canonical backup VFS value: {0}")]
    CanonicalEncoding(String),
    /// Strict canonical JSON decoding failed.
    #[error("decode canonical backup VFS value: {0}")]
    CanonicalDecoding(String),
}

/// Exact provider-neutral logical file membership.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VfsMember {
    /// Stable schema identity.
    pub schema: String,
    /// Stable opaque member identity shared with replica locations.
    pub member_id: String,
    /// NFC-normalized portable relative path.
    pub logical_path: String,
    /// Exact plaintext length, including zero for an empty file.
    pub plaintext_bytes: u64,
    /// Lowercase SHA-256 of the exact plaintext bytes.
    pub plaintext_sha256: String,
    /// Optional separately versioned portable metadata root.
    pub metadata_root: Option<String>,
}

/// Frozen page bounds for one namespace generation.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VfsPolicy {
    /// Stable policy schema identity.
    pub schema: String,
    /// Maximum entries in one canonical directory page.
    pub maximum_entries_per_page: u32,
    /// Maximum canonical JSON bytes in one directory page.
    pub maximum_entry_page_bytes: u64,
    /// Maximum entry-page descriptors in one page-index object.
    pub maximum_pages_per_index: u32,
}

impl VfsPolicy {
    /// Returns the production version-one page bounds.
    #[must_use]
    pub fn production_v1() -> Self {
        Self {
            schema: crate::VFS_POLICY_SCHEMA.to_owned(),
            maximum_entries_per_page: 256,
            maximum_entry_page_bytes: 48 * 1024,
            maximum_pages_per_index: 128,
        }
    }
}

/// One generic namespace construction request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsBuildRequest {
    /// Stable logical archive identity.
    pub archive_id: String,
    /// Exact immutable backup-set identity represented by this generation.
    pub backup_set_id: String,
    /// Immutable archive-generation identity.
    pub generation_id: String,
    /// Exact destination-independent logical-index root represented here.
    pub logical_index_root_sha256: String,
    /// Exact source-membership root represented here.
    pub source_membership_root_sha256: String,
    /// Exact predecessor namespace-root digest when incrementally related.
    pub predecessor_root_sha256: Option<String>,
    /// Complete exact membership, in any input order.
    pub members: Vec<VfsMember>,
    /// Frozen page policy.
    pub policy: VfsPolicy,
}

/// A logical file entry in one directory page.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VfsFileEntry {
    /// Immediate NFC-normalized entry name.
    pub name: String,
    /// Stable opaque member identity.
    pub member_id: String,
    /// Exact plaintext length.
    pub plaintext_bytes: u64,
    /// Lowercase SHA-256 of exact plaintext bytes.
    pub plaintext_sha256: String,
    /// Optional portable metadata root.
    pub metadata_root: Option<String>,
}

/// A child-directory entry in one directory page.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VfsDirectoryEntry {
    /// Immediate NFC-normalized entry name.
    pub name: String,
    /// Stable directory identity, independent of a generation.
    pub directory_id: String,
    /// Exact content digest of the child directory manifest.
    pub manifest_sha256: String,
    /// Complete files reachable below the child.
    pub recursive_file_count: u64,
    /// Complete directories below the child, including that child.
    pub recursive_directory_count: u64,
    /// Complete plaintext bytes reachable below the child.
    pub recursive_logical_bytes: u64,
}

/// One canonical directory entry.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum VfsEntry {
    /// Exact logical file membership.
    File(VfsFileEntry),
    /// Authenticated child-directory edge.
    Directory(VfsDirectoryEntry),
}

impl VfsEntry {
    /// Returns the immediate canonical name.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::File(entry) => &entry.name,
            Self::Directory(entry) => &entry.name,
        }
    }
}

/// Bounded canonical entries for one directory revision.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VfsEntryPage {
    /// Stable page schema identity.
    pub schema: String,
    /// Stable owning directory identity.
    pub directory_id: String,
    /// Contiguous zero-based page sequence.
    pub sequence: u32,
    /// Strictly name-ordered entries.
    pub entries: Vec<VfsEntry>,
}

/// Root-level evidence for one entry page.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VfsEntryPageDescriptor {
    /// Stable descriptor schema identity.
    pub schema: String,
    /// Contiguous zero-based page sequence.
    pub sequence: u32,
    /// SHA-256 of exact canonical page bytes.
    pub page_sha256: String,
    /// Exact canonical page bytes.
    pub page_bytes: u64,
    /// Exact entry count.
    pub entry_count: u64,
    /// Immediate file count in this page.
    pub file_count: u64,
    /// Immediate child-directory count in this page.
    pub directory_count: u64,
    /// Immediate file plaintext bytes in this page.
    pub immediate_logical_bytes: u64,
    /// First canonical entry name.
    pub first_name: String,
    /// Last canonical entry name.
    pub last_name: String,
}

/// Parsed entry page plus its exact content identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsEntryPageArtifact {
    /// Parsed page.
    pub page: VfsEntryPage,
    /// Canonical compact JSON bytes.
    pub body: Vec<u8>,
    /// SHA-256 of `body`.
    pub sha256: String,
}

/// Bounded ordered entry-page descriptors.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VfsPageIndex {
    /// Stable page-index schema identity.
    pub schema: String,
    /// Stable owning directory identity.
    pub directory_id: String,
    /// Contiguous zero-based page-index sequence.
    pub sequence: u32,
    /// Strictly ordered entry-page descriptors.
    pub pages: Vec<VfsEntryPageDescriptor>,
}

/// Directory-manifest evidence for one page-index object.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VfsPageIndexDescriptor {
    /// Stable descriptor schema identity.
    pub schema: String,
    /// Contiguous zero-based page-index sequence.
    pub sequence: u32,
    /// SHA-256 of exact canonical page-index bytes.
    pub index_sha256: String,
    /// Exact canonical page-index bytes.
    pub index_bytes: u64,
    /// Referenced entry-page count.
    pub page_count: u64,
    /// Exact entry count covered by this index.
    pub entry_count: u64,
    /// Immediate file count covered by this index.
    pub file_count: u64,
    /// Immediate child-directory count covered by this index.
    pub directory_count: u64,
    /// Immediate file plaintext bytes covered by this index.
    pub immediate_logical_bytes: u64,
    /// First canonical entry name.
    pub first_name: String,
    /// Last canonical entry name.
    pub last_name: String,
}

/// Parsed page index plus its exact content identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsPageIndexArtifact {
    /// Parsed page index.
    pub index: VfsPageIndex,
    /// Canonical compact JSON bytes.
    pub body: Vec<u8>,
    /// SHA-256 of `body`.
    pub sha256: String,
}

/// Complete directly traversable manifest for one directory.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VfsDirectoryManifest {
    /// Stable manifest schema identity.
    pub schema: String,
    /// Stable logical archive identity.
    pub archive_id: String,
    /// Exact immutable backup-set identity represented by this generation.
    pub backup_set_id: String,
    /// Immutable generation identity.
    pub generation_id: String,
    /// Stable directory identity.
    pub directory_id: String,
    /// NFC-normalized relative path, empty only for the root.
    pub logical_path: String,
    /// Root over ordered page-index descriptor identities.
    pub page_index_root: String,
    /// Immediate entry count.
    pub entry_count: u64,
    /// Immediate file count.
    pub immediate_file_count: u64,
    /// Immediate child-directory count.
    pub immediate_directory_count: u64,
    /// Complete recursive file count.
    pub recursive_file_count: u64,
    /// Complete recursive directory count, excluding this directory.
    pub recursive_directory_count: u64,
    /// Complete recursive plaintext bytes.
    pub recursive_logical_bytes: u64,
    /// Exact entry-page count.
    pub entry_page_count: u64,
    /// Ordered bounded page-index descriptors.
    pub page_indexes: Vec<VfsPageIndexDescriptor>,
}

/// Parsed directory manifest plus its exact content identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsDirectoryManifestArtifact {
    /// Parsed directory manifest.
    pub manifest: VfsDirectoryManifest,
    /// Canonical compact JSON bytes.
    pub body: Vec<u8>,
    /// SHA-256 of `body`.
    pub sha256: String,
}

/// Complete provider-neutral archive namespace root.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VfsArchiveRoot {
    /// Stable root schema identity.
    pub schema: String,
    /// Stable logical archive identity.
    pub archive_id: String,
    /// Exact immutable backup-set identity represented by this generation.
    pub backup_set_id: String,
    /// Immutable generation identity.
    pub generation_id: String,
    /// Exact destination-independent logical-index root represented here.
    pub logical_index_root_sha256: String,
    /// Exact source-membership root represented here.
    pub source_membership_root_sha256: String,
    /// Exact predecessor root when declared.
    pub predecessor_root_sha256: Option<String>,
    /// Digest of the frozen VFS policy.
    pub policy_digest: String,
    /// Complete frozen VFS policy.
    pub policy: VfsPolicy,
    /// Exact writer revision.
    pub writer_revision: String,
    /// Stable root-directory identity.
    pub root_directory_id: String,
    /// Content digest of the complete root-directory manifest.
    pub root_directory_manifest_sha256: String,
    /// Root over the exact directory-manifest artifact set.
    pub directory_manifest_set_root: String,
    /// Root over the exact page-index artifact set.
    pub page_index_set_root: String,
    /// Root over the exact directory-entry page artifact set.
    pub entry_page_set_root: String,
    /// Complete directory count, including the root.
    pub directory_count: u64,
    /// Complete page-index artifact count.
    pub page_index_count: u64,
    /// Complete directory-entry page artifact count.
    pub entry_page_count: u64,
    /// Complete logical file count.
    pub file_count: u64,
    /// Complete plaintext byte count.
    pub total_logical_bytes: u64,
}

/// Parsed archive root plus its exact content identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsArchiveRootArtifact {
    /// Parsed archive root.
    pub root: VfsArchiveRoot,
    /// Canonical compact JSON bytes.
    pub body: Vec<u8>,
    /// SHA-256 of `body`.
    pub sha256: String,
}

/// Complete in-memory portable namespace and every reachable artifact.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsArchive {
    /// Content-addressed archive root.
    pub root: VfsArchiveRootArtifact,
    /// Every directory manifest, including the root.
    pub directories: Vec<VfsDirectoryManifestArtifact>,
    /// Every bounded page-index artifact.
    pub page_indexes: Vec<VfsPageIndexArtifact>,
    /// Every bounded directory-entry page artifact.
    pub entry_pages: Vec<VfsEntryPageArtifact>,
}
