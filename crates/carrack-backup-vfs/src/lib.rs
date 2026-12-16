//! Provider-neutral, content-addressed backup namespace and VFS correctness core.
//!
//! This crate knows only logical paths, opaque member identities, byte lengths,
//! and plaintext digests. It has no source-provider, cloud-driver, database,
//! async-runtime, UI, pack, or credential dependency.

#![forbid(unsafe_code)]

mod model;
mod namespace;
mod projection;
mod recovery;

pub use model::{
    VfsArchive, VfsArchiveRoot, VfsArchiveRootArtifact, VfsBuildRequest, VfsDirectoryEntry,
    VfsDirectoryManifest, VfsDirectoryManifestArtifact, VfsEntry, VfsEntryPage,
    VfsEntryPageArtifact, VfsEntryPageDescriptor, VfsError, VfsFileEntry, VfsMember, VfsPageIndex,
    VfsPageIndexArtifact, VfsPageIndexDescriptor, VfsPolicy,
};
pub use namespace::{
    build_archive_namespace, decode_archive_root, decode_directory_manifest, decode_entry_page,
    decode_page_index, validate_archive_namespace,
};
pub use projection::{
    VfsArtifactKind, VfsEvidencePage, VfsEvidencePageArtifact, VfsProjectionArtifact,
    artifact_set_root, compile_vfs_evidence_pages, validate_vfs_evidence_page,
};
pub use recovery::{
    VfsRecoveryGeneration, VfsRecoveryGenerationArtifact, compile_vfs_recovery_generation,
    decode_vfs_recovery_generation,
};

/// Stable schema for one exact provider-neutral member.
pub const VFS_MEMBER_SCHEMA: &str = "carrack-backup-vfs-member/v1";
/// Stable schema for the frozen namespace page policy.
pub const VFS_POLICY_SCHEMA: &str = "carrack-backup-vfs-policy/v1";
/// Stable schema for one bounded entry page.
pub const VFS_ENTRY_PAGE_SCHEMA: &str = "carrack-backup-vfs-entry-page/v1";
/// Stable schema for one entry-page descriptor.
pub const VFS_ENTRY_PAGE_DESCRIPTOR_SCHEMA: &str = "carrack-backup-vfs-entry-page-descriptor/v1";
/// Stable schema for one bounded page-index object.
pub const VFS_PAGE_INDEX_SCHEMA: &str = "carrack-backup-vfs-page-index/v1";
/// Stable schema for one page-index descriptor.
pub const VFS_PAGE_INDEX_DESCRIPTOR_SCHEMA: &str = "carrack-backup-vfs-page-index-descriptor/v1";
/// Stable schema for one complete directly traversable directory manifest.
pub const VFS_DIRECTORY_MANIFEST_SCHEMA: &str = "carrack-backup-vfs-directory-manifest/v1";
/// Stable schema for one complete provider-neutral archive root.
pub const VFS_ARCHIVE_ROOT_SCHEMA: &str = "carrack-backup-vfs-archive-root/v1";
/// Stable schema for one bounded D1 projection evidence page.
pub const VFS_EVIDENCE_PAGE_SCHEMA: &str = "carrack-backup-vfs-evidence-page/v1";
/// Exact writer revision pinned by every archive root.
pub const VFS_WRITER_REVISION: &str = "carrack-backup-vfs-writer/v1";
/// Stable schema for a D1-exported complete-generation namespace binding.
pub const VFS_RECOVERY_GENERATION_SCHEMA: &str = "carrack-backup-vfs-recovery-generation/v1";

/// Maximum supported portable path bytes.
pub const MAXIMUM_PATH_BYTES: usize = 4_096;
/// Maximum supported portable component bytes.
pub const MAXIMUM_NAME_BYTES: usize = 255;
/// Maximum supported directory depth, excluding the file name.
pub const MAXIMUM_DIRECTORY_DEPTH: usize = 256;
/// Maximum bounded page-index objects directly referenced by one directory.
pub const MAXIMUM_PAGE_INDEXES_PER_DIRECTORY: usize = 1_024;
