use crate::{
    MAXIMUM_DIRECTORY_DEPTH, MAXIMUM_NAME_BYTES, MAXIMUM_PAGE_INDEXES_PER_DIRECTORY,
    MAXIMUM_PATH_BYTES, VFS_ARCHIVE_ROOT_SCHEMA, VFS_DIRECTORY_MANIFEST_SCHEMA,
    VFS_ENTRY_PAGE_DESCRIPTOR_SCHEMA, VFS_ENTRY_PAGE_SCHEMA, VFS_MEMBER_SCHEMA,
    VFS_PAGE_INDEX_DESCRIPTOR_SCHEMA, VFS_PAGE_INDEX_SCHEMA, VFS_POLICY_SCHEMA,
    VFS_WRITER_REVISION, VfsArchive, VfsArchiveRoot, VfsArchiveRootArtifact, VfsArtifactKind,
    VfsBuildRequest, VfsDirectoryEntry, VfsDirectoryManifest, VfsDirectoryManifestArtifact,
    VfsEntry, VfsEntryPage, VfsEntryPageArtifact, VfsEntryPageDescriptor, VfsError, VfsFileEntry,
    VfsMember, VfsPageIndex, VfsPageIndexArtifact, VfsPageIndexDescriptor, VfsPolicy,
};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest as _, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use unicode_normalization::UnicodeNormalization as _;

const PAGE_INDEX_ROOT_DOMAIN: &[u8] = b"carrack.backup.vfs.page-index-root.v1\0";
const DIRECTORY_ID_DOMAIN: &[u8] = b"carrack.backup.vfs.directory-id.v1\0";
const MAXIMUM_PAGE_INDEX_BYTES: usize = 128 * 1024;
const MAXIMUM_DIRECTORY_MANIFEST_BYTES: usize = 512 * 1024;
const MAXIMUM_ARCHIVE_ROOT_BYTES: usize = 64 * 1024;

#[derive(Default)]
struct BuildDirectory {
    files: BTreeMap<String, VfsMember>,
    directories: BTreeMap<String, BuildDirectory>,
}

#[derive(Default)]
struct BuildArtifacts {
    directories: Vec<VfsDirectoryManifestArtifact>,
    page_indexes: Vec<VfsPageIndexArtifact>,
    entry_pages: Vec<VfsEntryPageArtifact>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TreeTotals {
    files: u64,
    directories: u64,
    logical_bytes: u64,
}

/// Builds one deterministic, complete provider-neutral archive namespace.
///
/// Input order is irrelevant. The function rejects duplicate or prefix-
/// conflicting paths before producing any authority.
///
/// # Errors
///
/// Returns an error for invalid identities, paths, digests, policy bounds,
/// duplicate membership, arithmetic overflow, or oversized canonical pages.
pub fn build_archive_namespace(request: &VfsBuildRequest) -> Result<VfsArchive, VfsError> {
    validate_request(request)?;
    let mut root = BuildDirectory::default();
    let mut member_ids = BTreeSet::new();
    for member in &request.members {
        validate_member(member)?;
        if !member_ids.insert(member.member_id.clone()) {
            return invalid("duplicate member identity");
        }
        let components = member.logical_path.split('/').collect::<Vec<_>>();
        insert_member(&mut root, &components, member.clone())?;
    }

    let mut artifacts = BuildArtifacts::default();
    let root_directory = build_directory(request, "", &root, &mut artifacts)?;
    let policy_digest = digest_value(&request.policy)?;
    let directory_manifest_set_root = crate::artifact_set_root(
        VfsArtifactKind::DirectoryManifest,
        artifacts
            .directories
            .iter()
            .map(|artifact| artifact.sha256.as_str())
            .chain(std::iter::once(root_directory.sha256.as_str())),
    )?;
    let page_index_set_root = crate::artifact_set_root(
        VfsArtifactKind::PageIndex,
        artifacts
            .page_indexes
            .iter()
            .map(|artifact| artifact.sha256.as_str()),
    )?;
    let entry_page_set_root = crate::artifact_set_root(
        VfsArtifactKind::EntryPage,
        artifacts
            .entry_pages
            .iter()
            .map(|artifact| artifact.sha256.as_str()),
    )?;
    let archive_root = VfsArchiveRoot {
        schema: VFS_ARCHIVE_ROOT_SCHEMA.to_owned(),
        archive_id: request.archive_id.clone(),
        backup_set_id: request.backup_set_id.clone(),
        generation_id: request.generation_id.clone(),
        logical_index_root_sha256: request.logical_index_root_sha256.clone(),
        source_membership_root_sha256: request.source_membership_root_sha256.clone(),
        predecessor_root_sha256: request.predecessor_root_sha256.clone(),
        policy_digest,
        policy: request.policy.clone(),
        writer_revision: VFS_WRITER_REVISION.to_owned(),
        root_directory_id: root_directory.manifest.directory_id.clone(),
        root_directory_manifest_sha256: root_directory.sha256.clone(),
        directory_manifest_set_root,
        page_index_set_root,
        entry_page_set_root,
        directory_count: root_directory
            .manifest
            .recursive_directory_count
            .checked_add(1)
            .ok_or_else(|| input("directory count overflow"))?,
        page_index_count: u64::try_from(artifacts.page_indexes.len())
            .map_err(|_| input("page-index count exceeds u64"))?,
        entry_page_count: u64::try_from(artifacts.entry_pages.len())
            .map_err(|_| input("entry-page count exceeds u64"))?,
        file_count: root_directory.manifest.recursive_file_count,
        total_logical_bytes: root_directory.manifest.recursive_logical_bytes,
    };
    let root_artifact = archive_root_artifact(archive_root)?;
    artifacts.directories.push(root_directory);
    let archive = VfsArchive {
        root: root_artifact,
        directories: artifacts.directories,
        page_indexes: artifacts.page_indexes,
        entry_pages: artifacts.entry_pages,
    };
    validate_archive_namespace(&archive)?;
    Ok(archive)
}

fn validate_request(request: &VfsBuildRequest) -> Result<(), VfsError> {
    validate_token("archive identity", &request.archive_id)?;
    validate_token("backup-set identity", &request.backup_set_id)?;
    validate_token("generation identity", &request.generation_id)?;
    if !valid_sha256(&request.logical_index_root_sha256)
        || !valid_sha256(&request.source_membership_root_sha256)
    {
        return invalid("logical-index or source-membership root is invalid");
    }
    if request
        .predecessor_root_sha256
        .as_deref()
        .is_some_and(|value| !valid_sha256(value))
    {
        return invalid("predecessor root is not lowercase SHA-256");
    }
    validate_policy(&request.policy)
}

fn validate_policy(policy: &VfsPolicy) -> Result<(), VfsError> {
    if policy.schema != VFS_POLICY_SCHEMA
        || !(1..=4_096).contains(&policy.maximum_entries_per_page)
        || !(1_024..=u64::try_from(MAXIMUM_PAGE_INDEX_BYTES).unwrap_or(u64::MAX))
            .contains(&policy.maximum_entry_page_bytes)
        || !(1..=1_024).contains(&policy.maximum_pages_per_index)
    {
        return invalid("VFS page policy is unsupported or unbounded");
    }
    Ok(())
}

fn validate_member(member: &VfsMember) -> Result<(), VfsError> {
    if member.schema != VFS_MEMBER_SCHEMA {
        return invalid("member schema is unsupported");
    }
    validate_token("member identity", &member.member_id)?;
    validate_relative_path(&member.logical_path, false)?;
    if !valid_sha256(&member.plaintext_sha256)
        || member
            .metadata_root
            .as_deref()
            .is_some_and(|value| !valid_sha256(value))
    {
        return invalid("member digest is invalid");
    }
    Ok(())
}

fn insert_member(
    directory: &mut BuildDirectory,
    components: &[&str],
    member: VfsMember,
) -> Result<(), VfsError> {
    let Some((name, remainder)) = components.split_first() else {
        return invalid("member path is empty");
    };
    if remainder.is_empty() {
        if directory.directories.contains_key(*name)
            || directory.files.insert((*name).to_owned(), member).is_some()
        {
            return invalid("duplicate or file-directory conflicting path");
        }
        return Ok(());
    }
    if directory.files.contains_key(*name) {
        return invalid("file path is a prefix of another member");
    }
    insert_member(
        directory.directories.entry((*name).to_owned()).or_default(),
        remainder,
        member,
    )
}

fn build_directory(
    request: &VfsBuildRequest,
    logical_path: &str,
    directory: &BuildDirectory,
    artifacts: &mut BuildArtifacts,
) -> Result<VfsDirectoryManifestArtifact, VfsError> {
    let directory_id = directory_id(&request.archive_id, logical_path);
    let mut entries = BTreeMap::new();
    for (name, child) in &directory.directories {
        let child_path = join_path(logical_path, name);
        let child_artifact = build_directory(request, &child_path, child, artifacts)?;
        let child_directories = child_artifact
            .manifest
            .recursive_directory_count
            .checked_add(1)
            .ok_or_else(|| input("recursive directory count overflow"))?;
        let entry = VfsEntry::Directory(VfsDirectoryEntry {
            name: name.clone(),
            directory_id: child_artifact.manifest.directory_id.clone(),
            manifest_sha256: child_artifact.sha256.clone(),
            recursive_file_count: child_artifact.manifest.recursive_file_count,
            recursive_directory_count: child_directories,
            recursive_logical_bytes: child_artifact.manifest.recursive_logical_bytes,
        });
        if entries.insert(name.clone(), entry).is_some() {
            return invalid("duplicate directory entry name");
        }
        artifacts.directories.push(child_artifact);
    }
    for (name, member) in &directory.files {
        let entry = VfsEntry::File(VfsFileEntry {
            name: name.clone(),
            member_id: member.member_id.clone(),
            plaintext_bytes: member.plaintext_bytes,
            plaintext_sha256: member.plaintext_sha256.clone(),
            metadata_root: member.metadata_root.clone(),
        });
        if entries.insert(name.clone(), entry).is_some() {
            return invalid("file and directory entry names conflict");
        }
    }
    let entries = entries.into_values().collect::<Vec<_>>();
    let pages = build_entry_pages(&directory_id, &entries, &request.policy)?;
    let page_descriptors = pages
        .iter()
        .map(entry_page_descriptor)
        .collect::<Result<Vec<_>, _>>()?;
    let (page_indexes, page_index_descriptors) = build_page_indexes(
        &directory_id,
        &page_descriptors,
        request.policy.maximum_pages_per_index,
    )?;
    let immediate = entry_totals(entries.iter())?;
    let recursive = recursive_totals(entries.iter())?;
    let page_index_root = ordered_digest_root(
        PAGE_INDEX_ROOT_DOMAIN,
        page_index_descriptors
            .iter()
            .map(|descriptor| descriptor.index_sha256.as_str()),
    )?;
    let manifest = VfsDirectoryManifest {
        schema: VFS_DIRECTORY_MANIFEST_SCHEMA.to_owned(),
        archive_id: request.archive_id.clone(),
        backup_set_id: request.backup_set_id.clone(),
        generation_id: request.generation_id.clone(),
        directory_id,
        logical_path: logical_path.to_owned(),
        page_index_root,
        entry_count: u64::try_from(entries.len())
            .map_err(|_| input("directory entry count exceeds u64"))?,
        immediate_file_count: immediate.files,
        immediate_directory_count: immediate.directories,
        recursive_file_count: recursive.files,
        recursive_directory_count: recursive.directories,
        recursive_logical_bytes: recursive.logical_bytes,
        entry_page_count: u64::try_from(pages.len())
            .map_err(|_| input("entry page count exceeds u64"))?,
        page_indexes: page_index_descriptors,
    };
    let artifact = directory_manifest_artifact(manifest)?;
    artifacts.entry_pages.extend(pages);
    artifacts.page_indexes.extend(page_indexes);
    Ok(artifact)
}

fn build_entry_pages(
    directory_id: &str,
    entries: &[VfsEntry],
    policy: &VfsPolicy,
) -> Result<Vec<VfsEntryPageArtifact>, VfsError> {
    let maximum_entries = usize::try_from(policy.maximum_entries_per_page)
        .map_err(|_| input("entry page count exceeds platform"))?;
    let maximum_bytes = usize::try_from(policy.maximum_entry_page_bytes)
        .map_err(|_| input("entry page bytes exceed platform"))?;
    let mut pages = Vec::new();
    let mut current = Vec::new();
    for entry in entries {
        current.push(entry.clone());
        let sequence =
            u32::try_from(pages.len()).map_err(|_| input("entry page sequence exceeds u32"))?;
        let candidate = VfsEntryPage {
            schema: VFS_ENTRY_PAGE_SCHEMA.to_owned(),
            directory_id: directory_id.to_owned(),
            sequence,
            entries: current.clone(),
        };
        let candidate_bytes = canonical_bytes(&candidate)?;
        if current.len() > maximum_entries || candidate_bytes.len() > maximum_bytes {
            let overflow = current
                .pop()
                .ok_or_else(|| input("entry page split lost candidate"))?;
            if current.is_empty() {
                return invalid("one directory entry exceeds the page byte bound");
            }
            pages.push(entry_page_artifact(VfsEntryPage {
                entries: std::mem::take(&mut current),
                ..candidate
            })?);
            current.push(overflow);
            let next = VfsEntryPage {
                schema: VFS_ENTRY_PAGE_SCHEMA.to_owned(),
                directory_id: directory_id.to_owned(),
                sequence: u32::try_from(pages.len())
                    .map_err(|_| input("entry page sequence exceeds u32"))?,
                entries: current.clone(),
            };
            if canonical_bytes(&next)?.len() > maximum_bytes {
                return invalid("one directory entry exceeds the page byte bound");
            }
        }
    }
    if !current.is_empty() {
        pages.push(entry_page_artifact(VfsEntryPage {
            schema: VFS_ENTRY_PAGE_SCHEMA.to_owned(),
            directory_id: directory_id.to_owned(),
            sequence: u32::try_from(pages.len())
                .map_err(|_| input("entry page sequence exceeds u32"))?,
            entries: current,
        })?);
    }
    Ok(pages)
}

fn build_page_indexes(
    directory_id: &str,
    pages: &[VfsEntryPageDescriptor],
    maximum_pages: u32,
) -> Result<(Vec<VfsPageIndexArtifact>, Vec<VfsPageIndexDescriptor>), VfsError> {
    let maximum_pages =
        usize::try_from(maximum_pages).map_err(|_| input("page-index bound exceeds platform"))?;
    let mut artifacts = Vec::new();
    let mut descriptors = Vec::new();
    for chunk in pages.chunks(maximum_pages) {
        let index = VfsPageIndex {
            schema: VFS_PAGE_INDEX_SCHEMA.to_owned(),
            directory_id: directory_id.to_owned(),
            sequence: u32::try_from(artifacts.len())
                .map_err(|_| input("page-index sequence exceeds u32"))?,
            pages: chunk.to_vec(),
        };
        let artifact = page_index_artifact(index)?;
        if artifact.body.len() > MAXIMUM_PAGE_INDEX_BYTES {
            return invalid("page-index object exceeds its hard byte bound");
        }
        descriptors.push(page_index_descriptor(&artifact)?);
        artifacts.push(artifact);
    }
    if descriptors.len() > MAXIMUM_PAGE_INDEXES_PER_DIRECTORY {
        return invalid("directory exceeds its bounded page-index fanout");
    }
    Ok((artifacts, descriptors))
}

fn entry_page_descriptor(
    artifact: &VfsEntryPageArtifact,
) -> Result<VfsEntryPageDescriptor, VfsError> {
    let totals = entry_totals(artifact.page.entries.iter())?;
    let first_name = artifact
        .page
        .entries
        .first()
        .ok_or_else(|| corrupt("entry page is empty"))?
        .name()
        .to_owned();
    let last_name = artifact
        .page
        .entries
        .last()
        .ok_or_else(|| corrupt("entry page is empty"))?
        .name()
        .to_owned();
    Ok(VfsEntryPageDescriptor {
        schema: VFS_ENTRY_PAGE_DESCRIPTOR_SCHEMA.to_owned(),
        sequence: artifact.page.sequence,
        page_sha256: artifact.sha256.clone(),
        page_bytes: u64::try_from(artifact.body.len())
            .map_err(|_| input("entry page bytes exceed u64"))?,
        entry_count: u64::try_from(artifact.page.entries.len())
            .map_err(|_| input("entry page count exceeds u64"))?,
        file_count: totals.files,
        directory_count: totals.directories,
        immediate_logical_bytes: totals.logical_bytes,
        first_name,
        last_name,
    })
}

fn page_index_descriptor(
    artifact: &VfsPageIndexArtifact,
) -> Result<VfsPageIndexDescriptor, VfsError> {
    let totals = page_descriptor_totals(artifact.index.pages.iter())?;
    let first_name = artifact
        .index
        .pages
        .first()
        .ok_or_else(|| corrupt("page index is empty"))?
        .first_name
        .clone();
    let last_name = artifact
        .index
        .pages
        .last()
        .ok_or_else(|| corrupt("page index is empty"))?
        .last_name
        .clone();
    Ok(VfsPageIndexDescriptor {
        schema: VFS_PAGE_INDEX_DESCRIPTOR_SCHEMA.to_owned(),
        sequence: artifact.index.sequence,
        index_sha256: artifact.sha256.clone(),
        index_bytes: u64::try_from(artifact.body.len())
            .map_err(|_| input("page-index bytes exceed u64"))?,
        page_count: u64::try_from(artifact.index.pages.len())
            .map_err(|_| input("page-index count exceeds u64"))?,
        entry_count: totals.0,
        file_count: totals.1.files,
        directory_count: totals.1.directories,
        immediate_logical_bytes: totals.1.logical_bytes,
        first_name,
        last_name,
    })
}

fn entry_totals<'a>(
    mut entries: impl Iterator<Item = &'a VfsEntry>,
) -> Result<TreeTotals, VfsError> {
    entries.try_fold(TreeTotals::default(), |mut totals, entry| {
        match entry {
            VfsEntry::File(file) => {
                totals.files = checked_add(totals.files, 1, "file count")?;
                totals.logical_bytes =
                    checked_add(totals.logical_bytes, file.plaintext_bytes, "logical bytes")?;
            }
            VfsEntry::Directory(_) => {
                totals.directories = checked_add(totals.directories, 1, "directory count")?;
            }
        }
        Ok(totals)
    })
}

fn recursive_totals<'a>(
    mut entries: impl Iterator<Item = &'a VfsEntry>,
) -> Result<TreeTotals, VfsError> {
    entries.try_fold(TreeTotals::default(), |mut totals, entry| {
        match entry {
            VfsEntry::File(file) => {
                totals.files = checked_add(totals.files, 1, "recursive file count")?;
                totals.logical_bytes = checked_add(
                    totals.logical_bytes,
                    file.plaintext_bytes,
                    "recursive logical bytes",
                )?;
            }
            VfsEntry::Directory(child) => {
                totals.files = checked_add(
                    totals.files,
                    child.recursive_file_count,
                    "recursive file count",
                )?;
                totals.directories = checked_add(
                    totals.directories,
                    child.recursive_directory_count,
                    "recursive directory count",
                )?;
                totals.logical_bytes = checked_add(
                    totals.logical_bytes,
                    child.recursive_logical_bytes,
                    "recursive logical bytes",
                )?;
            }
        }
        Ok(totals)
    })
}

fn page_descriptor_totals<'a>(
    mut pages: impl Iterator<Item = &'a VfsEntryPageDescriptor>,
) -> Result<(u64, TreeTotals), VfsError> {
    pages.try_fold(
        (0_u64, TreeTotals::default()),
        |(mut entries, mut totals), page| {
            entries = checked_add(entries, page.entry_count, "page entry count")?;
            totals.files = checked_add(totals.files, page.file_count, "page file count")?;
            totals.directories = checked_add(
                totals.directories,
                page.directory_count,
                "page directory count",
            )?;
            totals.logical_bytes = checked_add(
                totals.logical_bytes,
                page.immediate_logical_bytes,
                "page logical bytes",
            )?;
            Ok((entries, totals))
        },
    )
}

/// Verifies canonical bytes, complete reachability, ordering, and exact totals.
///
/// # Errors
///
/// Returns an error for any missing, duplicate, unreachable, malformed,
/// reordered, truncated, or digest-divergent artifact.
pub fn validate_archive_namespace(archive: &VfsArchive) -> Result<(), VfsError> {
    let decoded_root = decode_archive_root(&archive.root.body)?;
    if decoded_root != archive.root {
        return corrupt_result("archive root artifact disagrees with canonical bytes");
    }
    let root = &archive.root.root;
    if root.schema != VFS_ARCHIVE_ROOT_SCHEMA
        || root.writer_revision != VFS_WRITER_REVISION
        || root.policy_digest != digest_value(&root.policy)?
        || !valid_sha256(&root.logical_index_root_sha256)
        || !valid_sha256(&root.source_membership_root_sha256)
        || root
            .predecessor_root_sha256
            .as_deref()
            .is_some_and(|value| !valid_sha256(value))
    {
        return corrupt_result("archive root identity or policy is invalid");
    }
    validate_token("archive identity", &root.archive_id).map_err(as_corrupt)?;
    validate_token("backup-set identity", &root.backup_set_id).map_err(as_corrupt)?;
    validate_token("generation identity", &root.generation_id).map_err(as_corrupt)?;
    validate_policy(&root.policy).map_err(as_corrupt)?;
    if !valid_sha256(&root.root_directory_manifest_sha256)
        || root.directory_manifest_set_root
            != crate::artifact_set_root(
                VfsArtifactKind::DirectoryManifest,
                archive
                    .directories
                    .iter()
                    .map(|artifact| artifact.sha256.as_str()),
            )?
        || root.page_index_set_root
            != crate::artifact_set_root(
                VfsArtifactKind::PageIndex,
                archive
                    .page_indexes
                    .iter()
                    .map(|artifact| artifact.sha256.as_str()),
            )?
        || root.entry_page_set_root
            != crate::artifact_set_root(
                VfsArtifactKind::EntryPage,
                archive
                    .entry_pages
                    .iter()
                    .map(|artifact| artifact.sha256.as_str()),
            )?
        || root.root_directory_id != directory_id(&root.archive_id, "")
    {
        return corrupt_result("archive root directory binding is invalid");
    }

    let directories = unique_artifacts(
        &archive.directories,
        |artifact| artifact.sha256.as_str(),
        "directory manifest",
    )?;
    let page_indexes = unique_artifacts(
        &archive.page_indexes,
        |artifact| artifact.sha256.as_str(),
        "page index",
    )?;
    let entry_pages = unique_artifacts(
        &archive.entry_pages,
        |artifact| artifact.sha256.as_str(),
        "entry page",
    )?;
    let mut context = ValidationContext {
        root,
        directories,
        page_indexes,
        entry_pages,
        visited_directories: BTreeSet::new(),
        visited_page_indexes: BTreeSet::new(),
        visited_entry_pages: BTreeSet::new(),
        member_ids: BTreeSet::new(),
    };
    let totals = validate_directory(&root.root_directory_manifest_sha256, "", &mut context)?;
    if totals.files != root.file_count
        || totals.directories.checked_add(1) != Some(root.directory_count)
        || u64::try_from(archive.page_indexes.len()).ok() != Some(root.page_index_count)
        || u64::try_from(archive.entry_pages.len()).ok() != Some(root.entry_page_count)
        || totals.logical_bytes != root.total_logical_bytes
        || context.visited_directories.len() != archive.directories.len()
        || context.visited_page_indexes.len() != archive.page_indexes.len()
        || context.visited_entry_pages.len() != archive.entry_pages.len()
    {
        return corrupt_result("archive namespace totals or reachability are incomplete");
    }
    Ok(())
}

struct ValidationContext<'a> {
    root: &'a VfsArchiveRoot,
    directories: BTreeMap<&'a str, &'a VfsDirectoryManifestArtifact>,
    page_indexes: BTreeMap<&'a str, &'a VfsPageIndexArtifact>,
    entry_pages: BTreeMap<&'a str, &'a VfsEntryPageArtifact>,
    visited_directories: BTreeSet<String>,
    visited_page_indexes: BTreeSet<String>,
    visited_entry_pages: BTreeSet<String>,
    member_ids: BTreeSet<String>,
}

#[expect(
    clippy::too_many_lines,
    reason = "recursive namespace validation keeps the full parent-child proof in one pass"
)]
fn validate_directory(
    manifest_sha256: &str,
    expected_path: &str,
    context: &mut ValidationContext<'_>,
) -> Result<TreeTotals, VfsError> {
    if !context
        .visited_directories
        .insert(manifest_sha256.to_owned())
    {
        return corrupt_result("directory is reachable more than once or cyclic");
    }
    let artifact = *context
        .directories
        .get(manifest_sha256)
        .ok_or_else(|| corrupt("referenced directory manifest is missing"))?;
    if decode_directory_manifest(&artifact.body)? != *artifact {
        return corrupt_result("directory manifest canonical artifact drifted");
    }
    let manifest = &artifact.manifest;
    if manifest.schema != VFS_DIRECTORY_MANIFEST_SCHEMA
        || manifest.archive_id != context.root.archive_id
        || manifest.backup_set_id != context.root.backup_set_id
        || manifest.generation_id != context.root.generation_id
        || manifest.logical_path != expected_path
        || manifest.directory_id != directory_id(&context.root.archive_id, expected_path)
        || manifest.page_indexes.len() > MAXIMUM_PAGE_INDEXES_PER_DIRECTORY
        || u64::try_from(manifest.page_indexes.len()).ok()
            != Some(if manifest.entry_page_count == 0 {
                0
            } else {
                manifest
                    .entry_page_count
                    .div_ceil(u64::from(context.root.policy.maximum_pages_per_index))
            })
    {
        return corrupt_result("directory manifest identity or page fanout is invalid");
    }
    let expected_page_index_root = ordered_digest_root(
        PAGE_INDEX_ROOT_DOMAIN,
        manifest
            .page_indexes
            .iter()
            .map(|descriptor| descriptor.index_sha256.as_str()),
    )?;
    if manifest.page_index_root != expected_page_index_root {
        return corrupt_result("directory page-index root differs");
    }

    let mut entries = Vec::new();
    let mut next_index_sequence = 0_u32;
    let mut next_page_sequence = 0_u32;
    let mut previous_name: Option<String> = None;
    let mut page_count = 0_u64;
    for descriptor in &manifest.page_indexes {
        if descriptor.schema != VFS_PAGE_INDEX_DESCRIPTOR_SCHEMA
            || descriptor.sequence != next_index_sequence
            || !context
                .visited_page_indexes
                .insert(descriptor.index_sha256.clone())
        {
            return corrupt_result("page-index descriptor is duplicate or out of order");
        }
        next_index_sequence = next_index_sequence
            .checked_add(1)
            .ok_or_else(|| corrupt("page-index sequence overflow"))?;
        let index_artifact = *context
            .page_indexes
            .get(descriptor.index_sha256.as_str())
            .ok_or_else(|| corrupt("referenced page-index artifact is missing"))?;
        if decode_page_index(&index_artifact.body)? != *index_artifact
            || page_index_descriptor(index_artifact)? != *descriptor
            || index_artifact.index.directory_id != manifest.directory_id
            || index_artifact.index.sequence != descriptor.sequence
            || index_artifact.index.pages.is_empty()
            || index_artifact.index.pages.len()
                > usize::try_from(context.root.policy.maximum_pages_per_index)
                    .map_err(|_| corrupt("page-index policy exceeds platform"))?
            || index_artifact.body.len() > MAXIMUM_PAGE_INDEX_BYTES
        {
            return corrupt_result("page-index artifact disagrees with its descriptor");
        }
        for page_descriptor in &index_artifact.index.pages {
            if page_descriptor.schema != VFS_ENTRY_PAGE_DESCRIPTOR_SCHEMA
                || page_descriptor.sequence != next_page_sequence
                || previous_name
                    .as_deref()
                    .is_some_and(|name| name >= page_descriptor.first_name.as_str())
                || !context
                    .visited_entry_pages
                    .insert(page_descriptor.page_sha256.clone())
            {
                return corrupt_result("entry-page descriptor is duplicate or out of order");
            }
            next_page_sequence = next_page_sequence
                .checked_add(1)
                .ok_or_else(|| corrupt("entry-page sequence overflow"))?;
            page_count = checked_add(page_count, 1, "entry page count").map_err(as_corrupt)?;
            let page_artifact = *context
                .entry_pages
                .get(page_descriptor.page_sha256.as_str())
                .ok_or_else(|| corrupt("referenced entry-page artifact is missing"))?;
            if decode_entry_page(&page_artifact.body)? != *page_artifact
                || entry_page_descriptor(page_artifact)? != *page_descriptor
                || page_artifact.page.directory_id != manifest.directory_id
                || page_artifact.page.sequence != page_descriptor.sequence
                || page_artifact.page.entries.is_empty()
                || page_artifact.page.entries.len()
                    > usize::try_from(context.root.policy.maximum_entries_per_page)
                        .map_err(|_| corrupt("entry-page policy exceeds platform"))?
                || page_artifact.body.len()
                    > usize::try_from(context.root.policy.maximum_entry_page_bytes)
                        .map_err(|_| corrupt("entry-page byte policy exceeds platform"))?
            {
                return corrupt_result("entry-page artifact disagrees with its descriptor");
            }
            for entry in &page_artifact.page.entries {
                validate_entry(entry).map_err(as_corrupt)?;
                if previous_name
                    .as_deref()
                    .is_some_and(|name| name >= entry.name())
                {
                    return corrupt_result("directory entries are not strictly name ordered");
                }
                previous_name = Some(entry.name().to_owned());
                entries.push(entry.clone());
            }
        }
    }
    if page_count != manifest.entry_page_count {
        return corrupt_result("directory entry-page count differs");
    }
    let immediate = entry_totals(entries.iter()).map_err(as_corrupt)?;
    if u64::try_from(entries.len()).ok() != Some(manifest.entry_count)
        || immediate.files != manifest.immediate_file_count
        || immediate.directories != manifest.immediate_directory_count
    {
        return corrupt_result("directory immediate totals differ");
    }

    let mut recursive = TreeTotals::default();
    for entry in &entries {
        match entry {
            VfsEntry::File(file) => {
                if !context.member_ids.insert(file.member_id.clone()) {
                    return corrupt_result("member identity is duplicated in namespace");
                }
                let path = join_path(expected_path, &file.name);
                validate_relative_path(&path, false).map_err(as_corrupt)?;
                recursive.files =
                    checked_add(recursive.files, 1, "recursive file count").map_err(as_corrupt)?;
                recursive.logical_bytes = checked_add(
                    recursive.logical_bytes,
                    file.plaintext_bytes,
                    "recursive logical bytes",
                )
                .map_err(as_corrupt)?;
            }
            VfsEntry::Directory(child) => {
                let child_path = join_path(expected_path, &child.name);
                if child.directory_id != directory_id(&context.root.archive_id, &child_path) {
                    return corrupt_result("child directory identity differs");
                }
                let child_totals =
                    validate_directory(&child.manifest_sha256, &child_path, context)?;
                if child.recursive_file_count != child_totals.files
                    || child.recursive_directory_count
                        != child_totals
                            .directories
                            .checked_add(1)
                            .ok_or_else(|| corrupt("child recursive directory count overflow"))?
                    || child.recursive_logical_bytes != child_totals.logical_bytes
                {
                    return corrupt_result("child directory edge totals differ");
                }
                recursive.files =
                    checked_add(recursive.files, child_totals.files, "recursive file count")
                        .map_err(as_corrupt)?;
                recursive.directories = checked_add(
                    recursive.directories,
                    child_totals
                        .directories
                        .checked_add(1)
                        .ok_or_else(|| corrupt("recursive directory count overflow"))?,
                    "recursive directory count",
                )
                .map_err(as_corrupt)?;
                recursive.logical_bytes = checked_add(
                    recursive.logical_bytes,
                    child_totals.logical_bytes,
                    "recursive logical bytes",
                )
                .map_err(as_corrupt)?;
            }
        }
    }
    if recursive.files != manifest.recursive_file_count
        || recursive.directories != manifest.recursive_directory_count
        || recursive.logical_bytes != manifest.recursive_logical_bytes
    {
        return corrupt_result("directory recursive totals differ");
    }
    Ok(recursive)
}

fn validate_entry(entry: &VfsEntry) -> Result<(), VfsError> {
    validate_name(entry.name())?;
    match entry {
        VfsEntry::File(file) => {
            validate_token("member identity", &file.member_id)?;
            if !valid_sha256(&file.plaintext_sha256)
                || file
                    .metadata_root
                    .as_deref()
                    .is_some_and(|value| !valid_sha256(value))
            {
                return invalid("file entry digest is invalid");
            }
        }
        VfsEntry::Directory(directory) => {
            if !valid_sha256(&directory.directory_id)
                || !valid_sha256(&directory.manifest_sha256)
                || directory.recursive_directory_count == 0
            {
                return invalid("directory entry identity or totals are invalid");
            }
        }
    }
    Ok(())
}

fn unique_artifacts<'a, T>(
    artifacts: &'a [T],
    digest: impl Fn(&'a T) -> &'a str,
    name: &str,
) -> Result<BTreeMap<&'a str, &'a T>, VfsError> {
    let mut values = BTreeMap::new();
    for artifact in artifacts {
        let key = digest(artifact);
        if !valid_sha256(key) || values.insert(key, artifact).is_some() {
            return corrupt_result(&format!("{name} identity is invalid or duplicated"));
        }
    }
    Ok(values)
}

/// Strictly decodes one canonical archive root.
///
/// # Errors
///
/// Returns an error for unknown fields, trailing values, noncanonical bytes,
/// or an invalid content digest.
pub fn decode_archive_root(body: &[u8]) -> Result<VfsArchiveRootArtifact, VfsError> {
    decode_artifact(body, MAXIMUM_ARCHIVE_ROOT_BYTES, |root| {
        VfsArchiveRootArtifact {
            root,
            body: body.to_vec(),
            sha256: digest_bytes(body),
        }
    })
}

/// Strictly decodes one canonical directory manifest.
///
/// # Errors
///
/// Returns an error for unknown fields, trailing values, noncanonical bytes,
/// or an oversized body.
pub fn decode_directory_manifest(body: &[u8]) -> Result<VfsDirectoryManifestArtifact, VfsError> {
    decode_artifact(body, MAXIMUM_DIRECTORY_MANIFEST_BYTES, |manifest| {
        VfsDirectoryManifestArtifact {
            manifest,
            body: body.to_vec(),
            sha256: digest_bytes(body),
        }
    })
}

/// Strictly decodes one canonical page index.
///
/// # Errors
///
/// Returns an error for unknown fields, trailing values, noncanonical bytes,
/// or an oversized body.
pub fn decode_page_index(body: &[u8]) -> Result<VfsPageIndexArtifact, VfsError> {
    decode_artifact(body, MAXIMUM_PAGE_INDEX_BYTES, |index| {
        VfsPageIndexArtifact {
            index,
            body: body.to_vec(),
            sha256: digest_bytes(body),
        }
    })
}

/// Strictly decodes one canonical directory entry page.
///
/// # Errors
///
/// Returns an error for unknown fields, trailing values, or noncanonical bytes.
pub fn decode_entry_page(body: &[u8]) -> Result<VfsEntryPageArtifact, VfsError> {
    decode_artifact(body, MAXIMUM_PAGE_INDEX_BYTES, |page| {
        VfsEntryPageArtifact {
            page,
            body: body.to_vec(),
            sha256: digest_bytes(body),
        }
    })
}

fn decode_artifact<T, A>(
    body: &[u8],
    maximum_bytes: usize,
    artifact: impl FnOnce(T) -> A,
) -> Result<A, VfsError>
where
    T: DeserializeOwned + Serialize,
{
    if body.is_empty() || body.len() > maximum_bytes {
        return Err(VfsError::CanonicalDecoding(
            "artifact byte length is outside its bound".to_owned(),
        ));
    }
    let value: T = serde_json::from_slice(body)
        .map_err(|error| VfsError::CanonicalDecoding(error.to_string()))?;
    if canonical_bytes(&value)? != body {
        return Err(VfsError::CanonicalDecoding(
            "artifact is not canonical compact JSON".to_owned(),
        ));
    }
    Ok(artifact(value))
}

fn archive_root_artifact(root: VfsArchiveRoot) -> Result<VfsArchiveRootArtifact, VfsError> {
    let body = canonical_bytes(&root)?;
    if body.len() > MAXIMUM_ARCHIVE_ROOT_BYTES {
        return invalid("archive root exceeds its hard byte bound");
    }
    Ok(VfsArchiveRootArtifact {
        sha256: digest_bytes(&body),
        root,
        body,
    })
}

fn directory_manifest_artifact(
    manifest: VfsDirectoryManifest,
) -> Result<VfsDirectoryManifestArtifact, VfsError> {
    let body = canonical_bytes(&manifest)?;
    if body.len() > MAXIMUM_DIRECTORY_MANIFEST_BYTES {
        return invalid("directory manifest exceeds its hard byte bound");
    }
    Ok(VfsDirectoryManifestArtifact {
        sha256: digest_bytes(&body),
        manifest,
        body,
    })
}

fn page_index_artifact(index: VfsPageIndex) -> Result<VfsPageIndexArtifact, VfsError> {
    let body = canonical_bytes(&index)?;
    Ok(VfsPageIndexArtifact {
        sha256: digest_bytes(&body),
        index,
        body,
    })
}

fn entry_page_artifact(page: VfsEntryPage) -> Result<VfsEntryPageArtifact, VfsError> {
    let body = canonical_bytes(&page)?;
    Ok(VfsEntryPageArtifact {
        sha256: digest_bytes(&body),
        page,
        body,
    })
}

fn canonical_bytes<T: Serialize>(value: &T) -> Result<Vec<u8>, VfsError> {
    serde_json::to_vec(value).map_err(|error| VfsError::CanonicalEncoding(error.to_string()))
}

fn digest_value<T: Serialize>(value: &T) -> Result<String, VfsError> {
    canonical_bytes(value).map(|body| digest_bytes(&body))
}

fn digest_bytes(body: &[u8]) -> String {
    hex::encode(Sha256::digest(body))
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
        let decoded = hex::decode(digest).map_err(|_| input("ordered root digest is invalid"))?;
        if decoded.len() != 32 {
            return invalid("ordered root digest has the wrong width");
        }
        hasher.update(
            u64::try_from(ordinal)
                .map_err(|_| input("ordered root ordinal exceeds u64"))?
                .to_be_bytes(),
        );
        hasher.update(decoded);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn directory_id(archive_id: &str, logical_path: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DIRECTORY_ID_DOMAIN);
    hasher.update(archive_id.as_bytes());
    hasher.update(b"\0");
    hasher.update(logical_path.as_bytes());
    hex::encode(hasher.finalize())
}

fn validate_relative_path(value: &str, allow_empty: bool) -> Result<(), VfsError> {
    if (value.is_empty() && !allow_empty)
        || value.len() > MAXIMUM_PATH_BYTES
        || value.starts_with('/')
        || value.ends_with('/')
        || value.contains("//")
        || value.contains('\\')
        || value.chars().any(char::is_control)
        || value.nfc().collect::<String>() != value
    {
        return invalid("logical path is not safe canonical NFC");
    }
    if value.is_empty() {
        return Ok(());
    }
    let components = value.split('/').collect::<Vec<_>>();
    if components.len() > MAXIMUM_DIRECTORY_DEPTH.saturating_add(1) {
        return invalid("logical path exceeds the bounded directory depth");
    }
    for name in components {
        validate_name(name)?;
    }
    Ok(())
}

fn validate_name(value: &str) -> Result<(), VfsError> {
    if value.is_empty()
        || value == "."
        || value == ".."
        || value.len() > MAXIMUM_NAME_BYTES
        || value.contains('/')
        || value.contains('\\')
        || value.chars().any(char::is_control)
        || value.nfc().collect::<String>() != value
    {
        return invalid("directory entry name is not safe canonical NFC");
    }
    Ok(())
}

fn validate_token(name: &str, value: &str) -> Result<(), VfsError> {
    if !(1..=192).contains(&value.len())
        || matches!(value, "." | "..")
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'-'))
    {
        return invalid(&format!("{name} is invalid"));
    }
    Ok(())
}

fn valid_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
}

fn join_path(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_owned()
    } else {
        format!("{parent}/{name}")
    }
}

fn checked_add(left: u64, right: u64, name: &str) -> Result<u64, VfsError> {
    left.checked_add(right)
        .ok_or_else(|| input(&format!("{name} overflow")))
}

fn input(message: &str) -> VfsError {
    VfsError::InvalidInput(message.to_owned())
}

fn corrupt(message: &str) -> VfsError {
    VfsError::CorruptArtifact(message.to_owned())
}

fn invalid<T>(message: &str) -> Result<T, VfsError> {
    Err(input(message))
}

fn corrupt_result<T>(message: &str) -> Result<T, VfsError> {
    Err(corrupt(message))
}

fn as_corrupt(error: VfsError) -> VfsError {
    match error {
        VfsError::InvalidInput(message)
        | VfsError::CanonicalEncoding(message)
        | VfsError::CanonicalDecoding(message)
        | VfsError::CorruptArtifact(message) => corrupt(&message),
    }
}
