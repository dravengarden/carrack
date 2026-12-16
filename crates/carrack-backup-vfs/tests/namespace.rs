//! Portable backup VFS construction and corruption conformance.

use carrack_backup_vfs::{
    VFS_MEMBER_SCHEMA, VfsArtifactKind, VfsBuildRequest, VfsMember, VfsPolicy, artifact_set_root,
    build_archive_namespace, compile_vfs_evidence_pages, compile_vfs_recovery_generation,
    decode_archive_root, decode_vfs_recovery_generation, validate_archive_namespace,
    validate_vfs_evidence_page,
};
use sha2::{Digest as _, Sha256};

fn member(id: &str, path: &str, body: &[u8]) -> VfsMember {
    VfsMember {
        schema: VFS_MEMBER_SCHEMA.to_owned(),
        member_id: id.to_owned(),
        logical_path: path.to_owned(),
        plaintext_bytes: u64::try_from(body.len()).expect("fixture length"),
        plaintext_sha256: hex::encode(Sha256::digest(body)),
        metadata_root: None,
    }
}

fn request(members: Vec<VfsMember>) -> VfsBuildRequest {
    VfsBuildRequest {
        archive_id: "archive-primary".to_owned(),
        backup_set_id: "backup-set-0001".to_owned(),
        generation_id: "generation-0001".to_owned(),
        logical_index_root_sha256: "1".repeat(64),
        source_membership_root_sha256: "2".repeat(64),
        predecessor_root_sha256: None,
        members,
        policy: VfsPolicy::production_v1(),
    }
}

#[test]
fn namespace_is_complete_and_independent_of_input_order() {
    let members = vec![
        member("member-one", "alpha/day=1/one.parquet", b"one"),
        member("member-two", "alpha/day=1/two.parquet", b"two-two"),
        member("member-empty", "empty", b""),
        member("member-three", "beta/three.bin", b"three"),
    ];
    let forward = build_archive_namespace(&request(members.clone())).expect("forward namespace");
    let reverse = build_archive_namespace(&request(members.into_iter().rev().collect()))
        .expect("reverse namespace");

    assert_eq!(forward, reverse);
    assert_eq!(forward.root.root.file_count, 4);
    assert_eq!(forward.root.root.directory_count, 4);
    assert_eq!(forward.root.root.total_logical_bytes, 15);
    assert_eq!(forward.directories.len(), 4);
    validate_archive_namespace(&forward).expect("complete namespace");
}

#[test]
fn directory_identities_are_archive_stable_and_generation_bound() {
    let members = vec![member(
        "member-one",
        "market/day=1/trades.parquet",
        b"payload",
    )];
    let first_request = request(members.clone());
    let mut next_request = request(members.clone());
    next_request.backup_set_id = "backup-set-0002".to_owned();
    next_request.generation_id = "generation-0002".to_owned();
    let first = build_archive_namespace(&first_request).expect("first generation");
    let next = build_archive_namespace(&next_request).expect("next generation");

    let first_ids = first
        .directories
        .iter()
        .map(|artifact| artifact.manifest.directory_id.as_str())
        .collect::<Vec<_>>();
    let next_ids = next
        .directories
        .iter()
        .map(|artifact| artifact.manifest.directory_id.as_str())
        .collect::<Vec<_>>();
    assert_eq!(first_ids, next_ids);
    assert_eq!(
        first.root.root.root_directory_id,
        next.root.root.root_directory_id
    );
    assert_ne!(first.root.sha256, next.root.sha256);

    let mut other_archive_request = request(members);
    other_archive_request.archive_id = "archive-secondary".to_owned();
    let other = build_archive_namespace(&other_archive_request).expect("other archive");
    assert_ne!(
        first.root.root.root_directory_id,
        other.root.root.root_directory_id
    );
}

#[test]
fn archive_identity_cannot_be_a_url_dot_segment() {
    for archive_id in [".", ".."] {
        let mut invalid = request(vec![member("member-one", "member.bin", b"x")]);
        invalid.archive_id = archive_id.to_owned();
        assert!(build_archive_namespace(&invalid).is_err());
    }
}

#[test]
fn bounded_pages_remain_directly_traversable() {
    let mut request = request(
        (0..11)
            .map(|index| {
                member(
                    &format!("member-{index:02}"),
                    &format!("wide/file-{index:02}.bin"),
                    &[u8::try_from(index).expect("fixture byte")],
                )
            })
            .collect(),
    );
    request.policy.maximum_entries_per_page = 2;
    request.policy.maximum_pages_per_index = 1;
    let archive = build_archive_namespace(&request).expect("paged namespace");
    let wide = archive
        .directories
        .iter()
        .find(|artifact| artifact.manifest.logical_path == "wide")
        .expect("wide directory");

    assert_eq!(wide.manifest.entry_page_count, 6);
    assert_eq!(wide.manifest.page_indexes.len(), 6);
    validate_archive_namespace(&archive).expect("paged traversal");
}

#[test]
fn rejects_unsafe_duplicate_and_prefix_conflicting_membership() {
    for path in ["../escape", "a//b", "/absolute", "a\\b", "e\u{301}.txt"] {
        assert!(
            build_archive_namespace(&request(vec![member("member-one", path, b"x")])).is_err(),
            "accepted unsafe path {path:?}"
        );
    }

    assert!(
        build_archive_namespace(&request(vec![
            member("member-one", "same", b"one"),
            member("member-two", "same", b"two"),
        ]))
        .is_err()
    );
    assert!(
        build_archive_namespace(&request(vec![
            member("member-one", "prefix", b"one"),
            member("member-two", "prefix/child", b"two"),
        ]))
        .is_err()
    );
    assert!(
        build_archive_namespace(&request(vec![
            member("member-one", "one", b"one"),
            member("member-one", "two", b"two"),
        ]))
        .is_err()
    );

    let too_deep = (0..258).map(|_| "d").collect::<Vec<_>>().join("/");
    assert!(build_archive_namespace(&request(vec![member("deep", &too_deep, b"x")])).is_err());
}

#[test]
fn corruption_and_unreachable_artifacts_fail_closed() {
    let mut archive = build_archive_namespace(&request(vec![member(
        "member-one",
        "directory/file",
        b"payload",
    )]))
    .expect("namespace");
    archive.entry_pages[0].body.push(b' ');
    assert!(validate_archive_namespace(&archive).is_err());

    let mut archive = build_archive_namespace(&request(vec![member(
        "member-one",
        "directory/file",
        b"payload",
    )]))
    .expect("namespace");
    let unrelated = build_archive_namespace(&request(vec![member(
        "member-other",
        "other/file",
        b"different",
    )]))
    .expect("other namespace");
    archive.entry_pages.push(
        unrelated
            .entry_pages
            .into_iter()
            .find(|page| {
                !archive
                    .entry_pages
                    .iter()
                    .any(|existing| existing.sha256 == page.sha256)
            })
            .expect("distinct unreachable page"),
    );
    assert!(validate_archive_namespace(&archive).is_err());
}

#[test]
fn strict_root_decoder_rejects_trailing_or_unknown_json() {
    let archive = build_archive_namespace(&request(Vec::new())).expect("empty namespace");
    let mut trailing = archive.root.body.clone();
    trailing.push(b'\n');
    assert!(decode_archive_root(&trailing).is_err());

    let mut value: serde_json::Value =
        serde_json::from_slice(&archive.root.body).expect("root JSON fixture");
    value
        .as_object_mut()
        .expect("root object")
        .insert("unknown".to_owned(), serde_json::Value::Bool(true));
    assert!(decode_archive_root(&serde_json::to_vec(&value).expect("unknown JSON")).is_err());
}

#[test]
fn recovery_generation_seals_the_exact_d1_namespace_root() {
    let contract_digest = "3".repeat(64);
    let mut request = request(vec![member("member-one", "data/one.bin", b"one")]);
    request.generation_id.clone_from(&contract_digest);
    let archive = build_archive_namespace(&request).expect("namespace");
    let recovery = compile_vfs_recovery_generation(
        "brplan_generation_1",
        &contract_digest,
        "plaintext/v1",
        &archive.root,
    )
    .expect("recovery generation");
    assert_eq!(
        decode_vfs_recovery_generation(&recovery.body).expect("sealed recovery generation"),
        recovery
    );

    let mut drift: serde_json::Value =
        serde_json::from_slice(&recovery.body).expect("recovery JSON fixture");
    drift["archive_root_sha256"] = serde_json::Value::String("4".repeat(64));
    assert!(
        decode_vfs_recovery_generation(&serde_json::to_vec(&drift).expect("drift JSON")).is_err()
    );
}

#[test]
fn projection_pages_cover_the_exact_namespace_and_fail_closed() {
    let archive = build_archive_namespace(&request(
        (0..1_000)
            .map(|index| {
                member(
                    &format!("member-{index:04}"),
                    &format!("day={}/file-{index:04}.bin", index % 7),
                    b"payload",
                )
            })
            .collect(),
    ))
    .expect("namespace");
    let pages = compile_vfs_evidence_pages(&archive).expect("projection pages");
    assert!(
        pages.iter().any(|page| page.page.artifacts.len() > 16),
        "projection should use the larger D1-safe transport batch"
    );
    let mut directories = Vec::new();
    let mut page_indexes = Vec::new();
    let mut entry_pages = Vec::new();
    let mut roots = 0_u64;
    for (sequence, artifact) in pages.iter().enumerate() {
        assert_eq!(usize::try_from(artifact.page.page_sequence), Ok(sequence));
        validate_vfs_evidence_page(&artifact.page).expect("valid evidence page");
        for projected in &artifact.page.artifacts {
            match projected.kind {
                VfsArtifactKind::ArchiveRoot => roots += 1,
                VfsArtifactKind::DirectoryManifest => directories.push(projected.sha256.as_str()),
                VfsArtifactKind::PageIndex => page_indexes.push(projected.sha256.as_str()),
                VfsArtifactKind::EntryPage => entry_pages.push(projected.sha256.as_str()),
            }
        }
    }
    assert_eq!(roots, 1);
    assert_eq!(
        artifact_set_root(VfsArtifactKind::DirectoryManifest, directories.into_iter())
            .expect("directory set root"),
        archive.root.root.directory_manifest_set_root
    );
    assert_eq!(
        artifact_set_root(VfsArtifactKind::PageIndex, page_indexes.into_iter())
            .expect("page-index set root"),
        archive.root.root.page_index_set_root
    );
    assert_eq!(
        artifact_set_root(VfsArtifactKind::EntryPage, entry_pages.into_iter())
            .expect("entry-page set root"),
        archive.root.root.entry_page_set_root
    );

    let mut tampered = pages[0].page.clone();
    tampered.artifacts[0].canonical_json.push(' ');
    assert!(validate_vfs_evidence_page(&tampered).is_err());
}

#[test]
fn ten_thousand_entry_directory_preserves_exact_totals() {
    let members = (0..10_000)
        .map(|index| {
            member(
                &format!("member-{index:05}"),
                &format!("wide/file-{index:05}.bin"),
                b"x",
            )
        })
        .collect();
    let archive = build_archive_namespace(&request(members)).expect("wide namespace");
    assert_eq!(archive.root.root.file_count, 10_000);
    assert_eq!(archive.root.root.total_logical_bytes, 10_000);
    validate_archive_namespace(&archive).expect("wide complete traversal");
}

#[test]
#[ignore = "explicit release-scale namespace acceptance"]
fn one_million_entry_directory_remains_bounded_and_complete() {
    let members = (0..1_000_000)
        .map(|index| {
            member(
                &format!("member-{index:07}"),
                &format!("wide/file-{index:07}.bin"),
                b"x",
            )
        })
        .collect();
    let archive = build_archive_namespace(&request(members)).expect("million-entry namespace");
    assert_eq!(archive.root.root.file_count, 1_000_000);
    validate_archive_namespace(&archive).expect("million-entry complete traversal");
}
