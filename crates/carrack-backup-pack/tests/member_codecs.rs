//! Cross-version wire fixtures and bounded member verification.

use std::io::Cursor;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use carrack_backup_pack::{
    FrozenPackManifest, FrozenPackMember, MAX_CLOUDFLARE_SEAL_PACK_BYTES, MAX_RECOVERY_MEMBERS,
    PackMemberCodec, PackMemberEncoding, PackMemberExtractor, PackV3Writer,
    StreamingPackSealVerifier, WORKER_MAX_RECOVERY_FOOTER_BYTES, logical_pack_path_digest,
    recover_pack,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

#[derive(Deserialize)]
struct Golden {
    vectors: Vec<Vector>,
}

#[derive(Deserialize)]
struct Vector {
    version: u16,
    pack_base64: String,
    pack_sha256: String,
    footer_sha256: String,
    members: Vec<Member>,
}

#[derive(Deserialize)]
struct Member {
    path: String,
    logical_member_id: String,
    bytes: u64,
    stored_bytes: u64,
    sha256: String,
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn vector_manifest(wire: &[u8]) -> FrozenPackManifest {
    let recovered = recover_pack(&mut Cursor::new(wire)).expect("golden metadata");
    FrozenPackManifest {
        wire_version: None,
        expected_pack_bytes: recovered.pack_bytes,
        expected_pack_sha256: sha(wire),
        members: recovered
            .footer
            .members
            .into_iter()
            .map(|member| FrozenPackMember {
                logical_member_id: member.logical_member_id,
                logical_path_digest: member.logical_path_digest,
                length: member.length,
                sha256: member.sha256,
                encoding: member.encoding,
            })
            .collect(),
    }
}

fn golden() -> Golden {
    serde_json::from_str(include_str!(
        "../../../contracts/backup/carrpkv2-golden-vectors.json"
    ))
    .unwrap()
}

fn verifier(manifest: FrozenPackManifest) -> StreamingPackSealVerifier {
    StreamingPackSealVerifier::new(
        manifest,
        MAX_CLOUDFLARE_SEAL_PACK_BYTES,
        WORKER_MAX_RECOVERY_FOOTER_BYTES,
    )
    .unwrap()
}

#[test]
fn both_wire_versions_match_golden_vectors() {
    for vector in golden().vectors {
        let wire = STANDARD.decode(vector.pack_base64).unwrap();
        let mut input = Cursor::new(&wire);
        let recovered = recover_pack(&mut input).unwrap();
        assert_eq!(recovered.footer_sha256, vector.footer_sha256);
        assert_eq!(sha(&wire), vector.pack_sha256);
        assert_eq!(&wire[8..10], &vector.version.to_le_bytes());
        let mut extractor = PackMemberExtractor::new(&mut input, &recovered).unwrap();
        let manifest = vector_manifest(&wire);
        let mut seal = verifier(manifest.clone());
        for bytes in wire.chunks(3) {
            seal.update(bytes).unwrap();
        }
        assert_eq!(seal.finish().unwrap().pack_sha256, vector.pack_sha256);
        let mut writer = PackV3Writer::new(Vec::new(), 16 * 1024, 10).unwrap();
        for (index, expected) in vector.members.iter().enumerate() {
            let mut plain = Vec::new();
            let receipt = extractor.extract(index, &mut plain).unwrap();
            assert_eq!(receipt.logical_member_id, expected.logical_member_id);
            assert_eq!(receipt.bytes, expected.bytes);
            assert_eq!(receipt.sha256, expected.sha256);
            let member = &recovered.footer.members[index];
            assert_eq!(member.stored_bytes(), expected.stored_bytes);
            assert_eq!(
                member.logical_path_digest,
                logical_pack_path_digest(&expected.path).unwrap()
            );
            if vector.version == 3 {
                let stored = if member.encoding.as_ref().unwrap().codec == PackMemberCodec::Zstd {
                    zstd::bulk::compress(&plain, 1).unwrap()
                } else {
                    plain
                };
                assert!(
                    writer
                        .try_append(&manifest.members[index], stored.as_slice())
                        .unwrap()
                );
            }
        }
        if vector.version == 3 {
            let (rewritten, actual) = writer.finish().unwrap();
            assert_eq!(actual, manifest);
            assert_eq!(rewritten, wire);
        }
    }
}

#[test]
fn rejects_bad_version_and_plaintext_even_with_matching_whole_pack_hash() {
    let vector = golden().vectors.pop().unwrap();
    let wire = STANDARD.decode(vector.pack_base64).unwrap();
    let mut bad_version = wire.clone();
    bad_version[8] = 2;
    assert!(recover_pack(&mut Cursor::new(&bad_version)).is_err());
    let mut manifest = vector_manifest(&wire);
    let mut corrupt = wire;
    // Mutate the zstd magic while keeping the full-pack hash correct.
    corrupt[35] ^= 1;
    manifest.expected_pack_sha256 = sha(&corrupt);
    let mut seal = verifier(manifest);
    assert!(seal.update(&corrupt).is_err());
    assert!(seal.finish().is_err());
}

#[test]
fn legacy_manifest_encoding_does_not_acquire_v4_fields() {
    let vector = golden()
        .vectors
        .into_iter()
        .find(|v| v.version == 3)
        .unwrap();
    let wire = STANDARD.decode(vector.pack_base64).unwrap();
    let manifest = vector_manifest(&wire);
    let json = serde_json::to_string(&manifest).unwrap();
    assert!(!json.contains("wire_version"));
    assert!(!json.contains("stored_sha256"));
    assert_eq!(
        serde_json::from_str::<FrozenPackManifest>(&json).unwrap(),
        manifest
    );

    // A legacy v3 writer must never silently discard the stored digest
    // introduced by the v4 encoding contract.
    let mut member = manifest
        .members
        .iter()
        .find(|m| {
            m.encoding
                .as_ref()
                .is_some_and(|e| e.codec == PackMemberCodec::Zstd)
        })
        .unwrap()
        .clone();
    member.encoding.as_mut().unwrap().stored_sha256 = Some("a1".repeat(32));
    let mut writer = PackV3Writer::new(Vec::new(), 1024 * 1024, 10).unwrap();
    assert!(writer.try_append(&member, &[][..]).is_err());

    let mut explicit = manifest;
    explicit.wire_version = Some(4);
    let marked = serde_json::to_string(&explicit).unwrap();
    assert!(marked.contains("\"wire_version\":4"));
    // Merely setting a manifest field cannot authorize v3 bytes as v4.
    if let Ok(mut seal) = StreamingPackSealVerifier::new(
        explicit,
        MAX_CLOUDFLARE_SEAL_PACK_BYTES,
        WORKER_MAX_RECOVERY_FOOTER_BYTES,
    ) {
        assert!(seal.update(&wire).is_err() || seal.finish().is_err());
    }
}

#[test]
fn writer_rejects_concatenation_overflow_and_partial_output() {
    let first = b"x".repeat(512 * 1024);
    let compressed = zstd::bulk::compress(&first, 1).unwrap();
    for (length, encoded) in [
        (first.len(), [compressed.as_slice(), b"\x00"].concat()),
        (first.len() - 1, compressed.clone()),
        (first.len(), compressed[..compressed.len() - 1].to_vec()),
    ] {
        let mut writer = PackV3Writer::new(Vec::new(), 1024 * 1024, 10).unwrap();
        let member = FrozenPackMember {
            logical_member_id: "member".to_owned(),
            logical_path_digest: sha(b"path"),
            length: length as u64,
            sha256: sha(&first),
            encoding: Some(PackMemberEncoding {
                codec: PackMemberCodec::Zstd,
                stored_bytes: encoded.len() as u64,
                stored_sha256: None,
            }),
        };
        assert!(writer.try_append(&member, encoded.as_slice()).is_err());
        assert!(writer.finish().is_err());
    }
}

#[test]
fn verifies_large_footer_incrementally_and_keeps_every_small_member() {
    let mut writer = PackV3Writer::new(Vec::new(), 32 * 1024 * 1024, MAX_RECOVERY_MEMBERS).unwrap();
    let body = b"x";
    let body_sha256 = sha(body);
    for number in 0..24_000_u32 {
        let member = FrozenPackMember {
            logical_member_id: sha(&number.to_le_bytes()),
            logical_path_digest: sha(&number.to_be_bytes()),
            length: 1,
            sha256: body_sha256.clone(),
            encoding: Some(PackMemberEncoding {
                codec: PackMemberCodec::Raw,
                stored_bytes: 1,
                stored_sha256: None,
            }),
        };
        assert!(writer.try_append(&member, body.as_slice()).unwrap());
    }
    let (wire, manifest) = writer.finish().unwrap();
    assert!(wire.len() > 4 * 1024 * 1024);
    let mut seal = verifier(manifest);
    for frame in wire.chunks(65537) {
        seal.update(frame).unwrap();
    }
    let sealed = seal.finish().unwrap();
    assert_eq!(sealed.member_count, 24_000);
    assert_eq!(sealed.member_bytes, 24_000);
}
