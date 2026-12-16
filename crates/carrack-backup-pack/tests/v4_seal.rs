//! v4 verification without a zstd dependency, plus the mandatory native pass.

use base64::{Engine as _, engine::general_purpose::STANDARD};
use carrack_backup_pack::{
    FrozenPackManifest, MAX_CLOUDFLARE_SEAL_PACK_BYTES, StreamingPackSealVerifier,
    WORKER_MAX_RECOVERY_FOOTER_BYTES,
};
use serde::Deserialize;

#[derive(Deserialize)]
struct Golden {
    pack_base64: String,
    manifest: FrozenPackManifest,
}

fn golden() -> (Vec<u8>, FrozenPackManifest) {
    let vector: Golden =
        serde_json::from_str(include_str!("fixtures/carrpkv4-golden.json")).unwrap();
    (
        STANDARD.decode(vector.pack_base64).unwrap(),
        vector.manifest,
    )
}

fn worker_seal(manifest: &FrozenPackManifest, wire: &[u8]) {
    let mut verifier = StreamingPackSealVerifier::new(
        manifest.clone(),
        MAX_CLOUDFLARE_SEAL_PACK_BYTES,
        WORKER_MAX_RECOVERY_FOOTER_BYTES,
    )
    .unwrap();
    for chunk in wire.chunks(7) {
        verifier.update(chunk).unwrap();
    }
    let seal = verifier.finish().unwrap();
    assert_eq!(seal.pack_sha256, manifest.expected_pack_sha256);
}

#[test]
fn v4_golden_seals_without_decoding_zstd() {
    let (wire, manifest) = golden();
    worker_seal(&manifest, &wire);
    let mut absent_version = manifest.clone();
    absent_version.wire_version = None;
    assert!(
        StreamingPackSealVerifier::new(
            absent_version,
            MAX_CLOUDFLARE_SEAL_PACK_BYTES,
            WORKER_MAX_RECOVERY_FOOTER_BYTES,
        )
        .is_err()
    );
    let mut too_many_logical_bytes = manifest.clone();
    too_many_logical_bytes.members[1].length = carrack_backup_pack::MAX_V4_LOGICAL_PACK_BYTES + 1;
    assert!(
        StreamingPackSealVerifier::new(
            too_many_logical_bytes,
            MAX_CLOUDFLARE_SEAL_PACK_BYTES,
            WORKER_MAX_RECOVERY_FOOTER_BYTES,
        )
        .is_err()
    );
    let mut wrong_digest = manifest.clone();
    wrong_digest.members[1]
        .encoding
        .as_mut()
        .unwrap()
        .stored_sha256 = None;
    assert!(
        StreamingPackSealVerifier::new(
            wrong_digest,
            MAX_CLOUDFLARE_SEAL_PACK_BYTES,
            WORKER_MAX_RECOVERY_FOOTER_BYTES,
        )
        .is_err()
    );
    let mut corrupt = wire;
    corrupt[33] ^= 1;
    let mut verifier = StreamingPackSealVerifier::new(
        manifest,
        MAX_CLOUDFLARE_SEAL_PACK_BYTES,
        WORKER_MAX_RECOVERY_FOOTER_BYTES,
    )
    .unwrap();
    verifier.update(&corrupt).unwrap();
    assert!(verifier.finish().is_err());
}

#[cfg(feature = "writer")]
mod native {
    use super::*;
    use carrack_backup_pack::{
        FrozenPackMember, MAX_RECOVERY_MEMBERS, MAX_V4_MANIFEST_BYTES, PackMemberCodec,
        PackMemberEncoding, PackMemberExtractor, PackV4Writer, recover_pack,
    };
    use sha2::{Digest as _, Sha256};
    use std::io::Cursor;

    fn sha(bytes: &[u8]) -> String {
        hex::encode(Sha256::digest(bytes))
    }

    fn member(id: String, plain: &[u8], stored: Option<&[u8]>) -> FrozenPackMember {
        FrozenPackMember {
            logical_path_digest: sha(id.as_bytes()),
            logical_member_id: id,
            length: plain.len() as u64,
            sha256: sha(plain),
            encoding: Some(PackMemberEncoding {
                codec: if stored.is_some() {
                    PackMemberCodec::Zstd
                } else {
                    PackMemberCodec::Raw
                },
                stored_bytes: stored.map_or(plain.len(), <[u8]>::len) as u64,
                stored_sha256: stored.map(sha),
            }),
        }
    }

    fn native_seal(manifest: &FrozenPackManifest, wire: &[u8]) {
        let mut verifier = StreamingPackSealVerifier::new_native(
            manifest.clone(),
            MAX_CLOUDFLARE_SEAL_PACK_BYTES,
            WORKER_MAX_RECOVERY_FOOTER_BYTES,
        )
        .unwrap();
        verifier.update(wire).unwrap();
        assert_eq!(
            verifier.finish().unwrap().pack_sha256,
            manifest.expected_pack_sha256
        );
    }

    #[test]
    fn native_v4_writer_and_extractor_match_independent_golden() {
        let (wire, manifest) = golden();
        native_seal(&manifest, &wire);
        let recovered = recover_pack(&mut Cursor::new(&wire)).unwrap();
        let mut writer = PackV4Writer::new(Vec::new(), 1024 * 1024, 10).unwrap();
        let mut cursor = Cursor::new(&wire);
        let mut extractor = PackMemberExtractor::new(&mut cursor, &recovered).unwrap();
        for (index, member) in recovered.footer.members.iter().enumerate() {
            let start = usize::try_from(member.offset).unwrap();
            let end = start + usize::try_from(member.stored_bytes()).unwrap();
            assert!(
                writer
                    .try_append(&manifest.members[index], &wire[start..end])
                    .unwrap()
            );
            let mut plain = Vec::new();
            let extracted = extractor.extract(index, &mut plain).unwrap();
            assert_eq!(extracted.sha256, manifest.members[index].sha256);
            assert_eq!(sha(&plain), extracted.sha256);
        }
        let (rewritten, actual) = writer.finish().unwrap();
        assert_eq!(rewritten, wire);
        assert_eq!(actual, manifest);
    }

    #[test]
    fn explicit_all_raw_v4_handles_empty_and_duplicate_content_members() {
        let mut writer = PackV4Writer::new(Vec::new(), 1024 * 1024, 10).unwrap();
        for (id, bytes) in [("a", b"same".as_slice()), ("b", b"same"), ("empty", b"")] {
            assert!(
                writer
                    .try_append(&member(id.to_owned(), bytes, None), bytes)
                    .unwrap()
            );
        }
        let (wire, manifest) = writer.finish().unwrap();
        assert_eq!(manifest.wire_version, Some(4));
        assert!(
            manifest.members.iter().all(|entry| entry
                .encoding
                .as_ref()
                .unwrap()
                .stored_sha256
                .is_none())
        );
        worker_seal(&manifest, &wire);
        native_seal(&manifest, &wire);
    }

    #[test]
    fn stored_frame_hash_is_mandatory_for_native_append() {
        let data = b"test".repeat(512);
        let compressed = zstd::bulk::compress(&data, 1).unwrap();
        let mut record = member("a".to_owned(), &data, Some(&compressed));
        record.encoding.as_mut().unwrap().stored_sha256 = Some("a".repeat(64));
        let mut writer = PackV4Writer::new(Vec::new(), 1024 * 1024, 10).unwrap();
        assert!(writer.try_append(&record, compressed.as_slice()).is_err());
        assert!(writer.finish().is_err());
    }

    #[test]
    fn native_recheck_rejects_incorrect_stored_evidence_even_when_pack_digest_matches() {
        let (mut wire, mut manifest) = golden();
        let member = &mut manifest.members[1];
        let expected = member
            .encoding
            .as_ref()
            .unwrap()
            .stored_sha256
            .clone()
            .unwrap();
        let incorrect = "0".repeat(64);
        member.encoding.as_mut().unwrap().stored_sha256 = Some(incorrect.clone());
        let trailer = wire.len() - 96;
        let footer_offset = usize::try_from(u64::from_le_bytes(
            wire[trailer + 16..trailer + 24].try_into().unwrap(),
        ))
        .unwrap();
        let footer = &mut wire[footer_offset..trailer];
        let offset = footer
            .windows(64)
            .position(|window| window == expected.as_bytes())
            .unwrap();
        footer[offset..offset + 64].copy_from_slice(incorrect.as_bytes());
        let digest = Sha256::digest(footer);
        wire[trailer + 40..trailer + 72].copy_from_slice(&digest);
        manifest.expected_pack_sha256 = sha(&wire);
        worker_seal(&manifest, &wire);
        let mut native = StreamingPackSealVerifier::new_native(
            manifest,
            MAX_CLOUDFLARE_SEAL_PACK_BYTES,
            WORKER_MAX_RECOVERY_FOOTER_BYTES,
        )
        .unwrap();
        assert!(native.update(&wire).is_err());
        let mut input = Cursor::new(&wire);
        let recovered = recover_pack(&mut input).unwrap();
        let mut extractor = PackMemberExtractor::new(&mut input, &recovered).unwrap();
        assert!(extractor.extract(1, &mut std::io::sink()).is_err());
    }

    #[test]
    fn largest_valid_manifests_respect_exact_serialized_ceiling() {
        let data = b"abcdefgh".repeat(64);
        let compressed = zstd::bulk::compress(&data, 1).unwrap();
        for long_ids in [true, false] {
            let mut writer =
                PackV4Writer::new(Vec::new(), 1024 * 1024 * 1024, MAX_RECOVERY_MEMBERS).unwrap();
            for index in 0..=MAX_RECOVERY_MEMBERS {
                let id = if long_ids {
                    format!("{index:0192}")
                } else {
                    index.to_string()
                };
                let stored = if long_ids || index % 2 == 0 {
                    Some(compressed.as_slice())
                } else {
                    None
                };
                let record = member(id, &data, stored);
                if !writer.try_append(&record, stored.unwrap_or(&data)).unwrap() {
                    break;
                }
            }
            let (wire, manifest) = writer.finish().unwrap();
            let bytes = serde_json::to_vec(&manifest).unwrap().len() as u64;
            assert!(bytes <= MAX_V4_MANIFEST_BYTES);
            assert!(
                manifest.members.len() == MAX_RECOVERY_MEMBERS
                    || MAX_V4_MANIFEST_BYTES - bytes < 600
            );
            let mut verifier = StreamingPackSealVerifier::new(
                manifest,
                MAX_CLOUDFLARE_SEAL_PACK_BYTES,
                WORKER_MAX_RECOVERY_FOOTER_BYTES,
            )
            .unwrap();
            for chunk in wire.chunks(1024 * 1024) {
                verifier.update(chunk).unwrap();
            }
            verifier.finish().unwrap();
        }
    }
}
