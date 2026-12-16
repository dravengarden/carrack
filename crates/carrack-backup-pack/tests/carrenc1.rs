//! Conformance tests for deterministic `CARRENC1` (`aead-framed/v1`) encryption,
//! offline keyring export verification, V2 staging key contracts, and sans-IO
//! `CARRPKV2` streaming footer verification.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use carrack_backup_pack::{
    ArchiveKeyStatus, ArchiveMasterKey, CARRENC1_FRAME_CIPHERTEXT_BYTES,
    CARRENC1_FRAME_PLAINTEXT_BYTES_U64, CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE,
    CARRENC1_HEADER_BYTES, CARRENC1_TAG_BYTES, CarrencExternalEncryptSession,
    CarrencFrameDecryptor, ExportedArchiveKey, FrozenPackManifest, FrozenPackMember,
    FusedSealEncryptCoordinator, HOST_MAX_RECOVERY_FOOTER_BYTES, KEYRING_EXPORT_SCHEMA,
    KeyringExportBundle, MAX_CLOUDFLARE_SEAL_PACK_BYTES, PackError, PackFooter, PackFooterMember,
    RAW_PACK_FOOTER_SCHEMA, RAW_PACK_FORMAT_REVISION, RAW_PACK_HEADER_BYTES,
    RAW_PACK_TRAILER_BYTES, StreamingFooterVerifier, StreamingPackSealVerifier, VerifiedSourceSeal,
    WORKER_MAX_RECOVERY_FOOTER_BYTES, canonical_physical_root_slug, carrenc1_encoded_bytes,
    carrenc1_frame_count, carrenc1_frame_manifest_digest, carrenc1_frame_span_for_plaintext_range,
    carrenc1_max_plaintext_for_encoded_ceiling, decrypt_carrenc1_bytes,
    decrypt_carrenc1_plaintext_range, decrypt_carrenc1_plaintext_range_to_sink,
    encrypt_carrenc1_bytes, is_v2_staged_object_key, key_id_set_digest_from_parts,
    plan_carrenc1_cipher_parts, v2_archive_sink_dataset_root, v2_collector_ingest_prefix,
    v2_compacted_pack_key, v2_dataset_ciphertext_attempt_key,
    v2_dataset_ciphertext_attempts_prefix, v2_dataset_collector_ingest_prefix,
    v2_dataset_collector_staging_attempts_prefix, v2_dataset_compacted_pack_key,
    v2_dataset_ingest_pack_key, v2_dataset_staging_attempt_key, v2_dataset_standalone_blob_key,
    v2_ingest_pack_key, v2_standalone_blob_key, validate_ed25519_verify_public_key,
    validate_physical_root_slug, verify_pack_header, verify_pack_trailer, verify_recovered_footer,
};
use serde::Deserialize;
use sha2::{Digest as _, Sha256};

#[derive(Deserialize)]
struct GoldenFile {
    schema: String,
    codec: String,
    frame_plaintext_bytes: u64,
    frame_ciphertext_bytes: u64,
    master_key_b64: String,
    expected_key_id_hex: String,
    vectors: Vec<GoldenVector>,
}

#[derive(Deserialize)]
struct GoldenVector {
    name: String,
    object_kind: String,
    plaintext: PlaintextSpec,
    plaintext_bytes: usize,
    plaintext_sha256: String,
    expected_opaque_name: String,
    expected_salt_hex: String,
    expected_header_hex: String,
    expected_encoded_bytes: usize,
    expected_cipher_sha256: String,
    expected_ciphertext_hex: Option<String>,
    #[serde(default)]
    range_checks: Vec<RangeCheck>,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum PlaintextSpec {
    Hex { hex: String },
    LcgU8 { length: usize, seed: String },
}

#[derive(Deserialize)]
struct RangeCheck {
    start: u64,
    end: u64,
    expected_sha256: String,
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn synthesize_plaintext(spec: &PlaintextSpec) -> Vec<u8> {
    match spec {
        PlaintextSpec::Hex { hex: encoded } => hex::decode(encoded).expect("valid hex"),
        PlaintextSpec::LcgU8 { length, seed } => {
            let mut out = vec![0_u8; *length];
            let mut state: u64 = seed.parse().expect("u64 seed");
            for byte in &mut out {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                *byte = u8::try_from(state >> 56).expect("high byte");
            }
            out
        }
    }
}

#[test]
fn carrenc1_matches_webcrypto_golden_vectors_bit_for_bit() {
    let raw = include_str!("../../../contracts/backup/carrenc1-golden-vectors-v1.json");
    let doc: GoldenFile = serde_json::from_str(raw).expect("parse golden vectors");
    assert_eq!(doc.schema, "carrack-carrenc1-golden-vectors/v1");
    assert_eq!(doc.codec, "aead-framed/v1");
    assert_eq!(
        doc.frame_plaintext_bytes,
        CARRENC1_FRAME_PLAINTEXT_BYTES_U64
    );
    assert_eq!(doc.frame_ciphertext_bytes, CARRENC1_FRAME_CIPHERTEXT_BYTES);

    let master = ArchiveMasterKey::from_base64(&doc.master_key_b64).expect("master key");
    assert_eq!(master.key_id_hex(), doc.expected_key_id_hex);

    for vector in &doc.vectors {
        let plaintext = synthesize_plaintext(&vector.plaintext);
        assert_eq!(plaintext.len(), vector.plaintext_bytes, "{}", vector.name);
        let pt_sha = sha256_hex(&plaintext);
        assert_eq!(pt_sha, vector.plaintext_sha256, "{}", vector.name);

        let opaque = master
            .derive_opaque_name(&vector.object_kind, &pt_sha)
            .expect("opaque name");
        assert_eq!(opaque, vector.expected_opaque_name, "{}", vector.name);

        let (header, ciphertext) = encrypt_carrenc1_bytes(&master, &plaintext).expect("encrypt");
        assert_eq!(
            hex::encode(header.salt),
            vector.expected_salt_hex,
            "{}: salt",
            vector.name
        );
        assert_eq!(
            hex::encode(header.encode()),
            vector.expected_header_hex,
            "{}: header",
            vector.name
        );
        assert_eq!(
            ciphertext.len(),
            vector.expected_encoded_bytes,
            "{}: encoded len",
            vector.name
        );
        assert_eq!(
            sha256_hex(&ciphertext),
            vector.expected_cipher_sha256,
            "{}: cipher sha256",
            vector.name
        );
        if let Some(expected_ct) = &vector.expected_ciphertext_hex {
            assert_eq!(
                hex::encode(&ciphertext),
                *expected_ct,
                "{}: exact ciphertext",
                vector.name
            );
        }

        // Deterministic idempotency: encrypting again yields byte-identical output.
        let (header2, ciphertext2) = encrypt_carrenc1_bytes(&master, &plaintext).expect("encrypt2");
        assert_eq!(header, header2);
        assert_eq!(ciphertext, ciphertext2);

        // Full decrypt roundtrip.
        let (decoded_header, recovered) =
            decrypt_carrenc1_bytes(&master, &ciphertext).expect("decrypt");
        assert_eq!(decoded_header, header);
        assert_eq!(recovered, plaintext);

        // O(1) Range decrypt checks fetching ONLY enclosing ciphertext frames.
        for range in &vector.range_checks {
            let span = carrenc1_frame_span_for_plaintext_range(
                range.start,
                range.end,
                header.plaintext_total_bytes,
            )
            .expect("frame span");
            let ct_start = usize::try_from(span.ciphertext_offset).expect("ct start");
            let ct_end = ct_start + usize::try_from(span.ciphertext_length).expect("ct len");
            let slice = decrypt_carrenc1_plaintext_range(
                &master,
                &header,
                &vector.plaintext_sha256,
                header.plaintext_total_bytes,
                range.start,
                range.end,
                &ciphertext[ct_start..ct_end],
            )
            .expect("range decrypt");
            assert_eq!(
                sha256_hex(&slice),
                range.expected_sha256,
                "{}: range [{}..{})",
                vector.name,
                range.start,
                range.end
            );
            let s = usize::try_from(range.start).expect("start");
            let e = usize::try_from(range.end).expect("end");
            assert_eq!(slice, plaintext[s..e]);
        }
    }
}

#[test]
fn carrenc1_exact_encoded_ceiling_and_alignment_math() {
    assert_eq!(carrenc1_frame_count(0), 1);
    assert_eq!(carrenc1_encoded_bytes(0).unwrap(), 80);
    assert_eq!(carrenc1_frame_count(1), 1);
    assert_eq!(carrenc1_frame_count(CARRENC1_FRAME_PLAINTEXT_BYTES_U64), 1);
    assert_eq!(
        carrenc1_encoded_bytes(CARRENC1_FRAME_PLAINTEXT_BYTES_U64).unwrap(),
        CARRENC1_HEADER_BYTES + CARRENC1_FRAME_CIPHERTEXT_BYTES
    );
    assert_eq!(
        carrenc1_frame_count(CARRENC1_FRAME_PLAINTEXT_BYTES_U64 + 1),
        2
    );

    // Exact 1 GiB (Aliyun ceiling) math.
    let one_gib: u64 = 1_073_741_824;
    let max_pt = carrenc1_max_plaintext_for_encoded_ceiling(one_gib).unwrap();
    assert_eq!(max_pt, 1_073_725_376);
    assert_eq!(carrenc1_frame_count(max_pt), 1024);
    assert_eq!(carrenc1_encoded_bytes(max_pt).unwrap(), one_gib);
    assert!(carrenc1_encoded_bytes(max_pt + 1).unwrap() > one_gib);

    // Edge cases around a frame boundary + partial tag space.
    for ceiling in [
        80_u64,
        81,
        CARRENC1_HEADER_BYTES + CARRENC1_FRAME_CIPHERTEXT_BYTES,
        CARRENC1_HEADER_BYTES + CARRENC1_FRAME_CIPHERTEXT_BYTES + 10,
        CARRENC1_HEADER_BYTES + CARRENC1_FRAME_CIPHERTEXT_BYTES + CARRENC1_TAG_BYTES,
        CARRENC1_HEADER_BYTES + CARRENC1_FRAME_CIPHERTEXT_BYTES + CARRENC1_TAG_BYTES + 1,
    ] {
        let p = carrenc1_max_plaintext_for_encoded_ceiling(ceiling).unwrap();
        assert!(carrenc1_encoded_bytes(p).unwrap() <= ceiling);
        assert!(carrenc1_encoded_bytes(p + 1).unwrap() > ceiling);
    }
    assert!(carrenc1_max_plaintext_for_encoded_ceiling(79).is_err());
}

#[test]
fn carrenc1_fail_closed_on_tampering_and_distinct_salts() {
    let master = ArchiveMasterKey::from_bytes([0x42; 32]);
    let other_master = ArchiveMasterKey::from_bytes([0x43; 32]);
    let pt_a = vec![b'A'; 2 * 1_048_560 + 17];
    let mut pt_b = pt_a.clone();
    pt_b[100] ^= 1;

    let (hdr_a, ct_a) = encrypt_carrenc1_bytes(&master, &pt_a).unwrap();
    let (hdr_b, _) = encrypt_carrenc1_bytes(&master, &pt_b).unwrap();
    assert_ne!(
        hdr_a.salt, hdr_b.salt,
        "distinct plaintexts must get distinct salts"
    );

    // Wrong archive master key rejected.
    assert!(matches!(
        decrypt_carrenc1_bytes(&other_master, &ct_a),
        Err(PackError::Corrupt(_))
    ));

    // Reserved header byte flip rejected.
    let mut bad_reserved = ct_a.clone();
    bad_reserved[63] = 1;
    assert!(matches!(
        decrypt_carrenc1_bytes(&master, &bad_reserved),
        Err(PackError::Corrupt(_))
    ));

    // Header plaintext length tampering rejected.
    let mut bad_len = ct_a.clone();
    bad_len[40] ^= 1;
    assert!(matches!(
        decrypt_carrenc1_bytes(&master, &bad_len),
        Err(PackError::Corrupt(_))
    ));

    // Swapping frame 0 and frame 1 rejected by AAD/nonce frame_index binding.
    let mut swapped = ct_a.clone();
    let f0 = 64..64 + 1_048_576;
    let f1 = 64 + 1_048_576..64 + 2 * 1_048_576;
    let tmp = swapped[f0.clone()].to_vec();
    let f1_bytes = swapped[f1.clone()].to_vec();
    swapped[f0].copy_from_slice(&f1_bytes);
    swapped[f1].copy_from_slice(&tmp);
    assert!(matches!(
        decrypt_carrenc1_bytes(&master, &swapped),
        Err(PackError::Corrupt(_))
    ));

    // Truncated trailing frame rejected.
    assert!(matches!(
        decrypt_carrenc1_bytes(&master, &ct_a[..ct_a.len() - 1]),
        Err(PackError::Corrupt(_))
    ));
}

#[test]
fn streaming_frame_api_enforces_sealed_digest_monotonicity_and_bounds() {
    let master = ArchiveMasterKey::from_bytes([0x77; 32]);
    let mut pt = vec![0xab; 2 * 1_048_560 + 25];
    pt[1_048_560..2 * 1_048_560].fill(0xbc);
    pt[2 * 1_048_560..].fill(0xcd);
    let pt_sha = sha256_hex(&pt);
    let pt_len = u64::try_from(pt.len()).unwrap();

    let mem_seal = VerifiedSourceSeal::from_in_memory_bytes(&pt).unwrap();
    let manifest_digest = mem_seal.frame_manifest_digest_hex().to_owned();
    assert_eq!(
        manifest_digest,
        carrenc1_frame_manifest_digest(&pt_sha, pt_len, mem_seal.frame_sha256s()).unwrap()
    );

    // Reject wildcard, weak, comma-list, empty, whitespace, or control HTTP pins.
    for bad_pin in [
        "",
        " ",
        r#""""#,
        "*",
        r#""*""#,
        r#"W/"weak-etag""#,
        r#"w/"weak-etag""#,
        r#""etag-a", "etag-b""#,
        r#" "leading-space""#,
        r#""trailing-space" "#,
        "etag\nbad",
        "etag\0bad",
    ] {
        assert!(
            VerifiedSourceSeal::from_pinned_frame_manifest(
                &pt_sha,
                pt_len,
                bad_pin,
                mem_seal.frame_sha256s().to_vec(),
                &manifest_digest,
            )
            .is_err(),
            "weak or invalid pin {bad_pin:?} must be rejected"
        );
    }

    // Wrong frame digest count or mismatched commitment digest MUST fail at construction!
    assert!(
        VerifiedSourceSeal::from_pinned_frame_manifest(
            &pt_sha,
            pt_len,
            r#""etag-v1-immutable""#,
            mem_seal.frame_sha256s()[..2].to_vec(),
            &manifest_digest,
        )
        .is_err()
    );

    let mut cursor = std::io::Cursor::new(&pt);
    let seal = VerifiedSourceSeal::from_reader(&mut cursor, r#""etag-v1-immutable""#).unwrap();
    assert_eq!(seal.plaintext_sha256_hex(), pt_sha);
    assert_eq!(seal.plaintext_total_bytes(), pt_len);
    assert_eq!(seal.immutable_source_pin(), r#""etag-v1-immutable""#);
    assert_eq!(seal.frame_sha256s(), mem_seal.frame_sha256s());
    assert_eq!(seal.frame_manifest_digest_hex(), manifest_digest);

    let mut enc = master.start_stream_encryption(seal).unwrap();
    let header = enc.header().clone();
    let other_master = ArchiveMasterKey::from_bytes([0x88; 32]);
    assert!(CarrencFrameDecryptor::new(&other_master, header.clone()).is_err());

    // Stream output MUST be bit-for-bit identical to the fast-path encrypt_carrenc1_bytes!
    let (fast_header, fast_ct) = encrypt_carrenc1_bytes(&master, &pt).unwrap();
    assert_eq!(header, fast_header);
    let mut streamed_ct = Vec::with_capacity(fast_ct.len());
    streamed_ct.extend_from_slice(enc.header_bytes());

    // Short interior frame rejected without advancing frame index.
    assert!(enc.encrypt_next_frame(&pt[..100]).is_err());
    assert_eq!(enc.next_frame_index(), 0);
    while let Some(req) = enc.expected_next_frame_request() {
        assert_eq!(req.immutable_source_pin, r#""etag-v1-immutable""#);
        let start = usize::try_from(req.byte_offset).unwrap();
        let ct = enc
            .encrypt_next_frame(&pt[start..start + req.plaintext_len])
            .unwrap();
        streamed_ct.extend_from_slice(&ct);
    }
    assert!(enc.encrypt_next_frame(&[]).is_err());
    assert_eq!(enc.finish().unwrap(), header);
    assert_eq!(streamed_ct, fast_ct);
}

#[test]
fn streaming_wrong_range_drift_and_mismatched_manifest_fail_before_ciphertext() {
    let master = ArchiveMasterKey::from_bytes([0x77; 32]);
    let mut pt_a = vec![0xab; 2 * 1_048_560 + 25];
    pt_a[1_048_560..2 * 1_048_560].fill(0xbc);
    pt_a[2 * 1_048_560..].fill(0xcd);
    let mut pt_b = pt_a.clone();
    pt_b[1_048_560 + 17] ^= 0x17;
    let seal_a = VerifiedSourceSeal::from_in_memory_bytes(&pt_a).unwrap();
    let seal_b = VerifiedSourceSeal::from_in_memory_bytes(&pt_b).unwrap();

    // F4: Combining object A's (plaintext_sha256, frame_manifest_digest) with
    // object B's frame_sha256s MUST fail closed on construction BEFORE any frame
    // or resumed stream can reuse A's (DEK, nonce)!
    assert!(matches!(
        VerifiedSourceSeal::from_pinned_frame_manifest(
            seal_a.plaintext_sha256_hex(),
            seal_a.plaintext_total_bytes(),
            r#""etag-a""#,
            seal_b.frame_sha256s().to_vec(),
            seal_a.frame_manifest_digest_hex(),
        ),
        Err(PackError::Corrupt(_))
    ));
    // Swapping both frame_sha256s AND digest from B while keeping A's sha256 also fails!
    assert!(matches!(
        VerifiedSourceSeal::from_pinned_frame_manifest(
            seal_a.plaintext_sha256_hex(),
            seal_a.plaintext_total_bytes(),
            r#""etag-a""#,
            seal_b.frame_sha256s().to_vec(),
            seal_b.frame_manifest_digest_hex(),
        ),
        Err(PackError::Corrupt(_))
    ));

    // Wrong range (feeding frame 1's bytes at frame 0) fails BEFORE emitting frame 0
    // ciphertext and permanently poisons the encryptor.
    let mut wrong_range = master.start_stream_encryption(seal_a.clone()).unwrap();
    assert!(matches!(
        wrong_range.encrypt_next_frame(&pt_a[1_048_560..2 * 1_048_560]),
        Err(PackError::Corrupt(_))
    ));
    assert_eq!(wrong_range.next_frame_index(), 0);
    assert!(wrong_range.expected_next_frame_request().is_none());
    assert!(wrong_range.encrypt_next_frame(&pt_a[..1_048_560]).is_err());
    assert!(wrong_range.finish().is_err());

    // Non-final single-byte drift at frame 0 fails immediately at frame 0;
    // final-frame drift fails before emitting frame 2.
    let mut drifted_f0 = pt_a.clone();
    drifted_f0[42] ^= 0xff;
    let mut enc0 = master.start_stream_encryption(seal_a.clone()).unwrap();
    assert!(matches!(
        enc0.encrypt_next_frame(&drifted_f0[..1_048_560]),
        Err(PackError::Corrupt(_))
    ));
    assert!(enc0.finish().is_err());

    let mut drifted_f2 = pt_a.clone();
    drifted_f2[2 * 1_048_560 + 5] ^= 0xff;
    let mut enc2 = master.start_stream_encryption(seal_a.clone()).unwrap();
    let _ = enc2.encrypt_next_frame(&drifted_f2[..1_048_560]).unwrap();
    let _ = enc2
        .encrypt_next_frame(&drifted_f2[1_048_560..2 * 1_048_560])
        .unwrap();
    assert!(matches!(
        enc2.encrypt_next_frame(&drifted_f2[2 * 1_048_560..]),
        Err(PackError::Corrupt(_))
    ));
    assert!(enc2.finish().is_err());

    // Resumed monotonic streaming (§5.2) verifies pinned commitment + per-frame
    // digests on resumed frames and rejects drifted resumed frames BEFORE ciphertext.
    let pinned = VerifiedSourceSeal::from_pinned_frame_manifest(
        seal_a.plaintext_sha256_hex(),
        seal_a.plaintext_total_bytes(),
        r#""etag-a""#,
        seal_a.frame_sha256s().to_vec(),
        seal_a.frame_manifest_digest_hex(),
    )
    .unwrap();
    assert!(
        master
            .start_resumed_stream_encryption(pinned.clone(), 3)
            .is_err()
    );
    let mut bad_resumed = master
        .start_resumed_stream_encryption(pinned.clone(), 1)
        .unwrap();
    assert!(matches!(
        bad_resumed.encrypt_next_frame(&pt_b[1_048_560..2 * 1_048_560]),
        Err(PackError::Corrupt(_))
    ));
    assert!(bad_resumed.finish().is_err());

    let (fast_header, fast_ct) = encrypt_carrenc1_bytes(&master, &pt_a).unwrap();
    let mut resumed = master.start_resumed_stream_encryption(pinned, 1).unwrap();
    let req1 = resumed.expected_next_frame_request().unwrap();
    assert_eq!(req1.frame_index, 1);
    assert_eq!(req1.byte_offset, CARRENC1_FRAME_PLAINTEXT_BYTES_U64);
    assert_eq!(req1.plaintext_len, CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE);
    assert_eq!(req1.immutable_source_pin, r#""etag-a""#);
    let f1 = resumed
        .encrypt_next_frame(&pt_a[1_048_560..2 * 1_048_560])
        .unwrap();
    let f2 = resumed.encrypt_next_frame(&pt_a[2 * 1_048_560..]).unwrap();
    assert_eq!(resumed.finish().unwrap(), fast_header);
    assert_eq!(f1, fast_ct[64 + 1_048_576..64 + 2 * 1_048_576]);
    assert_eq!(f2, fast_ct[64 + 2 * 1_048_576..]);
}

#[test]
fn decryptor_header_binding_and_single_frame_range_sink() {
    let master = ArchiveMasterKey::from_bytes([0x77; 32]);
    let mut pt = vec![0xab; 2 * 1_048_560 + 25];
    pt[1_048_560..2 * 1_048_560].fill(0xbc);
    pt[2 * 1_048_560..].fill(0xcd);
    let pt_sha = sha256_hex(&pt);
    let pt_len = u64::try_from(pt.len()).unwrap();
    let (header, full_ct) = encrypt_carrenc1_bytes(&master, &pt).unwrap();
    let f0 = full_ct[64..64 + 1_048_576].to_vec();
    let f1 = full_ct[64 + 1_048_576..64 + 2 * 1_048_576].to_vec();
    let f2 = full_ct[64 + 2 * 1_048_576..].to_vec();

    // Decrypt-only CarrencFrameDecryptor validates exact geometry, bounds,
    // cross-object header binding, and single-frame streaming range sink.
    let dec = master.frame_decryptor(header.clone()).unwrap();
    dec.verify_header_for(&master, &pt_sha, pt_len).unwrap();
    let alt_plaintext = vec![0xcd; pt.len()];
    let alt_sha = sha256_hex(&alt_plaintext);
    let (alt_header, alt_ciphertext) = encrypt_carrenc1_bytes(&master, &alt_plaintext).unwrap();
    assert!(matches!(
        dec.verify_header_for(&master, &alt_sha, pt_len),
        Err(PackError::Corrupt(_))
    ));
    let span = carrenc1_frame_span_for_plaintext_range(0, 64, pt_len).unwrap();
    let ct_start = usize::try_from(span.ciphertext_offset).unwrap();
    let ct_end = ct_start + usize::try_from(span.ciphertext_length).unwrap();
    // Substituting object B's valid header + frames when reading object A MUST fail closed.
    assert!(matches!(
        decrypt_carrenc1_plaintext_range(
            &master,
            &alt_header,
            &pt_sha,
            pt_len,
            0,
            64,
            &alt_ciphertext[ct_start..ct_end],
        ),
        Err(PackError::Corrupt(_))
    ));

    // Multi-frame range streaming sink delivers exact per-frame overlaps without
    // allocating a redundant full-range intermediate copy.
    let multi_start = 1_048_560_u64 - 19;
    let multi_end = 2 * 1_048_560_u64 + 13;
    let multi_span =
        carrenc1_frame_span_for_plaintext_range(multi_start, multi_end, pt_len).unwrap();
    let m_ct_start = usize::try_from(multi_span.ciphertext_offset).unwrap();
    let m_ct_end = m_ct_start + usize::try_from(multi_span.ciphertext_length).unwrap();
    let mut sink_chunks = Vec::new();
    let mut sink_out = Vec::new();
    decrypt_carrenc1_plaintext_range_to_sink(
        &master,
        &header,
        &pt_sha,
        pt_len,
        multi_start,
        multi_end,
        &full_ct[m_ct_start..m_ct_end],
        |chunk| {
            sink_chunks.push(chunk.len());
            sink_out.extend_from_slice(chunk);
            Ok(())
        },
    )
    .unwrap();
    assert_eq!(sink_chunks, vec![19, 1_048_560, 13]);
    assert_eq!(
        sink_out,
        pt[usize::try_from(multi_start).unwrap()..usize::try_from(multi_end).unwrap()]
    );
    let vec_out = decrypt_carrenc1_plaintext_range(
        &master,
        &header,
        &pt_sha,
        pt_len,
        multi_start,
        multi_end,
        &full_ct[m_ct_start..m_ct_end],
    )
    .unwrap();
    assert_eq!(vec_out, sink_out);

    assert_eq!(dec.decrypt_frame(0, &f0).unwrap(), pt[..1_048_560]);
    assert_eq!(
        dec.decrypt_frame(1, &f1).unwrap(),
        pt[1_048_560..2 * 1_048_560]
    );
    assert_eq!(dec.decrypt_frame(2, &f2).unwrap(), pt[2 * 1_048_560..]);
    assert!(dec.decrypt_frame(1, &f0).is_err());
    assert!(dec.decrypt_frame(0, &f2).is_err());
    assert!(dec.decrypt_frame(3, &f2).is_err());
}

#[test]
fn keyring_export_bundle_roundtrip_redaction_and_ed25519_validation() {
    // RFC 8032 Section 7.1 TEST 1 canonical Ed25519 verifying public key.
    let valid_ed25519_b64 = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";
    assert!(validate_ed25519_verify_public_key(valid_ed25519_b64).is_ok());

    // All 8 small-order torsion points MUST be rejected.
    for weak_hex in [
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "0100000000000000000000000000000000000000000000000000000000000000",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // Non-canonical y == p (2^255 - 19)
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        // Non-canonical x == 0 with negative sign bit (y = 1, sign = 1)
        "0100000000000000000000000000000000000000000000000000000000000080",
        // Off-curve y = 2 (x^2 = 3/(4d+1) is a non-residue mod p)
        "0200000000000000000000000000000000000000000000000000000000000000",
    ] {
        let b64 = BASE64_STANDARD.encode(hex::decode(weak_hex).unwrap());
        assert!(
            validate_ed25519_verify_public_key(&b64).is_err(),
            "weak/invalid Ed25519 key {weak_hex} must be rejected"
        );
    }

    let k1 = ArchiveMasterKey::from_bytes([0x11; 32]);
    let k2 = ArchiveMasterKey::from_bytes([0x22; 32]);
    let mut keys = vec![
        ExportedArchiveKey {
            key_id: k1.key_id_hex(),
            key_material_b64: k1.to_base64(),
            created_at_ms: 1_700_000_000_000,
            status: ArchiveKeyStatus::RetiredReadOnly,
        },
        ExportedArchiveKey {
            key_id: k2.key_id_hex(),
            key_material_b64: k2.to_base64(),
            created_at_ms: 1_700_000_100_000,
            status: ArchiveKeyStatus::Active,
        },
    ];
    keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));

    // Debug output must never leak raw key material.
    let debug_str = format!("{:?}", keys[0]);
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains(keys[0].key_material_b64.as_str()));

    let bundle = KeyringExportBundle {
        schema: KEYRING_EXPORT_SCHEMA.to_owned(),
        archive_id: "hyperliquid-mainnet".to_owned(),
        exported_at_ms: 1_700_000_200_000,
        ed25519_verify_public_key_b64: valid_ed25519_b64.to_owned(),
        keys,
    };

    let (canonical, digest) = bundle.encode_canonical().expect("encode keyring");
    let verified = KeyringExportBundle::parse_and_verify_for_archive(
        &canonical,
        "hyperliquid-mainnet",
        valid_ed25519_b64,
    )
    .expect("verify keyring pinned to archive");
    assert_eq!(verified.export_bundle_sha256, digest);

    // Metadata-only key_id_set_digest_from_parts matches bundle digest without secret material.
    let sorted_ids: Vec<&str> = bundle.keys.iter().map(|k| k.key_id.as_str()).collect();
    assert_eq!(
        verified.key_id_set_digest,
        key_id_set_digest_from_parts("hyperliquid-mainnet", valid_ed25519_b64, &sorted_ids)
            .unwrap()
    );
    assert!(
        verified
            .bundle
            .covers_key_ids(&[&k1.key_id_hex(), &k2.key_id_hex()])
    );
    assert!(!verified.bundle.covers_key_ids(&["0000000000000000"]));
    assert_eq!(
        verified
            .bundle
            .resolve_master_key(&k2.key_id_hex())
            .unwrap()
            .key_id_hex(),
        k2.key_id_hex()
    );

    // Wrong trusted archive ID or wrong Ed25519 key fails closed.
    assert!(
        KeyringExportBundle::parse_and_verify_for_archive(
            &canonical,
            "other-archive",
            valid_ed25519_b64,
        )
        .is_err()
    );
    // RFC 8032 TEST 2 pubkey (valid point, different archive key).
    let other_ed25519_b64 = BASE64_STANDARD.encode(
        hex::decode("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c").unwrap(),
    );
    assert!(
        KeyringExportBundle::parse_and_verify_for_archive(
            &canonical,
            "hyperliquid-mainnet",
            &other_ed25519_b64,
        )
        .is_err()
    );

    // Mismatched key_id fails closed.
    let mut bad_bundle = bundle;
    bad_bundle.keys[0].key_id = "0000000000000000".to_owned();
    assert!(bad_bundle.encode_canonical().is_err());
}

#[test]
fn staging_key_contracts_isolate_collectors_and_detect_v2_namespace() {
    let sha = "a".repeat(64);
    assert_eq!(
        v2_collector_ingest_prefix(None, "lightsail-tokyo-01", 4).unwrap(),
        "v2/ingest/lightsail-tokyo-01/4/"
    );
    assert_eq!(
        v2_collector_ingest_prefix(Some("hl-pool/"), "lightsail-tokyo-01", 4).unwrap(),
        "hl-pool/v2/ingest/lightsail-tokyo-01/4/"
    );
    let ingest_key = v2_ingest_pack_key(None, "lightsail-tokyo-01", 4, &sha, "inc01").unwrap();
    assert_eq!(
        ingest_key,
        format!("v2/ingest/lightsail-tokyo-01/4/aa/{sha}-inc01.carrpk")
    );
    assert!(is_v2_staged_object_key(&ingest_key));
    assert!(is_v2_staged_object_key(
        &v2_compacted_pack_key(Some("pool-1"), &sha, "inc02").unwrap()
    ));
    assert!(is_v2_staged_object_key(
        &v2_standalone_blob_key(None, &sha, "inc03").unwrap()
    ));
    // Valid V1 mirror paths including version directories or uppercase V2 MUST NOT match.
    assert!(!is_v2_staged_object_key("raw/segments/2026/file.zst"));
    assert!(!is_v2_staged_object_key("raw/v2_legacy/file.zst"));
    assert!(!is_v2_staged_object_key("raw/api/v2/events.zst"));
    assert!(!is_v2_staged_object_key("V2/ingest/legacy.zst"));
    assert!(!is_v2_staged_object_key("pool-1/V2/packs/legacy.zst"));

    // Pool prefix MUST NOT contain reserved v2 segment (prevents nested overlapping grants).
    for bad_pool in ["v2", "V2", "v2/ingest/exec-a/1", "pool/v2", "pool/V2/sub"] {
        assert!(
            v2_collector_ingest_prefix(Some(bad_pool), "exec-b", 1).is_err(),
            "pool_prefix {bad_pool} must be rejected"
        );
    }
    assert!(v2_collector_ingest_prefix(None, "../escape", 1).is_err());
    assert!(v2_collector_ingest_prefix(None, "exec-1", 0).is_err());
}

#[test]
fn sans_io_pack_verifier_validates_header_trailer_and_streaming_footer() {
    let mut header = [0_u8; 32];
    header[..8].copy_from_slice(b"CARRPKV2");
    header[8..10].copy_from_slice(&2_u16.to_le_bytes());
    header[10..12].copy_from_slice(&32_u16.to_le_bytes());
    verify_pack_header(&header).expect("valid header");

    let mut bad_header = header;
    bad_header[31] = 1;
    assert!(verify_pack_header(&bad_header).is_err());

    let member_body = b"hello-carrpkv2-sans-io";
    let member_len = u64::try_from(member_body.len()).unwrap();
    let footer = PackFooter {
        schema: RAW_PACK_FOOTER_SCHEMA.to_owned(),
        format_revision: RAW_PACK_FORMAT_REVISION.to_owned(),
        header_bytes: RAW_PACK_HEADER_BYTES,
        member_bytes: member_len,
        members: vec![PackFooterMember {
            logical_member_id: "member-1".to_owned(),
            logical_path_digest: "b".repeat(64),
            offset: RAW_PACK_HEADER_BYTES,
            length: member_len,
            sha256: sha256_hex(member_body),
            encoding: None,
        }],
    };
    let footer_bytes = serde_json::to_vec(&footer).unwrap();
    let footer_sha = sha256_hex(&footer_bytes);
    let footer_offset = RAW_PACK_HEADER_BYTES + member_len;
    let footer_len = u64::try_from(footer_bytes.len()).unwrap();
    let pack_bytes = footer_offset + footer_len + RAW_PACK_TRAILER_BYTES;

    let mut trailer = [0_u8; 96];
    trailer[..8].copy_from_slice(b"CARRTRL2");
    trailer[8..10].copy_from_slice(&2_u16.to_le_bytes());
    trailer[10..12].copy_from_slice(&96_u16.to_le_bytes());
    trailer[16..24].copy_from_slice(&footer_offset.to_le_bytes());
    trailer[24..32].copy_from_slice(&footer_len.to_le_bytes());
    trailer[32..40].copy_from_slice(&pack_bytes.to_le_bytes());
    trailer[40..72].copy_from_slice(&hex::decode(&footer_sha).unwrap());

    let decoded = verify_pack_trailer(&trailer, pack_bytes, WORKER_MAX_RECOVERY_FOOTER_BYTES)
        .expect("worker trailer");
    assert_eq!(decoded.footer_sha256, footer_sha);
    assert!(verify_pack_trailer(&trailer, pack_bytes, footer_len - 1).is_err());
    assert!(verify_pack_trailer(&trailer, pack_bytes + 1, HOST_MAX_RECOVERY_FOOTER_BYTES).is_err());

    // Stream footer in tiny 7-byte chunks (< 1 KiB RAM).
    let mut streaming = StreamingFooterVerifier::new(&decoded);
    for chunk in footer_bytes.chunks(7) {
        streaming.update(chunk).expect("update chunk");
    }
    assert_eq!(streaming.finish().expect("finish"), footer_sha);

    // Extra byte overflows streaming verifier fail-closed.
    let mut overflow_stream = StreamingFooterVerifier::new(&decoded);
    overflow_stream.update(&footer_bytes).expect("exact footer");
    assert!(overflow_stream.update(&[0]).is_err());

    // Full sans-IO footer parse + canonical check.
    let recovered = verify_recovered_footer(&footer_bytes, &decoded).expect("verify footer");
    assert_eq!(recovered.footer.members.len(), 1);
    assert_eq!(recovered.pack_bytes, pack_bytes);

    // Non-canonical whitespace JSON fails closed.
    let pretty = serde_json::to_vec_pretty(&footer).unwrap();
    assert!(verify_recovered_footer(&pretty, &decoded).is_err());
}

#[test]
fn dataset_physical_root_slug_and_dual_layout_v2_fence() {
    validate_physical_root_slug("hl-mainnet-node-data").expect("valid slug");
    validate_physical_root_slug("a").expect("1-char slug");
    validate_physical_root_slug(&"a".repeat(63)).expect("63-char slug");
    for bad in [
        "",
        "v2",
        ".",
        "..",
        "-leading-dash",
        "_leading-underscore",
        "UpperCase",
        "with/slash",
        "with:colon",
        "with space",
        &"a".repeat(64),
    ] {
        assert!(
            validate_physical_root_slug(bad).is_err(),
            "slug [{bad}] should fail validation"
        );
    }

    assert_eq!(
        canonical_physical_root_slug("hl-mainnet-node-data").expect("verbatim"),
        "hl-mainnet-node-data"
    );
    let legacy_slug = canonical_physical_root_slug("Legacy/Archive:0095").expect("hashed slug");
    assert!(legacy_slug.starts_with("arch-"));
    assert_eq!(legacy_slug.len(), 21);
    validate_physical_root_slug(&legacy_slug).expect("derived slug is valid");
    assert_eq!(
        canonical_physical_root_slug("Legacy/Archive:0095").expect("deterministic"),
        legacy_slug
    );
    assert!(canonical_physical_root_slug("").is_err());
    assert!(canonical_physical_root_slug("   ").is_err());
    assert!(canonical_physical_root_slug("bad\0nul").is_err());
    assert!(canonical_physical_root_slug(&"x".repeat(129)).is_err());

    let sha = "ab".repeat(32);
    let ds_prefix =
        v2_dataset_collector_ingest_prefix(None, "hl-main", "collector-01", 3).expect("prefix");
    assert_eq!(ds_prefix, "v2/datasets/hl-main/ingest/collector-01/3/");
    let ds_pool_prefix =
        v2_dataset_collector_ingest_prefix(Some("apac-pool"), "hl-main", "collector-01", 3)
            .expect("pool prefix");
    assert_eq!(
        ds_pool_prefix,
        "apac-pool/v2/datasets/hl-main/ingest/collector-01/3/"
    );
    let ds_ingest = v2_dataset_ingest_pack_key(
        Some("apac-pool"),
        "hl-main",
        "collector-01",
        3,
        &sha,
        "inc-7",
    )
    .expect("ingest key");
    let ds_pack =
        v2_dataset_compacted_pack_key(Some("apac-pool"), "hl-main", &sha, "inc-8").expect("pack");
    let ds_blob = v2_dataset_standalone_blob_key(None, "hl-main", &sha, "inc-9").expect("blob");
    assert_eq!(
        v2_archive_sink_dataset_root(Some("carrack-root"), "hl-main").expect("sink root"),
        "carrack-root/v2/datasets/hl-main/"
    );

    // Dual-layout V1 fence MUST match BOTH Phase 1 and Phase 2a per-dataset keys
    // (bare and pool-prefixed), while excluding ordinary V1 paths and uppercase V2.
    for fenced in [
        ds_ingest.as_str(),
        ds_pack.as_str(),
        ds_blob.as_str(),
        "v2/datasets/hl-main/ingest/exec-1/1/aa/pack.carrpk",
        "v2/datasets/hl-main/packs/aa/pack.carrpk",
        "v2/datasets/hl-main/blobs/aa/blob",
        "pool-a/v2/datasets/hl-main/ingest/exec-1/1/aa/pack.carrpk",
        "pool-a/v2/datasets/hl-main/packs/aa/pack.carrpk",
        "pool-a/v2/datasets/hl-main/blobs/aa/blob",
    ] {
        assert!(
            is_v2_staged_object_key(fenced),
            "expected dual-layout fence match for [{fenced}]"
        );
    }
    for allowed_v1 in [
        "raw/api/v2/datasets/info.json",
        "V2/datasets/hl-main/ingest/exec-1/1/aa/pack.carrpk",
        "pool-a/V2/datasets/hl-main/packs/aa/pack.carrpk",
        "v2/datasets/ingest/not-a-dataset-slug.json",
        "raw/upload-sets/v2-manifest.json",
    ] {
        assert!(
            !is_v2_staged_object_key(allowed_v1),
            "unexpected dual-layout fence match for [{allowed_v1}]"
        );
    }
}

#[test]
fn v2_attempt_unique_staging_and_ciphertext_keys_stay_fenced_and_isolated() {
    let bare_staging_prefix =
        v2_dataset_collector_staging_attempts_prefix(None, "hl-main", "collector-01", 4)
            .expect("bare staging prefix");
    assert_eq!(
        bare_staging_prefix,
        "v2/datasets/hl-main/ingest/collector-01/4/attempts/"
    );
    let bare_staging_key = v2_dataset_staging_attempt_key(
        None,
        "hl-main",
        "collector-01",
        4,
        "att-01j9abc",
        "pack-0001.carrpk",
    )
    .expect("bare staging key");
    assert_eq!(
        bare_staging_key,
        "v2/datasets/hl-main/ingest/collector-01/4/attempts/att-01j9abc/pack-0001.carrpk"
    );

    let pooled_staging_key = v2_dataset_staging_attempt_key(
        Some("apac-pool"),
        "hl-main",
        "collector-01",
        4,
        "att-01j9abd",
        "pack-0001.carrpk",
    )
    .expect("pooled staging key");
    assert_eq!(
        pooled_staging_key,
        "apac-pool/v2/datasets/hl-main/ingest/collector-01/4/attempts/att-01j9abd/pack-0001.carrpk"
    );
    assert_ne!(bare_staging_key, pooled_staging_key);

    let cipher_prefix =
        v2_dataset_ciphertext_attempts_prefix(Some("apac-pool"), "hl-main").expect("cipher prefix");
    assert_eq!(
        cipher_prefix,
        "apac-pool/v2/datasets/hl-main/packs/attempts/"
    );

    let cipher_key_a = v2_dataset_ciphertext_attempt_key(None, "hl-main", "att-01j9abc", "mpu-01")
        .expect("cipher key a");
    let cipher_key_b = v2_dataset_ciphertext_attempt_key(None, "hl-main", "att-01j9abc", "mpu-02")
        .expect("cipher key b");
    let pooled_cipher_key =
        v2_dataset_ciphertext_attempt_key(Some("apac-pool"), "hl-main", "att-01j9abc", "mpu-01")
            .expect("pooled cipher key");
    assert_eq!(
        cipher_key_a,
        "v2/datasets/hl-main/packs/attempts/att-01j9abc/mpu-01.carrenc1"
    );
    assert_ne!(cipher_key_a, cipher_key_b);

    for key in [
        bare_staging_key.as_str(),
        pooled_staging_key.as_str(),
        cipher_key_a.as_str(),
        cipher_key_b.as_str(),
        pooled_cipher_key.as_str(),
    ] {
        assert!(
            is_v2_staged_object_key(key),
            "attempt key [{key}] must be protected by the V1 retention fence"
        );
    }

    for bad in [
        "",
        ".",
        "..",
        "a/b",
        "att with space",
        "att\x00",
        &"x".repeat(129),
    ] {
        assert!(
            v2_dataset_staging_attempt_key(None, "hl-main", "collector-01", 4, bad, "pack.carrpk")
                .is_err(),
            "bad attempt_id [{bad}] must be rejected"
        );
        assert!(
            v2_dataset_staging_attempt_key(None, "hl-main", "collector-01", 4, "att-1", bad)
                .is_err(),
            "bad object_name [{bad}] must be rejected"
        );
        assert!(
            v2_dataset_ciphertext_attempt_key(None, "hl-main", "att-1", bad).is_err(),
            "bad physical_upload_id [{bad}] must be rejected"
        );
    }
}

fn build_synthetic_carrpkv2(members: &[(&str, &str, Vec<u8>)]) -> (Vec<u8>, FrozenPackManifest) {
    let mut header = [0_u8; 32];
    header[..8].copy_from_slice(b"CARRPKV2");
    header[8..10].copy_from_slice(&2_u16.to_le_bytes());
    header[10..12].copy_from_slice(&32_u16.to_le_bytes());

    let mut pack = Vec::new();
    pack.extend_from_slice(&header);

    let mut footer_members = Vec::with_capacity(members.len());
    let mut frozen_members = Vec::with_capacity(members.len());
    let mut member_bytes = 0_u64;
    for (member_id, logical_path, body) in members {
        let offset = u64::try_from(pack.len()).expect("pack offset");
        let length = u64::try_from(body.len()).expect("body length");
        let sha256 = hex::encode(Sha256::digest(body));
        let path_digest = hex::encode(Sha256::digest(logical_path.as_bytes()));
        pack.extend_from_slice(body);
        footer_members.push(PackFooterMember {
            logical_member_id: (*member_id).to_owned(),
            logical_path_digest: path_digest.clone(),
            offset,
            length,
            sha256: sha256.clone(),
            encoding: None,
        });
        frozen_members.push(FrozenPackMember {
            logical_member_id: (*member_id).to_owned(),
            logical_path_digest: path_digest,
            length,
            sha256,
            encoding: None,
        });
        member_bytes += length;
    }

    let footer_offset = u64::try_from(pack.len()).expect("footer offset");
    let footer = PackFooter {
        schema: RAW_PACK_FOOTER_SCHEMA.to_owned(),
        format_revision: RAW_PACK_FORMAT_REVISION.to_owned(),
        header_bytes: RAW_PACK_HEADER_BYTES,
        member_bytes,
        members: footer_members,
    };
    let footer_bytes_vec = serde_json::to_vec(&footer).expect("canonical footer json");
    let footer_bytes_len = u64::try_from(footer_bytes_vec.len()).expect("footer len");
    let footer_sha256_raw = Sha256::digest(&footer_bytes_vec);
    pack.extend_from_slice(&footer_bytes_vec);

    let total_pack_bytes = u64::try_from(pack.len()).expect("pack len") + RAW_PACK_TRAILER_BYTES;
    let mut trailer = [0_u8; 96];
    trailer[..8].copy_from_slice(b"CARRTRL2");
    trailer[8..10].copy_from_slice(&2_u16.to_le_bytes());
    trailer[10..12].copy_from_slice(&96_u16.to_le_bytes());
    trailer[16..24].copy_from_slice(&footer_offset.to_le_bytes());
    trailer[24..32].copy_from_slice(&footer_bytes_len.to_le_bytes());
    trailer[32..40].copy_from_slice(&total_pack_bytes.to_le_bytes());
    trailer[40..72].copy_from_slice(&footer_sha256_raw);
    pack.extend_from_slice(&trailer);

    let pack_sha256 = hex::encode(Sha256::digest(&pack));
    let manifest = FrozenPackManifest {
        wire_version: None,
        expected_pack_bytes: total_pack_bytes,
        expected_pack_sha256: pack_sha256,
        members: frozen_members,
    };
    (pack, manifest)
}

#[test]
fn e2_parallel_part_planner_matches_monolithic_carrenc1_across_all_edge_shapes() {
    let master_key = ArchiveMasterKey::from_bytes([0x42_u8; 32]);
    let frame_plain = CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE;

    // Covers all 5 E2 shapes: empty, short-tail, exact-multiple, split-frame, header-only parts.
    let cases: &[(&str, usize, &[u64])] = &[
        ("empty", 0, &[16, 32, 64, 80, 1024]),
        ("short_tail_1b", 1, &[32, 64, 65, 81]),
        ("header_only_and_split_small", 256, &[32, 64, 100, 336]),
        (
            "exact_single_frame",
            frame_plain,
            &[262_144, 524_288, 1_048_576, 2_000_000],
        ),
        (
            "split_frame_plus_short_tail",
            frame_plain + 37,
            &[300_000, 524_288, 1_048_576],
        ),
        (
            "exact_two_frames",
            frame_plain * 2,
            &[700_000, 1_048_576, 1_500_000],
        ),
    ];

    for &(label, plain_len, part_sizes) in cases {
        let plaintext: Vec<u8> = (0..plain_len)
            .map(|i| u8::try_from((i * 31 + 17) % 251).expect("byte"))
            .collect();
        let (expected_header, expected_cipher) =
            encrypt_carrenc1_bytes(&master_key, &plaintext).expect("monolithic encrypt");
        let source_seal = VerifiedSourceSeal::from_in_memory_bytes(&plaintext).expect("seal");
        let session =
            CarrencExternalEncryptSession::new(&master_key, source_seal).expect("external session");
        assert_eq!(session.header(), &expected_header);

        for &part_size in part_sizes {
            let parts =
                plan_carrenc1_cipher_parts(u64::try_from(plain_len).expect("len"), part_size)
                    .expect("part plan");
            assert!(!parts.is_empty(), "{label} part_size={part_size}");
            if part_size <= CARRENC1_HEADER_BYTES {
                assert!(
                    parts[0].header_slice.is_some() && parts[0].frame_slices.is_empty(),
                    "expected header-only first part for {label} part_size={part_size}"
                );
            }

            // Independently render each part from only its planned header/frame slices.
            let mut reassembled = Vec::with_capacity(expected_cipher.len());
            let mut expected_offset = 0_u64;
            for (idx, part) in parts.iter().enumerate() {
                assert_eq!(part.part_number, u16::try_from(idx + 1).expect("part num"));
                assert_eq!(part.ciphertext_offset, expected_offset);
                let mut part_bytes =
                    Vec::with_capacity(usize::try_from(part.ciphertext_len).expect("part len"));
                if let Some((h_start, h_end)) = part.header_slice {
                    part_bytes.extend_from_slice(&session.header_bytes()[h_start..h_end]);
                }
                for slice in &part.frame_slices {
                    let start = usize::try_from(slice.plaintext_offset).expect("plain start");
                    let end = start + slice.plaintext_len;
                    let frame_ct = session
                        .encrypt_frame_native(slice.frame_index, &plaintext[start..end])
                        .expect("encrypt frame");
                    part_bytes.extend_from_slice(
                        &frame_ct[slice.cipher_slice_start..slice.cipher_slice_end],
                    );
                }
                assert_eq!(
                    u64::try_from(part_bytes.len()).expect("rendered len"),
                    part.ciphertext_len,
                    "{label} part_size={part_size} part={}",
                    part.part_number
                );
                reassembled.extend_from_slice(&part_bytes);
                expected_offset += part.ciphertext_len;
            }
            assert_eq!(
                reassembled, expected_cipher,
                "bit-for-bit parity mismatch for {label} part_size={part_size}"
            );
            let (_, decrypted) =
                decrypt_carrenc1_bytes(&master_key, &reassembled).expect("decrypt reassembled");
            assert_eq!(decrypted, plaintext);
        }
    }

    assert!(plan_carrenc1_cipher_parts(128, 0).is_err());
    assert!(plan_carrenc1_cipher_parts(CARRENC1_FRAME_PLAINTEXT_BYTES_U64, 32).is_err());
}

#[test]
fn r3_fused_pack_seal_encrypt_matches_monolithic_across_chunk_sizes() {
    let master_key = ArchiveMasterKey::from_bytes([0x9a_u8; 32]);
    let member_a: Vec<u8> = (0..600_000)
        .map(|i| u8::try_from((i * 13 + 7) % 256).expect("byte"))
        .collect();
    let member_b: Vec<u8> = (0..650_000)
        .map(|i| u8::try_from((i * 29 + 3) % 256).expect("byte"))
        .collect();
    let (pack, manifest) = build_synthetic_carrpkv2(&[
        ("mem-001", "2026/12/01/batch-a.zst", member_a),
        ("mem-002", "2026/12/01/batch-b.zst", member_b),
    ]);
    assert!(pack.len() > CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE);

    let (expected_header, expected_cipher) =
        encrypt_carrenc1_bytes(&master_key, &pack).expect("monolithic encrypt");
    let expected_cipher_sha = hex::encode(Sha256::digest(&expected_cipher));

    // Stream through FusedSealEncryptCoordinator in varied chunk sizes (including odd & 4 MiB BYOB).
    for chunk_size in [17_usize, 65_536, 1_048_560, 4 * 1024 * 1024] {
        let source_seal = VerifiedSourceSeal::from_in_memory_bytes(&pack).expect("seal");
        let mut coord = FusedSealEncryptCoordinator::new(
            &master_key,
            "pack",
            manifest.clone(),
            source_seal,
            MAX_CLOUDFLARE_SEAL_PACK_BYTES,
            WORKER_MAX_RECOVERY_FOOTER_BYTES,
        )
        .expect("coordinator");
        let mut emitted = Vec::with_capacity(expected_cipher.len());
        emitted.extend_from_slice(coord.header_bytes());

        for chunk in pack.chunks(chunk_size) {
            let frames = coord.push_plaintext_chunk(chunk).expect("push chunk");
            for frame in frames {
                let frame_index = frame.spec().frame_index();
                let ct = coord
                    .session()
                    .encrypt_frame_native(frame_index, frame.plaintext())
                    .expect("encrypt frame");
                coord
                    .record_ciphertext_frame(frame_index, &ct)
                    .expect("record cipher frame");
                emitted.extend_from_slice(&ct);
            }
        }
        let receipt = coord.finish().expect("finish fused pass");
        assert_eq!(emitted, expected_cipher);
        assert_eq!(receipt.header, expected_header);
        assert_eq!(receipt.cipher_sha256, expected_cipher_sha);
        assert_eq!(
            receipt.verified_pack_seal.pack_sha256,
            manifest.expected_pack_sha256
        );
        assert_eq!(receipt.verified_pack_seal.member_count, 2);
        assert_eq!(receipt.verified_pack_seal.member_bytes, 1_250_000);
        assert_eq!(receipt.frame_sha256s.len(), 2);
    }
}

#[test]
fn r3_pack_seal_verifier_rejects_tamper_oversize_and_truncation() {
    let member_a: Vec<u8> = (0..600_000)
        .map(|i| u8::try_from((i * 13 + 7) % 256).expect("byte"))
        .collect();
    let member_b: Vec<u8> = (0..650_000)
        .map(|i| u8::try_from((i * 29 + 3) % 256).expect("byte"))
        .collect();
    let (pack, manifest) = build_synthetic_carrpkv2(&[
        ("mem-001", "2026/12/01/batch-a.zst", member_a),
        ("mem-002", "2026/12/01/batch-b.zst", member_b),
    ]);

    // E3: pack exceeding max_pack_bytes fails closed up front.
    assert!(
        StreamingPackSealVerifier::new(
            manifest.clone(),
            manifest.expected_pack_bytes - 1,
            WORKER_MAX_RECOVERY_FOOTER_BYTES,
        )
        .is_err()
    );

    // R3 tamper 1: flip 1 byte in member 0 body -> fails immediately on member 0 boundary.
    let mut bad_member_pack = pack.clone();
    bad_member_pack[64] ^= 0xff;
    let mut verifier = StreamingPackSealVerifier::new(
        manifest.clone(),
        MAX_CLOUDFLARE_SEAL_PACK_BYTES,
        WORKER_MAX_RECOVERY_FOOTER_BYTES,
    )
    .expect("verifier");
    assert!(verifier.update(&bad_member_pack[..600_100]).is_err());
    assert!(verifier.finish().is_err());

    // R3 tamper 2: wrong frozen member logical_path_digest -> fails on finish.
    let mut wrong_path_manifest = manifest.clone();
    wrong_path_manifest.members[1].logical_path_digest = "00".repeat(32);
    let mut verifier = StreamingPackSealVerifier::new(
        wrong_path_manifest,
        MAX_CLOUDFLARE_SEAL_PACK_BYTES,
        WORKER_MAX_RECOVERY_FOOTER_BYTES,
    )
    .expect("verifier");
    verifier.update(&pack).expect("stream ok until footer");
    assert!(verifier.finish().is_err());

    // R3 tamper 3: wrong whole-pack SHA-256 -> fails on finish.
    let mut wrong_pack_sha = manifest.clone();
    wrong_pack_sha.expected_pack_sha256 = "ff".repeat(32);
    let mut verifier = StreamingPackSealVerifier::new(
        wrong_pack_sha,
        MAX_CLOUDFLARE_SEAL_PACK_BYTES,
        WORKER_MAX_RECOVERY_FOOTER_BYTES,
    )
    .expect("verifier");
    verifier.update(&pack).expect("stream ok until final sha");
    assert!(verifier.finish().is_err());

    // E3 eviction / truncation at header, member, footer, and trailer boundaries.
    for truncate_at in [16_usize, 100, 600_032, pack.len() - 120, pack.len() - 10] {
        let mut verifier = StreamingPackSealVerifier::new(
            manifest.clone(),
            MAX_CLOUDFLARE_SEAL_PACK_BYTES,
            WORKER_MAX_RECOVERY_FOOTER_BYTES,
        )
        .expect("verifier");
        verifier
            .update(&pack[..truncate_at])
            .expect("partial stream valid before EOF");
        assert!(
            verifier.finish().is_err(),
            "truncated pack at {truncate_at} must fail finish"
        );
    }
}

#[test]
fn h4_native_cipher_rejects_cross_session_and_wrong_frame_specs() {
    let key_a = ArchiveMasterKey::from_bytes([0xaa_u8; 32]);
    let key_b = ArchiveMasterKey::from_bytes([0xbb_u8; 32]);
    // Two distinct frames (> 1 MiB) so frame 0 and frame 1 have distinct SHA-256 digests.
    let mut plaintext = vec![0x11_u8; 1_048_560];
    plaintext.extend(vec![0x22_u8; 1_048_560]);
    let seal = VerifiedSourceSeal::from_in_memory_bytes(&plaintext).expect("seal");
    let session_a = CarrencExternalEncryptSession::new(&key_a, seal.clone()).expect("session a");
    let session_b = CarrencExternalEncryptSession::new(&key_b, seal).expect("session b");
    let cipher_a = session_a.to_native_cipher();

    let first_spec = session_a.frame_spec(0).expect("first spec");
    let second_spec = session_a.frame_spec(1).expect("second spec");
    let foreign_spec = session_b.frame_spec(0).expect("foreign spec");
    let frame0 = &plaintext[..first_spec.plaintext_len()];
    let frame1 = &plaintext[1_048_560..1_048_560 + second_spec.plaintext_len()];

    // Happy path works.
    cipher_a
        .encrypt_frame(&first_spec, frame0)
        .expect("matching spec and frame 0 plaintext");
    // Cross-session spec (different header/salt/AAD) MUST fail closed.
    assert!(
        cipher_a.encrypt_frame(&foreign_spec, frame0).is_err(),
        "H4: spec from a different session/header MUST fail closed"
    );
    // Swapped frame plaintext paired with frame 0 spec MUST fail closed before AES-GCM.
    assert!(
        cipher_a.encrypt_frame(&first_spec, frame1).is_err(),
        "H4: frame 1 plaintext paired with frame 0 spec MUST fail closed"
    );
    // Drifted 1-bit plaintext paired with frame 0 spec MUST fail closed before AES-GCM.
    let mut drifted = frame0.to_vec();
    drifted[0] ^= 0x01;
    assert!(
        cipher_a.encrypt_frame(&first_spec, &drifted).is_err(),
        "H4: drifted plaintext MUST fail closed before AES-GCM"
    );
}
