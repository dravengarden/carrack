//! Generates the largest writer-admitted v4 manifests for A6. All data and
//! cryptographic keys are deterministic synthetic test fixtures.

use carrack_backup_pack::{
    ArchiveMasterKey, CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE, CarrencStreamEncryptor,
    FrozenPackManifest, FrozenPackMember, MAX_CLOUDFLARE_SEAL_PACK_BYTES, MAX_V4_MANIFEST_BYTES,
    PackMemberCodec, PackMemberEncoding, PackV4Writer, StreamingPackSealVerifier,
    VerifiedSourceSeal, WORKER_MAX_RECOVERY_FOOTER_BYTES, carrenc1_encoded_bytes,
};
use carrack_cf_data_plane::attempt_grant::{AttemptGrantPayload, sign_attempt_grant};
use carrack_cf_data_plane::crypto_keyring_attestation::encode_issuer_pubkey_hex;
use p256::ecdsa::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read};
use std::path::Path;

const DATASET: &str = "canary-v2-google-001";
const STAGE: &str = "v2/datasets/canary-v2-google-001/ingest/hawk/1/attempts/a6-stage/pack.carrpk";
const CIPHER: &str = "v2/datasets/canary-v2-google-001/packs/attempts/a6-seal/upload.carrenc1";

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn base36(mut n: usize) -> String {
    const DIGITS: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyz";
    let mut chars = Vec::new();
    loop {
        chars.push(DIGITS[n % 36]);
        n /= 36;
        if n == 0 {
            break;
        }
    }
    chars.reverse();
    String::from_utf8(chars).unwrap()
}

fn incompressible(n: usize) -> Vec<u8> {
    let mut seed = 0xf3e2_d1c0_9876_5432u64;
    (0..n)
        .map(|_| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed.to_le_bytes()[0]
        })
        .collect()
}

#[derive(Serialize, Deserialize)]
struct Prepared {
    archive_id: String,
    staging_key: String,
    master_key_b64: String,
    verifier: String,
    manifest: FrozenPackManifest,
    frame_sha256s_hex: Vec<String>,
    frame_manifest_digest_hex: String,
    expected_cipher_sha256: String,
    expected_encoded_bytes: u64,
}

#[expect(
    clippy::too_many_lines,
    reason = "fixture construction, native reread and reference ciphertext remain explicit"
)]
fn prepare(dir: &Path, distribution: &str) {
    assert!(matches!(
        distribution,
        "long-zstd" | "short-mixed" | "short-raw"
    ));
    fs::create_dir_all(dir).unwrap();
    let pack_path = dir.join("pack.carrpk");
    let file = BufWriter::new(File::create(&pack_path).unwrap());
    let mut writer = PackV4Writer::new(file, MAX_CLOUDFLARE_SEAL_PACK_BYTES, 65_536).unwrap();
    let raw = incompressible(if distribution == "long-zstd" {
        20_480
    } else {
        12_288
    });
    let mut plaintext = raw.clone();
    plaintext.resize(raw.len() * 2, 0);
    let mut encoder = zstd::bulk::Compressor::new(3).unwrap();
    encoder
        .set_parameter(zstd::zstd_safe::CParameter::WindowLog(21))
        .unwrap();
    let packed = encoder.compress(&plaintext).unwrap();
    let zstd_encoding = PackMemberEncoding {
        codec: PackMemberCodec::Zstd,
        stored_bytes: packed.len() as u64,
        stored_sha256: Some(digest(&packed)),
    };
    let raw_encoding = PackMemberEncoding {
        codec: PackMemberCodec::Raw,
        stored_bytes: raw.len() as u64,
        stored_sha256: None,
    };
    let zstd_digest = digest(&plaintext);
    let raw_digest = digest(&raw);
    let mut n = 0usize;
    for i in 0..=65_536 {
        let compressed =
            distribution == "long-zstd" || (distribution == "short-mixed" && i % 2 == 0);
        let short = base36(i);
        let id = if distribution == "long-zstd" {
            format!("{short:0>192}")
        } else {
            short
        };
        let (body, sha, len, encoding) = if compressed {
            (&packed, &zstd_digest, plaintext.len(), &zstd_encoding)
        } else {
            (&raw, &raw_digest, raw.len(), &raw_encoding)
        };
        let member = FrozenPackMember {
            logical_member_id: id,
            logical_path_digest: digest(format!("member/{i}").as_bytes()),
            length: len as u64,
            sha256: sha.clone(),
            encoding: Some(encoding.clone()),
        };
        if !writer.try_append(&member, body.as_slice()).unwrap() {
            break;
        }
        n += 1;
    }
    let (file, manifest) = writer.finish().unwrap();
    drop(file.into_inner().unwrap());
    assert_eq!(manifest.wire_version, Some(4));
    let manifest_bytes = u64::try_from(serde_json::to_vec(&manifest).unwrap().len()).unwrap();
    assert!(manifest_bytes <= MAX_V4_MANIFEST_BYTES);
    assert_eq!(manifest.members.len(), n);
    assert!(
        n == 65_536 || manifest_bytes + 4096 >= MAX_V4_MANIFEST_BYTES,
        "not largest permitted manifest"
    );
    assert!(manifest.expected_pack_bytes > 256 * 1024 * 1024);
    let mut verifier = StreamingPackSealVerifier::new_native(
        manifest.clone(),
        MAX_CLOUDFLARE_SEAL_PACK_BYTES,
        WORKER_MAX_RECOVERY_FOOTER_BYTES,
    )
    .unwrap();
    let mut file = BufReader::new(File::open(&pack_path).unwrap());
    let mut verify_buf = vec![0u8; 4 * 1024 * 1024];
    loop {
        let n = file.read(&mut verify_buf).unwrap();
        if n == 0 {
            break;
        }
        verifier.update(&verify_buf[..n]).unwrap();
    }
    let native_seal = verifier.finish().unwrap();
    assert_eq!(native_seal.pack_sha256, manifest.expected_pack_sha256);
    assert_eq!(native_seal.pack_bytes, manifest.expected_pack_bytes);
    let mut file = BufReader::new(File::open(&pack_path).unwrap());
    let seal = VerifiedSourceSeal::from_reader(
        &mut file,
        &format!("sha256:{}", manifest.expected_pack_sha256),
    )
    .unwrap();
    assert_eq!(seal.plaintext_sha256_hex(), manifest.expected_pack_sha256);
    let master = ArchiveMasterKey::from_bytes([0x5a; 32]);
    let mut native = CarrencStreamEncryptor::new(&master, seal.clone(), 0).unwrap();
    let mut digest = Sha256::new_with_prefix(native.header_bytes());
    let mut remaining = manifest.expected_pack_bytes;
    let mut file = BufReader::new(File::open(&pack_path).unwrap());
    let mut buf = vec![0; CARRENC1_FRAME_PLAINTEXT_BYTES_USIZE];
    while remaining != 0 {
        let n = usize::try_from(remaining.min(buf.len() as u64)).unwrap();
        file.read_exact(&mut buf[..n]).unwrap();
        digest.update(native.encrypt_next_frame(&buf[..n]).unwrap());
        remaining -= n as u64;
    }
    native.finish().unwrap();
    let control = SigningKey::from_slice(&[0x22; 32]).unwrap();
    let prepared = Prepared {
        archive_id: DATASET.into(),
        staging_key: STAGE.into(),
        master_key_b64: master.to_base64().to_string(),
        verifier: encode_issuer_pubkey_hex(control.verifying_key()),
        expected_cipher_sha256: hex::encode(digest.finalize()),
        expected_encoded_bytes: carrenc1_encoded_bytes(manifest.expected_pack_bytes).unwrap(),
        manifest,
        frame_sha256s_hex: seal.frame_sha256s().iter().map(hex::encode).collect(),
        frame_manifest_digest_hex: seal.frame_manifest_digest_hex().to_owned(),
    };
    fs::write(
        dir.join("prepared.json"),
        serde_json::to_vec(&prepared).unwrap(),
    )
    .unwrap();
    println!(
        "{}",
        json!({"distribution":distribution,"member_count":n,"manifest_bytes":manifest_bytes,
        "plaintext_bytes":prepared.manifest.expected_pack_bytes,"encoded_bytes":prepared.expected_encoded_bytes,
        "largest_writer_admitted":true})
    );
}

fn grant(dir: &Path, etag: &str, ttl: &str) {
    use carrack_backup_pack::recovery_v2::{
        DataObjectPlanEntry, MemberRange, ObjectPlanEntry, canonical_sha256,
    };

    let prepared: Prepared =
        serde_json::from_slice(&fs::read(dir.join("prepared.json")).unwrap()).unwrap();
    let master = ArchiveMasterKey::from_base64(&prepared.master_key_b64).unwrap();
    let control = SigningKey::from_slice(&[0x22; 32]).unwrap();
    let now = u64::try_from(std::time::UNIX_EPOCH.elapsed().unwrap().as_millis()).unwrap();
    let entry = ObjectPlanEntry::Data(DataObjectPlanEntry {
        ordinal: "D0".into(),
        plaintext_sha256_hex: prepared.manifest.expected_pack_sha256.clone(),
        plaintext_bytes: prepared.manifest.expected_pack_bytes,
        wire_version: 4,
        member_range: MemberRange {
            first_member_ordinal: 0,
            member_count: prepared.manifest.members.len() as u64,
            frozen_manifest_sha256_hex: canonical_sha256(&prepared.manifest).unwrap(),
        },
        frame_manifest_digest_hex: prepared.frame_manifest_digest_hex.clone(),
    });
    let grant = sign_attempt_grant(
        &control,
        AttemptGrantPayload::CryptoSealEncrypt {
            attempt_id: "a6-seal".into(),
            dataset_id: DATASET.into(),
            generation_seq: 1,
            logical_object_id: "D0".into(),
            archive_id: DATASET.into(),
            key_id: master.key_id_hex(),
            cutover_epoch: 1,
            staging_bucket: "carrack-v2-staging-local".into(),
            staging_key: STAGE.into(),
            staging_etag: etag.into(),
            ciphertext_bucket: "carrack-v2-ciphertext-local".into(),
            ciphertext_key: CIPHER.into(),
            plan_binding_digest_hex: entry.plan_binding_digest_hex().unwrap(),
            expected_plaintext_sha256_hex: prepared.manifest.expected_pack_sha256.clone(),
            expected_plaintext_bytes: prepared.manifest.expected_pack_bytes,
            expected_frame_manifest_digest_hex: prepared.frame_manifest_digest_hex,
            expected_pack_wire_version: Some(4),
            require_grant_digest_in_receipt: Some(true),
            frozen_ciphertext_part_bytes: Some(256 * 1024 * 1024),
        },
        now,
        now + ttl.parse::<u64>().unwrap() * 1000,
    )
    .unwrap();
    let doc=serde_json::to_vec(&json!({"grant":grant,"frozen_manifest":prepared.manifest,"object_plan_entry":entry,"frame_sha256s_hex":prepared.frame_sha256s_hex})).unwrap();
    assert!(doc.len() <= 16 * 1024 * 1024);
    std::io::Write::write_all(&mut std::io::stdout().lock(), &doc).unwrap();
}

fn main() {
    let args: Vec<_> = std::env::args().collect();
    match args[1].as_str() {
        "prepare" => prepare(Path::new(&args[2]), &args[3]),
        "grant" => grant(Path::new(&args[2]), &args[3], &args[4]),
        _ => panic!("prepare|grant DIRECTORY ..."),
    }
}
