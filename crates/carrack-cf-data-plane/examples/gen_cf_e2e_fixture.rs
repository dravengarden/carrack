//! Generates deterministic test fixtures (valid `CARRPKV2` pack, `FrozenPackManifest`,
//! `VerifiedSourceSeal` per-frame digests, P-256 keypairs for Control grants, Crypto
//! attestations, and Byte-Mover receipts, AES-256 wrap keys, `KeyringExportBundle`,
//! `OpenListOnline` JWTs, and `K2` key-set digests) for `ops/check-cf-backup-data-plane-workers`.

use std::env;
use std::fs;
use std::path::PathBuf;

use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use carrack_backup_pack::{
    ArchiveKeyStatus, ArchiveMasterKey, ExportedArchiveKey, FrozenPackManifest, FrozenPackMember,
    KEYRING_EXPORT_SCHEMA, KeyringExportBundle, PackFooter, PackFooterMember,
    RAW_PACK_FOOTER_SCHEMA, RAW_PACK_FORMAT_REVISION, RAW_PACK_HEADER_BYTES,
    RAW_PACK_TRAILER_BYTES, VerifiedSourceSeal, encrypt_carrenc1_bytes,
    key_id_set_digest_from_parts,
};
use carrack_cf_data_plane::attempt_grant::{AttemptGrantPayload, sign_attempt_grant};
use carrack_cf_data_plane::auth::aead_seal_secret;
use carrack_cf_data_plane::crypto_keyring_attestation::encode_issuer_pubkey_hex;
use carrack_cf_data_plane::sink_byte_movers::SinkProviderKind;
use p256::ecdsa::SigningKey;
use serde_json::json;
use sha2::{Digest as _, Sha256};

fn build_pack(members: &[(&str, &str, Vec<u8>)]) -> (Vec<u8>, FrozenPackManifest) {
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
        let offset = u64::try_from(pack.len()).expect("offset");
        let length = u64::try_from(body.len()).expect("length");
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
    let footer_json = serde_json::to_vec(&footer).expect("footer json");
    let footer_len = u64::try_from(footer_json.len()).expect("footer len");
    let footer_hash = Sha256::digest(&footer_json);
    pack.extend_from_slice(&footer_json);

    let total_pack_bytes = u64::try_from(pack.len()).expect("pack len") + RAW_PACK_TRAILER_BYTES;
    let mut trailer = [0_u8; 96];
    trailer[..8].copy_from_slice(b"CARRTRL2");
    trailer[8..10].copy_from_slice(&2_u16.to_le_bytes());
    trailer[10..12].copy_from_slice(&96_u16.to_le_bytes());
    trailer[16..24].copy_from_slice(&footer_offset.to_le_bytes());
    trailer[24..32].copy_from_slice(&footer_len.to_le_bytes());
    trailer[32..40].copy_from_slice(&total_pack_bytes.to_le_bytes());
    trailer[40..72].copy_from_slice(&footer_hash);
    pack.extend_from_slice(&trailer);

    let manifest = FrozenPackManifest {
        wire_version: None,
        expected_pack_bytes: total_pack_bytes,
        expected_pack_sha256: hex::encode(Sha256::digest(&pack)),
        members: frozen_members,
    };
    (pack, manifest)
}

fn build_openlist_jwt(sub: &str, aud: &str, exp_seconds: u64, jti: &str) -> String {
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"HS256","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&json!({
            "sub": sub,
            "aud": aud,
            "exp": exp_seconds,
            "jti": jti,
        }))
        .expect("jwt payload"),
    );
    let sig = URL_SAFE_NO_PAD.encode(Sha256::digest(format!("{header}.{payload}")));
    format!("{header}.{payload}.{sig}")
}

const STREAMING_STAGE_KEY: &str =
    "v2/datasets/hl-e2e/staging/attempts/att-e2e-stream-stage/pack.carrpk";

fn write_streaming_fixture(pack_out: &str, meta_out: &str, staging_etag: &str, epoch: &str) {
    let member = (0_usize..17 * 1024 * 1024)
        .map(|i| ((i ^ (i >> 7)) & 255).try_into().expect("byte"))
        .collect();
    let (pack, manifest) = build_pack(&[("stream-member", "synthetic/stream-member", member)]);
    if staging_etag == "prepare" {
        fs::write(pack_out, pack).expect("write streaming pack");
        return;
    }
    let epoch = epoch.parse().expect("cutover epoch");
    let seal = VerifiedSourceSeal::from_in_memory_bytes(&pack).expect("streaming seal");
    let frames: Vec<_> = seal.frame_sha256s().iter().map(hex::encode).collect();
    let signing_key = SigningKey::from_slice(&[0x22; 32]).expect("Control fixture key");
    let master_key = ArchiveMasterKey::from_bytes([0x5a; 32]);
    let (_, ciphertext) = encrypt_carrenc1_bytes(&master_key, &pack).expect("reference ciphertext");
    let issued_at = u64::try_from(
        std::time::UNIX_EPOCH
            .elapsed()
            .expect("system time")
            .as_millis(),
    )
    .expect("issue time");
    let requests: serde_json::Map<_, _> = [
        ("legacy", 8),
        ("one", 256),
        ("bad-etag", 256),
        ("part-failed", 256),
        ("http-200-error", 256),
        ("corrupt", 256),
        ("deny", 256),
    ]
    .into_iter()
    .map(|(case, part_mib)| {
        let attempt_id = format!("att-e2e-stream-{case}");
        let ciphertext_key =
            format!("v2/datasets/hl-e2e/ciphertext/g00000001/attempts/{attempt_id}/pack.carrenc1");
        let grant = sign_attempt_grant(
            &signing_key,
            AttemptGrantPayload::CryptoSealEncrypt {
                attempt_id,
                dataset_id: "hl-e2e".to_owned(),
                generation_seq: 1,
                logical_object_id: "pack-e2e-stream".to_owned(),
                archive_id: "archive/2026-\u{03b1}".to_owned(),
                key_id: master_key.key_id_hex(),
                cutover_epoch: epoch,
                staging_bucket: "carrack-v2-staging-local".to_owned(),
                staging_key: STREAMING_STAGE_KEY.to_owned(),
                staging_etag: staging_etag.to_owned(),
                ciphertext_bucket: "carrack-v2-ciphertext-local".to_owned(),
                ciphertext_key,
                plan_binding_digest_hex: manifest.expected_pack_sha256.clone(),
                expected_plaintext_sha256_hex: manifest.expected_pack_sha256.clone(),
                expected_plaintext_bytes: manifest.expected_pack_bytes,
                expected_frame_manifest_digest_hex: seal.frame_manifest_digest_hex().to_owned(),
                require_grant_digest_in_receipt: Some(true),
                expected_pack_wire_version: None,
                frozen_ciphertext_part_bytes: Some(part_mib * 1024 * 1024),
            },
            issued_at,
            issued_at + 120_000,
        )
        .expect("sign streaming fixture");
        (
            case.to_owned(),
            json!({"grant": grant, "frozen_manifest": manifest, "frame_sha256s_hex": frames}),
        )
    })
    .collect();
    fs::write(
        meta_out,
        serde_json::to_vec(&json!({
            "cipher_sha256": hex::encode(Sha256::digest(&ciphertext)),
            "encoded_bytes": ciphertext.len(),
            "requests": requests,
        }))
        .expect("streaming metadata"),
    )
    .expect("write streaming metadata");
}

fn canary_copy_grant(attempt: &str, key: &str, etag: &str, sha: &str, bytes: &str, revision: u64) {
    let signer = SigningKey::from_slice(&[0x22; 32]).unwrap();
    let now = u64::try_from(std::time::UNIX_EPOCH.elapsed().unwrap().as_millis()).unwrap();
    let grant = sign_attempt_grant(
        &signer,
        AttemptGrantPayload::SinkCopyVerify {
            attempt_id: attempt.into(),
            dataset_id: "canary-v2-google-001".into(),
            generation_seq: 1,
            logical_object_id: "D0".into(),
            repair_seq: 0,
            sink_id: "gdrive-canary".into(),
            provider_kind: SinkProviderKind::GoogleDrive,
            account_id: "gdrive-acct-1".into(),
            grant_id: "gdrive-grant-1".into(),
            endpoint_generation: "gdrive-canary-eg1".into(),
            drive_id: "my_drive".into(),
            root_folder_id: "folder-canary".into(),
            object_prefix: "carrack-v2-canary-".into(),
            remote_object_name: format!("carrack-v2-canary-{attempt}.carrenc1"),
            ciphertext_bucket: "carrack-v2-ciphertext-local".into(),
            ciphertext_key: key.into(),
            ciphertext_etag: etag.into(),
            cipher_sha256_hex: sha.into(),
            encoded_bytes: bytes.parse().unwrap(),
            policy_allows_lookup_verify: false,
            require_grant_digest_in_receipt: Some(true),
            grant_revision: Some(revision),
            frozen_aliyun_part_bytes: None,
            frozen_aliyun_part_stall_timeout_ms: None,
            frozen_gdrive_resumable_chunk_bytes: Some(64 * 1024 * 1024),
            frozen_retry_backoff_base_ms: Some(2_000),
            frozen_retry_backoff_max_ms: Some(30_000),
        },
        now,
        now + 600_000,
    )
    .unwrap();
    println!("{}", json!({"grant":grant}));
}

fn canary_scrub_grant(id: &str, revision: u64) {
    let signer = SigningKey::from_slice(&[0x22; 32]).unwrap();
    let now = u64::try_from(std::time::UNIX_EPOCH.elapsed().unwrap().as_millis()).unwrap();
    let bytes = [b"CARRENC1".as_slice(), &[0x42; 64]].concat();
    let grant = sign_attempt_grant(
        &signer,
        AttemptGrantPayload::SinkScrubVerify {
            scrub_id: id.into(),
            dataset_id: "canary-v2-google-001".into(),
            generation_seq: 1,
            ordinal: "D0".into(),
            account_id: "gdrive-acct-1".into(),
            sink_id: "gdrive-canary".into(),
            endpoint_generation: "gdrive-canary-eg1".into(),
            grant_id: "gdrive-grant-1".into(),
            grant_revision: revision,
            provider_file_id: "scrub-ok".into(),
            head_revision_id: "rev-scrub-ok".into(),
            remote_parent_id: "folder-canary".into(),
            encoded_bytes: bytes.len() as u64,
            cipher_sha256_hex: hex::encode(Sha256::digest(&bytes)),
            mode: carrack_cf_data_plane::attempt_grant::SinkScrubMode::Lookup,
        },
        now,
        now + 600_000,
    )
    .unwrap();
    println!("{}", json!({"grant":grant}));
}

#[expect(
    clippy::too_many_lines,
    reason = "E2E fixture generator builds pack, keys, JWTs, export bundle, and sealed bootstrap in one pass"
)]
fn main() {
    let args: Vec<String> = env::args().collect();
    if let [_, mode, attempt, key, etag, sha, bytes] = args.as_slice()
        && mode == "--canary-copy"
    {
        canary_copy_grant(attempt, key, etag, sha, bytes, 1);
        return;
    }
    if let [_, mode, attempt, key, etag, sha, bytes, revision] = args.as_slice()
        && mode == "--canary-copy"
    {
        canary_copy_grant(attempt, key, etag, sha, bytes, revision.parse().unwrap());
        return;
    }
    if let [_, mode, id, revision] = args.as_slice()
        && mode == "--canary-scrub"
    {
        canary_scrub_grant(id, revision.parse().unwrap());
        return;
    }
    if let [_, mode, pack_out, meta_out, etag, epoch] = args.as_slice()
        && mode == "--streaming"
    {
        write_streaming_fixture(pack_out, meta_out, etag, epoch);
        return;
    }
    if args.len() != 3 {
        eprintln!("usage: gen_cf_e2e_fixture <pack_out_path> <meta_json_out_path>");
        eprintln!(
            "       gen_cf_e2e_fixture --streaming <pack_out_path> <meta_json_out_path> <etag|prepare> <cutover_epoch>"
        );
        std::process::exit(2);
    }
    let pack_out = PathBuf::from(&args[1]);
    let meta_out = PathBuf::from(&args[2]);

    let body_a: Vec<u8> = (0_usize..2048)
        .map(|i| u8::try_from((i * 31 + 7) % 256).expect("byte"))
        .collect();
    let body_b: Vec<u8> = (0_usize..1536)
        .map(|i| u8::try_from((i * 17 + 13) % 256).expect("byte"))
        .collect();
    let (pack_bytes, manifest) = build_pack(&[
        ("m-001", "hl/2026-12-02/part-01.zst", body_a),
        ("m-002", "hl/2026-12-02/part-02.zst", body_b),
    ]);
    fs::write(&pack_out, &pack_bytes).expect("write pack");

    let seal = VerifiedSourceSeal::from_in_memory_bytes(&pack_bytes).expect("seal");
    let frame_sha256s_hex: Vec<String> = seal.frame_sha256s().iter().map(hex::encode).collect();

    let control_grant_priv = [0x22_u8; 32];
    let control_grant_sk = SigningKey::from_slice(&control_grant_priv).expect("control grant p256");
    let control_grant_pub_hex = encode_issuer_pubkey_hex(control_grant_sk.verifying_key());

    let crypto_priv = [0x33_u8; 32];
    let crypto_sk = SigningKey::from_slice(&crypto_priv).expect("crypto p256");
    let crypto_pub_hex = encode_issuer_pubkey_hex(crypto_sk.verifying_key());

    let mover_priv = [0x44_u8; 32];
    let mover_sk = SigningKey::from_slice(&mover_priv).expect("mover p256");
    let mover_pub_hex = encode_issuer_pubkey_hex(mover_sk.verifying_key());

    // Slash-bearing + UTF-8 historical archive_id to verify percent-encoded & JSON-body routes.
    let archive_id = "archive/2026-\u{03b1}";
    let archive_id_url_encoded = "archive%2F2026-%CE%B1";
    let master_key = ArchiveMasterKey::from_bytes([0x55_u8; 32]);
    let key_id = master_key.key_id_hex();
    let ed25519_pub_b64 = STANDARD.encode([0x11_u8; 32]);
    let key_id_set_digest_hex =
        key_id_set_digest_from_parts(archive_id, &ed25519_pub_b64, &[key_id.as_str()])
            .expect("key set digest");
    let drifted_key_id_set_digest_hex = key_id_set_digest_from_parts(
        archive_id,
        &ed25519_pub_b64,
        &["0000000000000000", key_id.as_str()],
    )
    .expect("drifted key set digest");

    let rehydrate_bundle = KeyringExportBundle {
        schema: KEYRING_EXPORT_SCHEMA.to_owned(),
        archive_id: archive_id.to_owned(),
        exported_at_ms: 1_700_000_000_000,
        ed25519_verify_public_key_b64: ed25519_pub_b64.clone(),
        keys: vec![ExportedArchiveKey {
            key_id: key_id.clone(),
            key_material_b64: master_key.to_base64(),
            created_at_ms: 1_700_000_000_000,
            status: ArchiveKeyStatus::Active,
        }],
    };
    let rehydrate_bundle_bytes =
        serde_json::to_vec(&rehydrate_bundle).expect("rehydrate bundle json");
    let rehydrate_bundle_sha256_hex = hex::encode(Sha256::digest(&rehydrate_bundle_bytes));

    let openlist_refresh_jwt_1 =
        build_openlist_jwt("ali-user-e2e", "openlist-online/v1", 4_070_908_800, "r1");
    let openlist_access_jwt_2 =
        build_openlist_jwt("ali-user-e2e", "openlist-online/v1", 4_070_908_800, "a2");
    let openlist_refresh_jwt_2 =
        build_openlist_jwt("ali-user-e2e", "openlist-online/v1", 4_070_908_800, "r2");

    let sink_wrap_key = [0x88_u8; 32];
    let gdrive_creds_json = serde_json::to_vec(&json!({
        "refresh_token": "goog-refresh-1",
        "oauth_client_secret": "csec-g",
    }))
    .expect("gdrive creds json");
    let (sealed_gdrive_b64, sealed_gdrive_nonce_b64) = aead_seal_secret(
        &sink_wrap_key,
        b"carrack-sink-bootstrap-v1:google_drive:acct-gdrive:grant-gdrive-e2e:1",
        &gdrive_creds_json,
    )
    .expect("seal gdrive bootstrap");

    let now_ms = u64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("system time")
            .as_millis(),
    )
    .expect("now_ms");
    let legacy_untracked_aliyun_grant = sign_attempt_grant(
        &control_grant_sk,
        AttemptGrantPayload::SinkCopyVerify {
            attempt_id: "att-e2e-legacy-untracked-ali".to_owned(),
            dataset_id: "hl-e2e".to_owned(),
            generation_seq: 1,
            logical_object_id: "pack-e2e-s3".to_owned(),
            repair_seq: 0,
            sink_id: "aliyun-e2e".to_owned(),
            provider_kind: SinkProviderKind::AliyunDrive,
            account_id: "acct-aliyun".to_owned(),
            grant_id: "grant-aliyun-e2e".to_owned(),
            endpoint_generation: "eg-1".to_owned(),
            drive_id: "ali-drive-e2e".to_owned(),
            root_folder_id: "folder-carrack-aliyun".to_owned(),
            object_prefix: "carrack-v2-".to_owned(),
            remote_object_name: "carrack-v2-legacy-untracked-ali.enc".to_owned(),
            ciphertext_bucket: "carrack-v2-ciphertext-local".to_owned(),
            ciphertext_key:
                "v2/datasets/hl-e2e/ciphertext/g00000001/attempts/att-e2e-seal-s3/pack..v2.carrenc1"
                    .to_owned(),
            ciphertext_etag: "00000000000000000000000000000000".to_owned(),
            cipher_sha256_hex: "0".repeat(64),
            encoded_bytes: 4096,
            policy_allows_lookup_verify: false,
            require_grant_digest_in_receipt: None,
            grant_revision: None,
            frozen_aliyun_part_bytes: None,
            frozen_aliyun_part_stall_timeout_ms: None,
            frozen_gdrive_resumable_chunk_bytes: None,
            frozen_retry_backoff_base_ms: None,
            frozen_retry_backoff_max_ms: None,
        },
        now_ms,
        now_ms + 3_600_000,
    )
    .expect("sign legacy untracked aliyun grant");

    let s3_master_key = ArchiveMasterKey::from_bytes([0x5a_u8; 32]);
    let s3_key_id = s3_master_key.key_id_hex();
    let legacy_untracked_seal_grant = sign_attempt_grant(
        &control_grant_sk,
        AttemptGrantPayload::CryptoSealEncrypt {
            attempt_id: "att-e2e-legacy-untracked-seal".to_owned(),
            dataset_id: "hl-e2e".to_owned(),
            generation_seq: 1,
            logical_object_id: "pack-e2e-s3".to_owned(),
            archive_id: archive_id.to_owned(),
            key_id: s3_key_id.clone(),
            cutover_epoch: 99,
            staging_bucket: "carrack-v2-staging-local".to_owned(),
            staging_key: "v2/datasets/hl-e2e/staging/attempts/att-e2e-legacy-untracked-seal/pack..v2.carrpk"
                .to_owned(),
            staging_etag: "00000000000000000000000000000000".to_owned(),
            ciphertext_bucket: "carrack-v2-ciphertext-local".to_owned(),
            ciphertext_key:
                "v2/datasets/hl-e2e/ciphertext/g00000001/attempts/att-e2e-legacy-untracked-seal/pack..v2.carrenc1"
                    .to_owned(),
            plan_binding_digest_hex: "0".repeat(64),
            expected_plaintext_sha256_hex: seal.plaintext_sha256_hex().to_owned(),
            expected_plaintext_bytes: u64::try_from(pack_bytes.len()).expect("pack len"),
            expected_frame_manifest_digest_hex: seal.frame_manifest_digest_hex().to_owned(),
            require_grant_digest_in_receipt: None,
            expected_pack_wire_version: None,
            frozen_ciphertext_part_bytes: None,
        },
        now_ms,
        now_ms + 3_600_000,
    )
    .expect("sign legacy untracked seal grant");

    // Dedicated Phase 1 scrub credentials are synthetic and sealed with
    // their own account/grant AAD. The local mock supplies a pinned revision.
    let canary_creds = serde_json::to_vec(&json!({
        "refresh_token":"local-canary-refresh","oauth_client_secret":"local-canary-client",
        "access_token":"local-canary-access","access_expires_at_ms":now_ms+3_600_000,
    }))
    .unwrap();
    let (canary_sealed, canary_nonce) = aead_seal_secret(
        &sink_wrap_key,
        b"carrack-sink-bootstrap-v1:google_drive:gdrive-acct-1:gdrive-grant-1:1",
        &canary_creds,
    )
    .unwrap();
    let recovery_fixtures:serde_json::Map<_,_> = [
        ("unknown","canary-refresh-unknown","recover-unknown",2,"local-canary-principal","local-recovered-access"),
        ("wrong-principal","canary-refresh-unknown","recover-wrong",2,"other-principal","local-wrong-principal-access"),
        ("expired","canary-expired-promoted","recover-expired",3,"local-canary-principal","local-recovered-access-2"),
    ].into_iter().map(|(name,op,recovery,base,permission,access)|{
        let aad=format!("carrack-sink-refresh-recovery-v1\0google_drive\0gdrive-acct-1\0gdrive-grant-1\0gdrive-canary-eg1\0{base}\0{op}\0{recovery}\0{permission}\0folder-canary\0local-canary");
        let credentials=serde_json::to_vec(&json!({"refresh_token":"synthetic-new-consent-refresh",
            "access_token":access,"access_expires_at_ms":now_ms+3_600_000})).unwrap();
        let (sealed,nonce)=aead_seal_secret(&sink_wrap_key,aad.as_bytes(),&credentials).unwrap();
        (name.to_owned(),json!({"refresh_op_id":op,"recovery_id":recovery,"expected_base_grant_revision":base,
            "expected_permission_id":permission,"expected_root_folder_id":"folder-canary","expected_oauth_client_id":"local-canary",
            "audit_reason":"Synthetic new consent for exact unresolved refresh",
            "sealed_credentials_b64":sealed,"sealed_credentials_nonce_b64":nonce}))
    }).collect();
    let scrub_bytes = [b"CARRENC1".as_slice(), &[0x42; 64]].concat();
    let scrub_digest = hex::encode(Sha256::digest(&scrub_bytes));
    let canary_scrub_grants: serde_json::Map<_, _> = [
        (
            "lookup",
            "scrub-ok",
            "rev-scrub-ok",
            carrack_cf_data_plane::attempt_grant::SinkScrubMode::Lookup,
        ),
        (
            "full",
            "scrub-ok",
            "rev-scrub-ok",
            carrack_cf_data_plane::attempt_grant::SinkScrubMode::Full,
        ),
        (
            "missing",
            "scrub-missing",
            "rev-scrub-missing",
            carrack_cf_data_plane::attempt_grant::SinkScrubMode::Lookup,
        ),
        (
            "mismatch",
            "scrub-ok",
            "different-revision",
            carrack_cf_data_plane::attempt_grant::SinkScrubMode::Lookup,
        ),
        (
            "inconclusive",
            "scrub-no-checksum",
            "rev-scrub-no-checksum",
            carrack_cf_data_plane::attempt_grant::SinkScrubMode::Lookup,
        ),
    ]
    .into_iter()
    .map(|(name, file, revision, mode)| {
        let g = sign_attempt_grant(
            &control_grant_sk,
            AttemptGrantPayload::SinkScrubVerify {
                scrub_id: format!("scrub-{name}"),
                dataset_id: "canary-v2-google-001".into(),
                generation_seq: 1,
                ordinal: "D0".into(),
                account_id: "gdrive-acct-1".into(),
                sink_id: "gdrive-canary".into(),
                endpoint_generation: "gdrive-canary-eg1".into(),
                grant_id: "gdrive-grant-1".into(),
                grant_revision: 1,
                provider_file_id: file.into(),
                head_revision_id: revision.into(),
                remote_parent_id: "folder-canary".into(),
                encoded_bytes: scrub_bytes.len() as u64,
                cipher_sha256_hex: scrub_digest.clone(),
                mode,
            },
            now_ms,
            now_ms + 3_600_000,
        )
        .unwrap();
        (name.to_owned(), json!({"grant":g}))
    })
    .collect();
    let meta = json!({
        "archive_id": archive_id,
        "sealed_gdrive_bootstrap_b64": sealed_gdrive_b64,
        "sealed_gdrive_bootstrap_nonce_b64": sealed_gdrive_nonce_b64,
        "canary_sealed_credentials_b64":canary_sealed,
        "canary_sealed_credentials_nonce_b64":canary_nonce,
        "canary_scrub_grants":canary_scrub_grants,
        "canary_refresh_recovery":recovery_fixtures,
        "archive_id_url_encoded": archive_id_url_encoded,
        "master_key_b64": master_key.to_base64().to_string(),
        "key_id": key_id,
        "s3_master_key_b64": s3_master_key.to_base64().to_string(),
        "s3_key_id": s3_key_id,
        "ed25519_verify_public_key_b64": ed25519_pub_b64,
        "key_id_set_digest_hex": key_id_set_digest_hex,
        "drifted_key_id_set_digest_hex": drifted_key_id_set_digest_hex,
        "rehydrate_bundle": rehydrate_bundle,
        "rehydrate_bundle_sha256_hex": rehydrate_bundle_sha256_hex,
        "crypto_wrap_secret_b64": STANDARD.encode([0x77_u8; 32]),
        "sink_wrap_secret_b64": STANDARD.encode([0x88_u8; 32]),
        "control_grant_signing_key_hex": hex::encode(control_grant_priv),
        "control_grant_pubkey_hex": control_grant_pub_hex,
        "crypto_attestation_signing_key_hex": hex::encode(crypto_priv),
        "crypto_attestation_pubkey_hex": crypto_pub_hex,
        "byte_mover_signing_key_hex": hex::encode(mover_priv),
        "byte_mover_pubkey_hex": mover_pub_hex,
        "openlist_refresh_jwt_1": openlist_refresh_jwt_1,
        "openlist_access_jwt_2": openlist_access_jwt_2,
        "openlist_refresh_jwt_2": openlist_refresh_jwt_2,
        "plaintext_sha256_hex": seal.plaintext_sha256_hex(),
        "plaintext_bytes": pack_bytes.len(),
        "frame_sha256s_hex": frame_sha256s_hex,
        "frame_manifest_digest_hex": seal.frame_manifest_digest_hex(),
        "frozen_manifest": manifest,
        "legacy_untracked_aliyun_grant": legacy_untracked_aliyun_grant,
        "legacy_untracked_seal_grant": legacy_untracked_seal_grant,
    });
    fs::write(
        &meta_out,
        serde_json::to_string_pretty(&meta).expect("meta json"),
    )
    .expect("write meta");
}
