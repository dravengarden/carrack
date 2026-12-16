//! Synthetic local Worker restore fixture, including a grant wider than the
//! synchronous response ceiling. No production credentials or data.
use carrack_backup_pack::{ArchiveMasterKey, encrypt_carrenc1_bytes};
use carrack_cf_data_plane::attempt_grant::{AttemptGrantPayload, sign_attempt_grant};
use carrack_cf_data_plane::crypto_keyring_attestation::encode_issuer_pubkey_hex;
use p256::ecdsa::SigningKey;
use serde_json::json;
use sha2::{Digest as _, Sha256};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let bytes: usize = args[2].parse().unwrap();
    let master = ArchiveMasterKey::from_bytes([0x55; 32]);
    let signer = SigningKey::from_slice(&[0x22; 32]).unwrap();
    let plain: Vec<u8> = (0..bytes)
        .map(|n| u8::try_from((n ^ (n >> 7)) & 255).expect("masked byte"))
        .collect();
    let (_, ciphertext) = encrypt_carrenc1_bytes(&master, &plain).unwrap();
    let sha = hex::encode(Sha256::digest(&plain));
    let path = std::path::Path::new(&args[1]);
    if args.len() == 3 {
        std::fs::write(path.join("restore-span.carrenc1"), ciphertext).unwrap();
        std::fs::write(path.join("restore-span.plain"), &plain).unwrap();
        println!(
            "{}",
            json!({
                "archive_id": "archive/2026-α",
                "master_key_b64": master.to_base64().as_str(),
                "verifier": encode_issuer_pubkey_hex(signer.verifying_key()),
                "plaintext_sha256": sha,
                "bytes": bytes,
            })
        );
        return;
    }
    let now = u64::try_from(std::time::UNIX_EPOCH.elapsed().unwrap().as_millis()).unwrap();
    let grant = sign_attempt_grant(
        &signer,
        AttemptGrantPayload::CryptoDecryptStream {
            archive_id: "archive/2026-α".into(),
            key_id: master.key_id_hex(),
            ciphertext_bucket: "carrack-v2-ciphertext-local".into(),
            ciphertext_key: "v2/datasets/restore-span/packs/attempts/fixture/probe.carrenc1".into(),
            ciphertext_etag: args[3].clone(),
            source_ciphertext_url: args.get(4).cloned(),
            expected_plaintext_sha256_hex: sha,
            expected_plaintext_total_bytes: u64::try_from(bytes).unwrap(),
            allowed_range_start: None,
            allowed_range_end: None,
        },
        now,
        now + 300_000,
    )
    .unwrap();
    println!("{}", json!(grant));
}
