//! Re-exports canonical `K1` P-256 keyring attestation helpers from
//! [`carrack_cf_data_plane::crypto_keyring_attestation`] and retains Control D1
//! Migration `0116` `SQLite` cutover regression tests.

pub use carrack_cf_data_plane::crypto_keyring_attestation::{
    KeyringCutoverMode, encode_issuer_pubkey_hex, sign_crypto_key_attestation,
    verify_crypto_key_attestation,
};

#[cfg(test)]
mod tests {
    use super::*;
    use carrack_backup_pack::{ArchiveKeyStatus, CryptoKeyAttestation, WrappedKeyOrigin};
    use p256::ecdsa::SigningKey;

    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use base64::Engine as _;
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
    use carrack_backup_pack::{
        ArchiveMasterKey, ExportedArchiveKey, KEYRING_EXPORT_SCHEMA, KeyringExportBundle,
        KeyringWrappingSecret, audit_keyring_two_way_drift, decrypt_carrenc1_bytes,
        encrypt_carrenc1_bytes, key_id_set_digest_from_parts,
        rehydrate_wrapped_keyring_from_export,
    };
    use rusqlite::Connection;

    fn open_migrated_db() -> Connection {
        let conn = Connection::open_in_memory().expect("in-memory sqlite");
        conn.execute_batch("PRAGMA foreign_keys = ON;")
            .expect("foreign_keys");
        let migrations_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("migrations");
        let mut files: Vec<PathBuf> = fs::read_dir(&migrations_dir)
            .expect("read migrations dir")
            .filter_map(std::result::Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().and_then(|ext| ext.to_str()) == Some("sql"))
            .collect();
        files.sort();
        for path in files {
            let sql = fs::read_to_string(&path).expect("read migration");
            conn.execute_batch(&sql)
                .unwrap_or_else(|err| panic!("migration {} failed: {err}", path.display()));
        }
        conn
    }

    fn now_ms() -> i64 {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_millis();
        i64::try_from(millis).expect("i64 millis")
    }

    fn insert_attested_key(conn: &Connection, att: &CryptoKeyAttestation) {
        let status = match att.status {
            ArchiveKeyStatus::Active => "active",
            ArchiveKeyStatus::RetiredReadOnly => "retired_read_only",
        };
        conn.execute(
            "INSERT INTO crypto_attested_archive_keys (
                archive_id, key_id, status, created_at_ms, attested_at_ms,
                key_origin, issuer_pubkey_hex, attestation_signature_hex
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            rusqlite::params![
                att.archive_id,
                att.key_id,
                status,
                i64::try_from(att.created_at_ms).expect("i64"),
                i64::try_from(att.attested_at_ms).expect("i64"),
                att.key_origin.as_str(),
                att.issuer_pubkey_hex,
                att.attestation_signature_hex,
            ],
        )
        .expect("insert attested key");
    }

    fn insert_key_backup_receipt(
        conn: &Connection,
        receipt_id: &str,
        archive_id: &str,
        key_id: &str,
        verified_at_ms: i64,
    ) -> rusqlite::Result<usize> {
        let mut ed_pub = [0x66_u8; 32];
        ed_pub[0] = 0x58;
        let pub_b64 = BASE64_STANDARD.encode(ed_pub);
        let digest = key_id_set_digest_from_parts(archive_id, &pub_b64, &[key_id])
            .expect("key_id_set_digest");
        conn.execute(
            "INSERT INTO recovery_verification_receipts (
                receipt_id, receipt_kind, archive_id, key_id_set_digest_hex, key_ids_json,
                export_bundle_sha256, offline_copy_count, offline_failure_domains_json,
                verified_by, audit_reason, verified_at_ms
             ) VALUES (
                ?1, 'key_backup_verified_receipt', ?2, ?3, ?4,
                ?5, 2, '[\"offline-safe-a\",\"offline-safe-b\"]',
                'verifier-1', 'k1 cutover receipt verification test', ?6
             )",
            rusqlite::params![
                receipt_id,
                archive_id,
                digest,
                format!("[\"{key_id}\"]"),
                "aa".repeat(32),
                verified_at_ms,
            ],
        )
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "end-to-end K1/M2 `SQLite` cutover test exercises fence, rogue issuer rejection, completion, and terminal issuer immutability"
    )]
    fn k1_cutover_empty_legacy_table_fences_writes_and_switches_to_crypto_attested() {
        let conn = open_migrated_db();
        let signing_key = SigningKey::from_slice(&[0x33_u8; 32]).expect("signing key");
        let issuer_hex = encode_issuer_pubkey_hex(signing_key.verifying_key());
        let ts = now_ms();

        // Direct legacy_only -> crypto_attested_only without fencing MUST fail closed.
        assert!(
            conn.execute(
                "UPDATE crypto_keyring_cutover_state
                    SET mode = 'crypto_attested_only',
                        cutover_epoch = 1,
                        attestation_issuer_pubkey_hex = ?1,
                        rebind_verified_at_ms = ?2,
                        rebound_legacy_key_count = 0,
                        updated_at_ms = ?2
                  WHERE singleton = 1",
                rusqlite::params![issuer_hex, ts],
            )
            .is_err()
        );

        // Step 1: Enter cutover_fenced.
        conn.execute(
            "UPDATE crypto_keyring_cutover_state
                SET mode = 'cutover_fenced',
                    cutover_epoch = 1,
                    attestation_issuer_pubkey_hex = ?1,
                    updated_at_ms = ?2
              WHERE singleton = 1",
            rusqlite::params![issuer_hex, ts],
        )
        .expect("enter cutover_fenced");

        // Register a fresh Crypto Worker attested key (ZERO rows in legacy archive_encryption_keys).
        let master = ArchiveMasterKey::from_bytes([0x44_u8; 32]);
        let key_id = master.key_id_hex();
        let att = sign_crypto_key_attestation(
            &signing_key,
            "arch-fresh",
            &key_id,
            ArchiveKeyStatus::Active,
            1_000,
            2_000,
            WrappedKeyOrigin::CryptoWorkerGenerated,
        )
        .expect("sign attestation");
        verify_crypto_key_attestation(&att, &issuer_hex).expect("verify attestation");
        // M2: Unpinned rogue issuer MUST be rejected on insert in SQL!
        let rogue_key = SigningKey::from_slice(&[0x99_u8; 32]).expect("rogue key");
        let rogue_att = sign_crypto_key_attestation(
            &rogue_key,
            "arch-fresh",
            &key_id,
            ArchiveKeyStatus::Active,
            1_000,
            2_000,
            WrappedKeyOrigin::CryptoWorkerGenerated,
        )
        .expect("rogue sign");
        assert!(
            conn.execute(
                "INSERT INTO crypto_attested_archive_keys (
                    archive_id, key_id, status, created_at_ms, attested_at_ms,
                    key_origin, issuer_pubkey_hex, attestation_signature_hex
                 ) VALUES (?1, ?2, 'active', 1000, 2000, 'crypto_worker_generated', ?3, ?4)",
                rusqlite::params![
                    rogue_att.archive_id,
                    rogue_att.key_id,
                    rogue_att.issuer_pubkey_hex,
                    rogue_att.attestation_signature_hex,
                ],
            )
            .is_err(),
            "M2: unpinned issuer MUST fail closed in SQL"
        );
        insert_attested_key(&conn, &att);

        // While fenced, receipt admission MUST fail closed.
        assert!(
            insert_key_backup_receipt(&conn, "rcpt-fenced", "arch-fresh", &key_id, ts).is_err()
        );

        // Step 2: Complete cutover on empty legacy table (rebound_legacy_key_count = 0).
        conn.execute(
            "UPDATE crypto_keyring_cutover_state
                SET mode = 'crypto_attested_only',
                    cutover_epoch = 2,
                    attestation_issuer_pubkey_hex = ?1,
                    rebind_verified_at_ms = ?2,
                    rebound_legacy_key_count = 0,
                    rebound_key_id_set_digest_hex = NULL,
                    updated_at_ms = ?2
              WHERE singleton = 1",
            rusqlite::params![issuer_hex, ts],
        )
        .expect("complete cutover on empty legacy table");

        // Now receipt admission succeeds using ONLY crypto_attested_archive_keys!
        insert_key_backup_receipt(&conn, "rcpt-attested", "arch-fresh", &key_id, ts)
            .expect("receipt admitted under crypto_attested_only");

        let legacy_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM archive_encryption_keys", [], |r| {
                r.get(0)
            })
            .expect("legacy count");
        assert_eq!(legacy_count, 0);

        // M2: Once in crypto_attested_only (even with zero legacy keys), re-pinning
        // attestation_issuer_pubkey_hex to a rogue issuer MUST fail closed in SQL!
        assert!(
            conn.execute(
                "UPDATE crypto_keyring_cutover_state
                    SET mode = 'crypto_attested_only',
                        cutover_epoch = 3,
                        attestation_issuer_pubkey_hex = ?1,
                        rebind_verified_at_ms = ?2,
                        rebound_legacy_key_count = 0,
                        rebound_key_id_set_digest_hex = NULL,
                        updated_at_ms = ?2
                  WHERE singleton = 1",
                rusqlite::params![rogue_att.issuer_pubkey_hex, ts + 1],
            )
            .is_err(),
            "M2: zero-legacy deployment MUST NOT re-pin issuer in crypto_attested_only"
        );
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper mirrors cutover singleton columns"
    )]
    fn set_cutover_state(
        conn: &Connection,
        mode: &str,
        epoch: i64,
        issuer_hex: Option<&str>,
        rebind_verified_at_ms: Option<i64>,
        rebound_legacy_key_count: i64,
        rebound_digest: Option<&str>,
        updated_at_ms: i64,
    ) -> rusqlite::Result<usize> {
        conn.execute(
            "UPDATE crypto_keyring_cutover_state
                SET mode = ?1,
                    cutover_epoch = ?2,
                    attestation_issuer_pubkey_hex = ?3,
                    rebind_verified_at_ms = ?4,
                    rebound_legacy_key_count = ?5,
                    rebound_key_id_set_digest_hex = ?6,
                    updated_at_ms = ?7
              WHERE singleton = 1",
            rusqlite::params![
                mode,
                epoch,
                issuer_hex,
                rebind_verified_at_ms,
                rebound_legacy_key_count,
                rebound_digest,
                updated_at_ms,
            ],
        )
    }

    fn seed_two_legacy_keys(conn: &Connection, archive_id: &str) -> (String, String) {
        let key1 = ArchiveMasterKey::from_bytes([0x11_u8; 32]);
        let key2 = ArchiveMasterKey::from_bytes([0x22_u8; 32]);
        let (kid1, kid2) = (key1.key_id_hex(), key2.key_id_hex());
        for (kid, b64, created, status) in [
            (&kid1, key1.to_base64(), 1000_i64, "active"),
            (&kid2, key2.to_base64(), 2000_i64, "retired_read_only"),
        ] {
            conn.execute(
                "INSERT INTO archive_encryption_keys (archive_id, key_id, key_material_b64, created_at_ms, status)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                rusqlite::params![archive_id, kid, b64.as_str(), created, status],
            )
            .expect("insert legacy key");
        }
        (kid1, kid2)
    }

    fn sign_and_insert_rebound(
        conn: &Connection,
        signing_key: &SigningKey,
        archive_id: &str,
        key_id: &str,
        status: ArchiveKeyStatus,
        created_at_ms: u64,
    ) {
        let att = sign_crypto_key_attestation(
            signing_key,
            archive_id,
            key_id,
            status,
            created_at_ms,
            3_000,
            WrappedKeyOrigin::LegacyRebound,
        )
        .expect("sign rebound attestation");
        insert_attested_key(conn, &att);
    }

    fn test_ed25519_pubkey_b64() -> String {
        let mut ed_pub = [0x66_u8; 32];
        ed_pub[0] = 0x58;
        BASE64_STANDARD.encode(ed_pub)
    }

    #[test]
    fn k1_cutover_rollback_release_preserves_legacy_admission() {
        let conn = open_migrated_db();
        let signing_key = SigningKey::from_slice(&[0x55_u8; 32]).expect("signing key");
        let issuer_hex = encode_issuer_pubkey_hex(signing_key.verifying_key());
        let ts = now_ms();
        let (kid1, kid2) = seed_two_legacy_keys(&conn, "arch-legacy");

        insert_key_backup_receipt(&conn, "rcpt-legacy-1", "arch-legacy", &kid1, ts).expect("pre");
        set_cutover_state(
            &conn,
            "cutover_fenced",
            1,
            Some(&issuer_hex),
            None,
            0,
            None,
            ts,
        )
        .expect("arm fence");
        assert!(insert_key_backup_receipt(&conn, "rcpt-fenced", "arch-legacy", &kid1, ts).is_err());

        set_cutover_state(
            &conn,
            "legacy_only",
            2,
            Some(&issuer_hex),
            None,
            0,
            None,
            ts,
        )
        .expect("rollback");
        insert_key_backup_receipt(&conn, "rcpt-rollback", "arch-legacy", &kid2, ts)
            .expect("rollback receipt");
    }

    #[test]
    fn k1_cutover_populated_legacy_table_requires_complete_whole_db_rebind() {
        let conn = open_migrated_db();
        let signing_key = SigningKey::from_slice(&[0x55_u8; 32]).expect("signing key");
        let issuer_hex = encode_issuer_pubkey_hex(signing_key.verifying_key());
        let ts = now_ms();
        let (kid1, kid2) = seed_two_legacy_keys(&conn, "arch-legacy");

        set_cutover_state(
            &conn,
            "cutover_fenced",
            1,
            Some(&issuer_hex),
            None,
            0,
            None,
            ts,
        )
        .expect("arm fence");
        sign_and_insert_rebound(
            &conn,
            &signing_key,
            "arch-legacy",
            &kid1,
            ArchiveKeyStatus::Active,
            1_000,
        );

        // Incomplete rebind (key2 missing) MUST fail closed in SQL.
        assert!(
            set_cutover_state(
                &conn,
                "crypto_attested_only",
                2,
                Some(&issuer_hex),
                Some(ts),
                2,
                Some(&"cc".repeat(32)),
                ts,
            )
            .is_err()
        );

        // Rebind key2 with matching status -> cutover completes while preserving legacy table.
        sign_and_insert_rebound(
            &conn,
            &signing_key,
            "arch-legacy",
            &kid2,
            ArchiveKeyStatus::RetiredReadOnly,
            2_000,
        );
        let mut sorted_kids = [kid1.as_str(), kid2.as_str()];
        sorted_kids.sort_unstable();
        let rebound_digest =
            key_id_set_digest_from_parts("arch-legacy", &test_ed25519_pubkey_b64(), &sorted_kids)
                .expect("digest");
        set_cutover_state(
            &conn,
            "crypto_attested_only",
            2,
            Some(&issuer_hex),
            Some(ts),
            2,
            Some(&rebound_digest),
            ts,
        )
        .expect("complete cutover after full rebind");

        insert_key_backup_receipt(&conn, "rcpt-post-cutover", "arch-legacy", &kid1, ts)
            .expect("post-cutover receipt");
        let count: i64 = conn
            .query_row("SELECT COUNT(*) FROM archive_encryption_keys", [], |r| {
                r.get(0)
            })
            .expect("legacy count");
        assert_eq!(count, 2);
        assert!(
            conn.execute("DELETE FROM archive_encryption_keys", [])
                .is_err()
        );
    }

    #[test]
    fn k2_two_way_drift_audit_detects_missing_unexpected_and_corrupted_keys() {
        let old_wrap = KeyringWrappingSecret::from_bytes([0x1a_u8; 32]);
        let wrong_wrap = KeyringWrappingSecret::from_bytes([0x9f_u8; 32]);
        let k1 = ArchiveMasterKey::from_bytes([0x01_u8; 32]);
        let k2 = ArchiveMasterKey::from_bytes([0x02_u8; 32]);
        let k3 = ArchiveMasterKey::from_bytes([0x03_u8; 32]);
        let (kid1, kid2) = (k1.key_id_hex(), k2.key_id_hex());
        let mut ed_pub = [0x66_u8; 32];
        ed_pub[0] = 0x58;
        let ed_pub_b64 = BASE64_STANDARD.encode(ed_pub);

        let w1 = old_wrap
            .wrap_archive_key(
                "arch-k2",
                &k1,
                "wk-old-1",
                [1_u8; 12],
                ArchiveKeyStatus::Active,
                1_000,
                WrappedKeyOrigin::CryptoWorkerGenerated,
            )
            .expect("wrap k1");
        let w2 = old_wrap
            .wrap_archive_key(
                "arch-k2",
                &k2,
                "wk-old-1",
                [2_u8; 12],
                ArchiveKeyStatus::RetiredReadOnly,
                2_000,
                WrappedKeyOrigin::CryptoWorkerGenerated,
            )
            .expect("wrap k2");
        let w3 = old_wrap
            .wrap_archive_key(
                "arch-k2",
                &k3,
                "wk-old-1",
                [3_u8; 12],
                ArchiveKeyStatus::Active,
                3_000,
                WrappedKeyOrigin::CryptoWorkerGenerated,
            )
            .expect("wrap k3");

        let mut sorted_kids = [kid1.as_str(), kid2.as_str()];
        sorted_kids.sort_unstable();
        let anchored_digest =
            key_id_set_digest_from_parts("arch-k2", &ed_pub_b64, &sorted_kids).expect("digest");

        assert!(
            audit_keyring_two_way_drift(
                "arch-k2",
                &ed_pub_b64,
                &old_wrap,
                &[w1.clone(), w2.clone()],
                &sorted_kids,
                &anchored_digest,
            )
            .expect("clean audit")
            .is_clean
        );

        let missing = audit_keyring_two_way_drift(
            "arch-k2",
            &ed_pub_b64,
            &old_wrap,
            std::slice::from_ref(&w1),
            &sorted_kids,
            &anchored_digest,
        )
        .expect("missing audit");
        assert!(!missing.is_clean);
        assert_eq!(missing.missing_key_ids, vec![kid2.clone()]);

        let extra = audit_keyring_two_way_drift(
            "arch-k2",
            &ed_pub_b64,
            &old_wrap,
            &[w1.clone(), w2.clone(), w3],
            &sorted_kids,
            &anchored_digest,
        )
        .expect("extra audit");
        assert!(!extra.is_clean);
        assert_eq!(extra.unexpected_key_ids, vec![k3.key_id_hex()]);

        let wrong_secret = audit_keyring_two_way_drift(
            "arch-k2",
            &ed_pub_b64,
            &wrong_wrap,
            &[w1, w2],
            &sorted_kids,
            &anchored_digest,
        )
        .expect("wrong secret audit");
        assert!(!wrong_secret.is_clean);
        assert_eq!(wrong_secret.corrupted_key_ids.len(), 2);
    }

    #[test]
    fn k2_attestation_tamper_rejected_and_offline_rehydration_needs_no_old_secret() {
        let signing_key = SigningKey::from_slice(&[0x77_u8; 32]).expect("signing key");
        let issuer_hex = encode_issuer_pubkey_hex(signing_key.verifying_key());
        let other_key = SigningKey::from_slice(&[0x88_u8; 32]).expect("other key");
        let other_issuer_hex = encode_issuer_pubkey_hex(other_key.verifying_key());

        let k1 = ArchiveMasterKey::from_bytes([0x01_u8; 32]);
        let k2 = ArchiveMasterKey::from_bytes([0x02_u8; 32]);
        let (kid1, kid2) = (k1.key_id_hex(), k2.key_id_hex());
        let (_, ciphertext) =
            encrypt_carrenc1_bytes(&k1, b"critical archive payload").expect("encrypt payload");

        let mut att = sign_crypto_key_attestation(
            &signing_key,
            "arch-k2",
            &kid1,
            ArchiveKeyStatus::Active,
            1_000,
            2_000,
            WrappedKeyOrigin::CryptoWorkerGenerated,
        )
        .expect("sign");
        verify_crypto_key_attestation(&att, &issuer_hex).expect("valid attestation");
        assert!(verify_crypto_key_attestation(&att, &other_issuer_hex).is_err());
        att.status = ArchiveKeyStatus::RetiredReadOnly;
        assert!(verify_crypto_key_attestation(&att, &issuer_hex).is_err());

        // Offline rehydration into a brand-new wrapping secret WITHOUT the old wrapping secret!
        let new_wrap = KeyringWrappingSecret::from_bytes([0x9f_u8; 32]);
        let mut ed_pub = [0x66_u8; 32];
        ed_pub[0] = 0x58;
        let mut exported_keys = vec![
            ExportedArchiveKey {
                key_id: kid1.clone(),
                key_material_b64: k1.to_base64(),
                created_at_ms: 1_000,
                status: ArchiveKeyStatus::Active,
            },
            ExportedArchiveKey {
                key_id: kid2,
                key_material_b64: k2.to_base64(),
                created_at_ms: 2_000,
                status: ArchiveKeyStatus::RetiredReadOnly,
            },
        ];
        exported_keys.sort_by(|a, b| a.key_id.cmp(&b.key_id));
        let bundle = KeyringExportBundle {
            schema: KEYRING_EXPORT_SCHEMA.to_owned(),
            archive_id: "arch-k2".to_owned(),
            exported_at_ms: 5_000,
            ed25519_verify_public_key_b64: BASE64_STANDARD.encode(ed_pub),
            keys: exported_keys,
        };
        let rehydrated =
            rehydrate_wrapped_keyring_from_export(&bundle, &new_wrap, "wk-new-dr-1", |idx| {
                let mut nonce = [0_u8; 12];
                nonce[11] = u8::try_from(idx + 10).expect("nonce byte");
                Ok(nonce)
            })
            .expect("rehydrate without old wrapping secret");
        assert_eq!(rehydrated.len(), 2);
        assert!(
            rehydrated
                .iter()
                .all(|rec| rec.key_origin == WrappedKeyOrigin::OfflineRehydrated)
        );
        let rehydrated_k1 = rehydrated
            .iter()
            .find(|rec| rec.key_id == kid1)
            .expect("rehydrated k1");
        let unwrapped_k1 = new_wrap
            .unwrap_archive_key(rehydrated_k1)
            .expect("unwrap rehydrated k1");
        let (_, plain) =
            decrypt_carrenc1_bytes(&unwrapped_k1, &ciphertext).expect("decrypt with rehydrated k1");
        assert_eq!(plain, b"critical archive payload");
    }
}
