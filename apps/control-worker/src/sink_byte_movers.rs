//! Re-exports canonical cloud-drive byte-mover contracts from
//! [`carrack_cf_data_plane::sink_byte_movers`] and retains Control D1
//! Migration `0118` refresh-interlock `SQLite` regression tests.

pub use carrack_cf_data_plane::sink_byte_movers::{
    ALIYUN_PART_STALL_TIMEOUT_MS, ALIYUN_WORKER_PLACEMENT_REGION, AliyunPreCreateJournalEntry,
    AliyunRemoteIdentity, AliyunSequentialPartTracker, BYOB_READBACK_CHUNK_BYTES,
    DriveVerificationDecision, GOOGLE_DRIVE_ENVELOPE_RANGE_BYTES,
    GOOGLE_DRIVE_RESUMABLE_CHUNK_BYTES, GoogleDriveRemoteIdentity, ListedSinkObject,
    PinnedSinkRootScope, SinkProviderKind, discover_protected_commit_root_ids,
    evaluate_google_drive_verification, validate_aliyun_endpoint_allowed,
};

#[cfg(test)]
mod tests {
    use super::*;

    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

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

    #[test]
    fn d46_v6_pinned_root_scope_isolates_shared_drives_and_protects_commit_roots() {
        // Reject drive root aliases and weak prefixes.
        for bad_root in ["", "root", "ROOT", "my-drive", "/", ".", "..", "a/b"] {
            assert!(
                PinnedSinkRootScope::new(
                    "sink-aliyun-1",
                    SinkProviderKind::AliyunDrive,
                    "drive-123",
                    bad_root,
                    "carrack-v2-",
                )
                .is_err()
            );
        }
        for bad_prefix in ["", "cv-", "Carrack-", "carrack", "a/b-"] {
            assert!(
                PinnedSinkRootScope::new(
                    "sink-aliyun-1",
                    SinkProviderKind::AliyunDrive,
                    "drive-123",
                    "folder-abc",
                    bad_prefix,
                )
                .is_err()
            );
        }

        let scope = PinnedSinkRootScope::new(
            "sink-aliyun-1",
            SinkProviderKind::AliyunDrive,
            "drive-123",
            "folder-carrack-only",
            "carrack-v2-",
        )
        .expect("valid scope");
        assert_eq!(
            scope.required_placement_region(),
            Some(ALIYUN_WORKER_PLACEMENT_REGION)
        );
        let obj_name = scope
            .format_attempt_qualified_object_name("pack-0001", "99")
            .expect("object name");
        assert_eq!(obj_name, "carrack-v2-pack-0001-att-99.enc");
        assert!(scope.is_within_scope("drive-123", "folder-carrack-only", &obj_name));
        assert!(!scope.is_within_scope("drive-123", "root", &obj_name));
        assert!(!scope.is_within_scope("drive-123", "folder-personal", &obj_name));
        assert!(!scope.is_within_scope("drive-123", "folder-carrack-only", "personal-photo.jpg"));

        // V6 Zero-D1 discovery ignores personal files, other folders, and .prepared.enc,
        // and protects the highest verified signed commit root on the sink.
        let entries = vec![
            ListedSinkObject {
                drive_id: "drive-123".to_owned(),
                parent_folder_id: "root".to_owned(),
                file_id: "personal-1".to_owned(),
                name: "carrack-v2-gen-99-abc.committed.enc".to_owned(),
                verified_commit_generation_seq: Some(99),
            },
            ListedSinkObject {
                drive_id: "drive-123".to_owned(),
                parent_folder_id: "folder-carrack-only".to_owned(),
                file_id: "prep-1".to_owned(),
                name: "carrack-v2-gen-10-abc.prepared.enc".to_owned(),
                verified_commit_generation_seq: Some(10),
            },
            ListedSinkObject {
                drive_id: "drive-123".to_owned(),
                parent_folder_id: "folder-carrack-only".to_owned(),
                file_id: "commit-gen-7".to_owned(),
                name: "carrack-v2-gen-7-aaa-att-1.committed.enc".to_owned(),
                verified_commit_generation_seq: Some(7),
            },
            ListedSinkObject {
                drive_id: "drive-123".to_owned(),
                parent_folder_id: "folder-carrack-only".to_owned(),
                file_id: "commit-gen-8".to_owned(),
                name: "carrack-v2-gen-8-bbb-att-2.committed.enc".to_owned(),
                verified_commit_generation_seq: Some(8),
            },
        ];
        assert_eq!(
            discover_protected_commit_root_ids(&scope, &entries),
            vec!["commit-gen-8".to_owned()]
        );
    }

    #[test]
    fn v1_v2_g5_aliyun_sequential_capability_isolation_and_gdrive_policy_boundary() {
        // V1: Aliyun identity requires drive_id, file_id, revision_id, and 40-hex SHA-1.
        let ok_id = AliyunRemoteIdentity {
            drive_id: "drv-1".to_owned(),
            file_id: "file-1".to_owned(),
            revision_id: "rev-1".to_owned(),
            content_hash_sha1: "a".repeat(40),
            size_bytes: 1_024,
        };
        ok_id.validate().expect("valid aliyun identity");
        let mut bad_id = ok_id;
        bad_id.revision_id.clear();
        assert!(bad_id.validate().is_err());

        // K-Aliyun: strictly sequential per-file parts.
        let mut tracker = AliyunSequentialPartTracker::new(3).expect("tracker");
        assert!(tracker.mark_part_uploaded(2).is_err());
        tracker.mark_part_uploaded(1).expect("part 1");
        assert!(tracker.mark_part_uploaded(1).is_err());
        tracker.mark_part_uploaded(2).expect("part 2");
        tracker.mark_part_uploaded(3).expect("part 3");
        assert!(tracker.is_complete());
        assert_eq!(tracker.next_part(), None);

        // G5: capability isolation ALWAYS blocks permanent openFile/delete.
        assert!(validate_aliyun_endpoint_allowed("adrive/v1.0/openFile/create", false).is_ok());
        assert!(
            validate_aliyun_endpoint_allowed("adrive/v1.0/openFile/recyclebin/trash", false)
                .is_err()
        );
        assert!(
            validate_aliyun_endpoint_allowed("adrive/v1.0/openFile/recyclebin/trash", true).is_ok()
        );
        assert!(validate_aliyun_endpoint_allowed("adrive/v1.0/openFile/delete", false).is_err());
        assert!(validate_aliyun_endpoint_allowed("adrive/v1.0/openFile/delete", true).is_err());

        // V2: Google Drive lookup+envelope vs full BYOB read-back vs mismatch rejection.
        let sha = "ab".repeat(32);
        let g_ok = GoogleDriveRemoteIdentity {
            drive_id: "my_drive".to_owned(),
            file_id: "gf-1".to_owned(),
            head_revision_id: Some("rev-9".to_owned()),
            sha256_checksum: Some(sha.clone()),
            size_bytes: 8_192,
        };
        assert_eq!(
            evaluate_google_drive_verification(true, &g_ok, &sha, 8_192),
            DriveVerificationDecision::LookupPlusEnvelopeRangeVerify
        );
        assert_eq!(
            evaluate_google_drive_verification(false, &g_ok, &sha, 8_192),
            DriveVerificationDecision::RequireFullByobReadback
        );
        let mut g_no_sha = g_ok.clone();
        g_no_sha.sha256_checksum = None;
        assert_eq!(
            evaluate_google_drive_verification(true, &g_no_sha, &sha, 8_192),
            DriveVerificationDecision::RequireFullByobReadback
        );
        let mut g_bad_sha = g_ok;
        g_bad_sha.sha256_checksum = Some("cd".repeat(32));
        assert_eq!(
            evaluate_google_drive_verification(true, &g_bad_sha, &sha, 8_192),
            DriveVerificationDecision::RejectMismatch
        );
    }

    fn seed_sink_and_health(conn: &Connection, now: i64) {
        let cap_digest = "ab".repeat(32);
        let obs_digest = "cd".repeat(32);
        conn.execute(
            "INSERT INTO executors (
                executor_id, name, kind, provider, source_region, failure_domain,
                generation, status, capabilities_digest_hex, last_observed_at_ms,
                created_at_ms, updated_at_ms
             ) VALUES (
                'hawk-1', 'Hawk 1', 'hawk', 'self-hosted', 'apac', 'hawk-local',
                1, 'ready', ?1, ?2, ?2, ?2
             )",
            rusqlite::params![cap_digest, now],
        )
        .expect("seed executor");
        conn.execute(
            "INSERT INTO v2_archive_sink_inventory (
                sink_id, observed_by_executor_id, observed_by_executor_generation,
                account_id, physical_destination_key, endpoint_generation, capability_revision,
                authority_class, transport_class, failure_domain,
                is_non_deletable_or_local, uses_managed_third_party_issuer, carrenc1_supported,
                max_encoded_pack_bytes, status, tags_json, observed_at_ms, observation_ttl_ms,
                activated_by, activated_at_ms, updated_at_ms
             ) VALUES (
                'sink-aliyun-1', 'hawk-1', 1,
                'acct-ali-1', 'aliyun:acct-ali-1:folder-1', 'ep-gen-1', ?2,
                'authoritative_backup', 'cloud_api', 'aliyun-cn',
                0, 1, 1,
                536870912, 'observed', '{}', ?1, 3600000,
                NULL, NULL, ?1
             )",
            rusqlite::params![now, cap_digest],
        )
        .expect("seed sink");
        conn.execute(
            "UPDATE v2_archive_sink_inventory
                SET status = 'active', activated_by = 'control-api-token', activated_at_ms = ?1
              WHERE sink_id = 'sink-aliyun-1'",
            rusqlite::params![now],
        )
        .expect("activate sink");
        conn.execute(
            "INSERT INTO credential_health VALUES (
                'grant-ali-1', 'sink-aliyun-1', 'hawk-1', 1,
                1, 'acct-ali-1', 'ep-gen-1', 'healthy',
                ?1, ?2, ?3, 3600000, 1, 0, NULL, ?4, ?3
             )",
            rusqlite::params![now - 1_000, now + 86_400_000, now, obs_digest],
        )
        .expect("seed credential_health");
    }

    fn insert_refresh_intent(
        conn: &Connection,
        op_id: &str,
        base_rev: i64,
        ts: i64,
    ) -> rusqlite::Result<usize> {
        conn.execute(
            "INSERT INTO credential_refresh_interlocks (
                refresh_op_id, grant_id, sink_id, account_id, endpoint_generation,
                base_grant_revision, phase, created_at_ms, updated_at_ms
             ) VALUES (
                ?1, 'grant-ali-1', 'sink-aliyun-1', 'acct-ali-1', 'ep-gen-1',
                ?2, 'intent', ?3, ?3
             )",
            rusqlite::params![op_id, base_rev, ts],
        )
    }

    #[test]
    fn k3_k4_refresh_interlock_phased_lifecycle_and_atomic_health_clear() {
        let conn = open_migrated_db();
        let now = now_ms();
        seed_sink_and_health(&conn, now);

        let epoch_before: i64 = conn
            .query_row(
                "SELECT hold_epoch FROM control_hold_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .expect("hold_epoch");
        insert_refresh_intent(&conn, "ref-op-1", 1, now).expect("insert intent");
        assert!(insert_refresh_intent(&conn, "ref-op-dup", 1, now).is_err());

        conn.execute(
            "UPDATE credential_refresh_interlocks SET phase = 'interlock_armed', updated_at_ms = ?1 WHERE refresh_op_id = 'ref-op-1'",
            rusqlite::params![now + 1],
        )
        .expect("arm interlock");
        let epoch_armed: i64 = conn
            .query_row(
                "SELECT hold_epoch FROM control_hold_state WHERE singleton = 1",
                [],
                |r| r.get(0),
            )
            .expect("hold_epoch armed");
        assert!(epoch_armed > epoch_before);

        // Phase skipping fails closed.
        assert!(
            conn.execute(
                "UPDATE credential_refresh_interlocks SET phase = 'promoted', promoted_grant_revision = 2, updated_at_ms = ?1 WHERE refresh_op_id = 'ref-op-1'",
                rusqlite::params![now + 2],
            )
            .is_err()
        );

        for (phase, rev, ts) in [
            ("dispatched", None, now + 2),
            ("staged", None, now + 3),
            ("promoted", Some(2_i64), now + 4),
        ] {
            conn.execute(
                "UPDATE credential_refresh_interlocks SET phase = ?1, promoted_grant_revision = COALESCE(?2, promoted_grant_revision), updated_at_ms = ?3 WHERE refresh_op_id = 'ref-op-1'",
                rusqlite::params![phase, rev, ts],
            )
            .expect("advance phase");
        }

        // Cannot clear BEFORE credential_health publishes healthy at grant_revision = 2.
        assert!(
            conn.execute(
                "UPDATE credential_refresh_interlocks SET phase = 'cleared', cleared_at_ms = ?1, updated_at_ms = ?1 WHERE refresh_op_id = 'ref-op-1'",
                rusqlite::params![now + 5],
            )
            .is_err()
        );
        conn.execute(
            "UPDATE credential_health SET grant_revision = 2, auth_state = 'healthy', last_probe_ok_at_ms = ?1, observer_seen_at_ms = ?1, updated_at_ms = ?1 WHERE grant_id = 'grant-ali-1'",
            rusqlite::params![now],
        )
        .expect("publish healthy rev 2");
        conn.execute(
            "UPDATE credential_refresh_interlocks SET phase = 'cleared', cleared_at_ms = ?1, updated_at_ms = ?1 WHERE refresh_op_id = 'ref-op-1'",
            rusqlite::params![now + 5],
        )
        .expect("clear interlock atomically");
    }

    #[test]
    fn k4_reauthorization_fences_older_refresh_operation() {
        let conn = open_migrated_db();
        let now = now_ms();
        seed_sink_and_health(&conn, now);

        insert_refresh_intent(&conn, "ref-op-2", 1, now).expect("insert op 2");
        for (phase, ts) in [
            ("interlock_armed", now + 1),
            ("dispatched", now + 2),
            ("staged", now + 3),
        ] {
            conn.execute(
                "UPDATE credential_refresh_interlocks SET phase = ?1, updated_at_ms = ?2 WHERE refresh_op_id = 'ref-op-2'",
                rusqlite::params![phase, ts],
            )
            .expect("advance op 2");
        }
        // M3: While credential_health is still healthy at base_grant_revision, fenced_aborted from 'staged' MUST fail closed!
        assert!(
            conn.execute(
                "UPDATE credential_refresh_interlocks SET phase = 'fenced_aborted', cleared_at_ms = ?1, updated_at_ms = ?1 WHERE refresh_op_id = 'ref-op-2'",
                rusqlite::params![now + 4],
            )
            .is_err(),
            "M3: cannot bypass K4 interlock via unconditional fenced_aborted after dispatch"
        );
        // Operator reauthorization advances grant_revision to 2 -> ref-op-2 MUST NOT promote!
        conn.execute(
            "UPDATE credential_health SET grant_revision = 2, observer_seen_at_ms = ?1, updated_at_ms = ?1 WHERE grant_id = 'grant-ali-1'",
            rusqlite::params![now],
        )
        .expect("operator reauth rev 2");
        assert!(
            conn.execute(
                "UPDATE credential_refresh_interlocks SET phase = 'promoted', promoted_grant_revision = 3, updated_at_ms = ?1 WHERE refresh_op_id = 'ref-op-2'",
                rusqlite::params![now + 5],
            )
            .is_err()
        );
        conn.execute(
            "UPDATE credential_refresh_interlocks SET phase = 'fenced_aborted', cleared_at_ms = ?1, updated_at_ms = ?1 WHERE refresh_op_id = 'ref-op-2'",
            rusqlite::params![now + 5],
        )
        .expect("fence abort stale op 2");
    }
}

/// P2-07/P2-08 may use this exact incremental protection evidence in the
/// shadow lane. Verified repair successors and historical marker copies are
/// protected alongside all earlier exact revisions. Integrity failures hold
/// the scope and missing or residual revisions supply reconciliation evidence.
#[allow(dead_code, reason = "P2-07/P2-08 consume incremental protection holds")]
pub(crate) fn shadow_protection(
    chain: &carrack_backup_pack::recovery_v2::shadow::AnchoredChain,
    listing: &carrack_cf_data_plane::sink_byte_movers::shadow::CompleteListing,
    markers: &[carrack_cf_data_plane::sink_byte_movers::shadow::AuthenticatedMarker],
) -> worker::Result<carrack_cf_data_plane::sink_byte_movers::shadow::ShadowProtectionClassification>
{
    carrack_cf_data_plane::sink_byte_movers::shadow::discover_protected_shadow_revisions(
        chain, listing, markers,
    )
    .map_err(|_| {
        worker::Error::RustError("Incomplete shadow protection evidence; hold exact scope".into())
    })
}

#[cfg(test)]
#[path = "../../../crates/carrack-backup-pack/src/recovery_v2/shadow/test_support.rs"]
pub(crate) mod shadow_fixture;

#[cfg(test)]
mod shadow_tests {
    use super::shadow_fixture::{Fixture, listing_page};
    use super::*;
    use carrack_cf_data_plane::sink_byte_movers::shadow::{ListingScan, authenticate_marker};

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "exercise exact missing and residual revisions alongside unchanged legacy classification"
    )]
    fn incremental_protection_reports_earlier_loss_and_routine_residue_without_scope_hold() {
        let f = Fixture::new();
        let (history, ciphertexts) = f.history(2);
        let chain = f.chain(&history);
        let locators = f.locators(&history);
        // Removing a remote marker alone is recoverable using its
        // exact independently retained signed metadata. Removing the
        // earlier D0 or adding routine residue is reported, not a scope hold.
        for removed in [None, Some(0), Some(1)] {
            let objects: Vec<_> = locators
                .iter()
                .enumerate()
                .filter(|(i, _)| Some(*i) != removed)
                .map(|(_, o)| o.clone())
                .collect();
            let mut scan = ListingScan::new(&f.scope).unwrap();
            let url = scan.next_url().unwrap().unwrap();
            scan.accept_page(&url, &listing_page(&objects, None, false))
                .unwrap();
            let listing = scan.finish().unwrap();
            let markers = listing
                .marker_candidates()
                .map(|locator| {
                    authenticate_marker(
                        &f.scope,
                        &f.signer.verifying_key_b64(),
                        &f.keys,
                        locator,
                        &ciphertexts[&locator.provider_file_id],
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>();
            let protection = shadow_protection(&chain, &listing, &markers);
            let protection = protection.unwrap();
            assert_eq!(
                protection.protected_revisions.len(),
                6 - usize::from(removed.is_some())
            );
            assert_eq!(
                protection.missing_anchored_revisions.len(),
                usize::from(removed.is_some())
            );
            assert!(protection.unreferenced_revisions.is_empty());
            if let Some(index) = removed {
                let missing = protection.missing_anchored_revisions.first().unwrap();
                assert_eq!(missing.generation_seq, 1);
                assert_eq!(missing.reservation_id, "reservation-1");
                assert_eq!(missing.locator, locators[index]);
            }
        }
        let mut extra = locators.clone();
        let mut residue = std::collections::BTreeSet::new();
        for label in ["precommit", "abandoned", "ambiguous-duplicate"] {
            let mut object = locators[1].clone();
            object.provider_file_id = format!("residue-{label}");
            object.object_name = format!("{}{label}.enc", f.scope.sink.object_prefix);
            residue.insert(object.clone());
            extra.push(object);
        }
        let mut scan = ListingScan::new(&f.scope).unwrap();
        let url = scan.next_url().unwrap().unwrap();
        scan.accept_page(&url, &listing_page(&extra, None, false))
            .unwrap();
        let listing = scan.finish().unwrap();
        let markers = listing
            .marker_candidates()
            .map(|locator| {
                authenticate_marker(
                    &f.scope,
                    &f.signer.verifying_key_b64(),
                    &f.keys,
                    locator,
                    &ciphertexts[&locator.provider_file_id],
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let classification = shadow_protection(&chain, &listing, &markers).unwrap();
        assert_eq!(classification.protected_revisions.len(), 6);
        assert_eq!(classification.unreferenced_revisions, residue);
        let legacy = PinnedSinkRootScope::new(
            "gdrive-legacy",
            SinkProviderKind::GoogleDrive,
            "my_drive",
            "shadow-folder",
            "carrack-v2-",
        )
        .unwrap();
        let mixed = [
            ListedSinkObject {
                drive_id: "my_drive".into(),
                parent_folder_id: "shadow-folder".into(),
                file_id: "legacy".into(),
                name: "carrack-v2-gen-1.committed.enc".into(),
                verified_commit_generation_seq: Some(1),
            },
            // The separate signed shadow schema can never furnish this legacy
            // cumulative classification, even on a shared physical drive.
            ListedSinkObject {
                drive_id: "my_drive".into(),
                parent_folder_id: "shadow-folder".into(),
                file_id: "shadow".into(),
                name: locators[3].object_name.clone(),
                verified_commit_generation_seq: None,
            },
        ];
        assert_eq!(
            discover_protected_commit_root_ids(&legacy, &mixed),
            vec!["legacy"]
        );
    }
    #[test]
    fn control_protection_returns_valid_extension_and_holds_invalid_evidence() {
        let f = Fixture::new();
        let (links, ciphertexts) = f.history(3);
        let chain = f.chain(&links[..2]);
        let all = f.locators(&links);
        let mut scan = ListingScan::new(&f.scope).unwrap();
        let url = scan.next_url().unwrap().unwrap();
        scan.accept_page(&url, &listing_page(&all, None, false))
            .unwrap();
        let listing = scan.finish().unwrap();
        let markers = listing
            .marker_candidates()
            .map(|o| {
                authenticate_marker(
                    &f.scope,
                    &f.signer.verifying_key_b64(),
                    &f.keys,
                    o,
                    &ciphertexts[&o.provider_file_id],
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let c = shadow_protection(&chain, &listing, &markers).unwrap();
        assert_eq!(c.protected_revisions.len(), 9);
        assert_eq!(c.beyond_anchor_markers.len(), 1);
        assert!(shadow_protection(&chain, &listing, &markers[..2]).is_err());

        let mut moved = all;
        moved[1].head_revision_id = "changed-revision".into();
        let mut scan = ListingScan::new(&f.scope).unwrap();
        let url = scan.next_url().unwrap().unwrap();
        scan.accept_page(&url, &listing_page(&moved, None, false))
            .unwrap();
        let changed = scan.finish().unwrap();
        assert!(shadow_protection(&chain, &changed, &markers).is_err());
    }

    #[test]
    fn control_protection_keeps_republished_repair_links_and_all_window_payloads() {
        let f = Fixture::new();
        let (links, mut ciphertexts) = f.repaired_history(&[(0, "loss-k"), (2, "loss-k-again")]);
        let chain = f.chain(&links);
        let mut all = f.locators(&links);
        let original = links[2].commitment.locator.clone();
        let publication = chain
            .historical_marker_publication(3, "republished", &f.keys)
            .unwrap();
        let mut copy = original.clone();
        copy.provider_file_id = "republished-repair".into();
        copy.head_revision_id = "republished-revision".into();
        copy.object_name = publication.object_name;
        ciphertexts.insert(copy.provider_file_id.clone(), publication.ciphertext);
        all.retain(|object| *object != original);
        all.push(copy.clone());
        let mut scan = ListingScan::new(&f.scope).unwrap();
        let url = scan.next_url().unwrap().unwrap();
        scan.accept_page(&url, &listing_page(&all, None, false))
            .unwrap();
        let listing = scan.finish().unwrap();
        let markers = listing
            .marker_candidates()
            .map(|o| {
                authenticate_marker(
                    &f.scope,
                    &f.signer.verifying_key_b64(),
                    &f.keys,
                    o,
                    &ciphertexts[&o.provider_file_id],
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let protected = shadow_protection(&chain, &listing, &markers).unwrap();
        assert!(protected.protected_revisions.contains(&copy));
        assert_eq!(protected.protected_revisions, all.into_iter().collect());
        assert_eq!(protected.missing_anchored_revisions.len(), 1);
        assert_eq!(
            protected
                .missing_anchored_revisions
                .first()
                .unwrap()
                .locator,
            original
        );
        assert!(protected.unreferenced_revisions.is_empty());
    }

    #[test]
    fn control_protection_holds_authenticated_forks_and_gaps() {
        use carrack_backup_pack::recovery_v2::shadow::{ObjectLocator, VerifiedWindow};
        let f = Fixture::new();
        let (links, mut bodies) = f.history(4);
        let chain = f.chain(&links[..2]);
        let mut fork = links[2].signed.marker.authority.clone();
        fork.source_pin_sha256_hex = super::shadow_fixture::hash("different extension root");
        let (branch, body) = f.retain(fork, "fork");
        bodies.insert(branch.commitment.locator.provider_file_id.clone(), body);
        let mut forked = f.locators(&links[..3]);
        forked.push(branch.commitment.locator);
        let meta = f.verify_metadata(&links);
        let gap = meta
            .windows()
            .iter()
            .filter(|w| {
                w.retained()
                    .signed
                    .marker
                    .authority
                    .reservation
                    .generation_seq
                    != 3
            })
            .flat_map(VerifiedWindow::protected_locators)
            .collect::<Vec<_>>();
        let check = |objects: &[ObjectLocator]| {
            let mut scan = ListingScan::new(&f.scope).unwrap();
            let url = scan.next_url().unwrap().unwrap();
            scan.accept_page(&url, &listing_page(objects, None, false))
                .unwrap();
            let listing = scan.finish().unwrap();
            let markers = listing
                .marker_candidates()
                .map(|o| {
                    authenticate_marker(
                        &f.scope,
                        &f.signer.verifying_key_b64(),
                        &f.keys,
                        o,
                        &bodies[&o.provider_file_id],
                    )
                    .unwrap()
                })
                .collect::<Vec<_>>();
            assert!(shadow_protection(&chain, &listing, &markers).is_err());
        };
        check(&forked);
        check(&gap);
    }
}
