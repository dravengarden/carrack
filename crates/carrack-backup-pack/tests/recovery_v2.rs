//! Canonical recovery documents and signatures independent of the Hawk CLI.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use carrack_backup_pack::recovery_v2::*;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

fn vector<T: DeserializeOwned + Serialize>(fixture: &Value, name: &str) -> T {
    let record = &fixture[name];
    let bytes = STANDARD
        .decode(record["canonical_b64"].as_str().unwrap())
        .unwrap();
    assert_eq!(sha256_bytes(&bytes), record["sha256"].as_str().unwrap());
    let parsed = parse_canonical_json(&bytes).unwrap();
    assert_eq!(canonical_json_bytes(&parsed).unwrap(), bytes);
    parsed
}

#[test]
fn canonical_recovery_documents_match_independent_golden() {
    let fixture: Value =
        serde_json::from_str(include_str!("fixtures/recovery-v2-golden.json")).unwrap();
    let verifying_key = fixture["verifying_key_b64"].as_str().unwrap();
    let signer = CheckpointSigningKey::from_bytes(
        &hex::decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap()
            .try_into()
            .unwrap(),
    );
    assert_eq!(signer.verifying_key_b64(), verifying_key);
    assert_eq!(
        checkpoint_signer_key_id(verifying_key).unwrap(),
        fixture["signer_id"].as_str().unwrap()
    );
    let inventory: GenerationInventoryRecord = vector(&fixture, "inventory");
    inventory.validate().unwrap();
    let data: DataObjectPlan = vector(&fixture, "data_plan");
    data.validate().unwrap();
    let full: FullObjectPlan = vector(&fixture, "full_plan");
    assert_eq!(
        full_plan_digest(&full).unwrap(),
        fixture["full_plan"]["sha256"].as_str().unwrap()
    );
    assert_eq!(
        full[0].plan_binding_digest_hex().unwrap(),
        fixture["entry_binding_sha256"].as_str().unwrap()
    );
    assert_eq!(DataObjectPlan::from_full_plan(&full).unwrap(), data);
    let checkpoint: SignedPreparedCheckpoint = vector(&fixture, "signed_checkpoint");
    checkpoint.verify(verifying_key).unwrap();
    assert_eq!(
        SignedPreparedCheckpoint::sign(checkpoint.checkpoint.clone(), &signer).unwrap(),
        checkpoint
    );
    let replica: ReplicaManifest = vector(&fixture, "replica_manifest");
    replica.verify_full_plan(&full).unwrap();
    let attestation: CommitAttestation = vector(&fixture, "commit_attestation");
    let sig = fixture["commit_signature_b64"].as_str().unwrap();
    attestation.verify(sig, verifying_key).unwrap();
    assert_eq!(attestation.sign(&signer).unwrap(), sig);
    let authority: RestoreAuthority = vector(&fixture, "restore_authority");
    let bytes = canonical_json_bytes(&authority).unwrap();
    let verified = RestoreAuthority::parse_and_verify(
        &bytes,
        fixture["restore_authority"]["sha256"].as_str().unwrap(),
    )
    .unwrap();
    verified.verify_checkpoint(&checkpoint).unwrap();
    let _: ExpectedKeys = vector(&fixture, "expected_keys");
    let mut bad = checkpoint;
    bad.checkpoint.namespace_root = "0".repeat(64);
    assert!(bad.verify(verifying_key).is_err());
    let mut bad = replica;
    bad.entries[0].cipher_sha256_hex = "0".repeat(64);
    assert_ne!(
        bad.replica_root_sha256().unwrap(),
        attestation.replica_root_sha256
    );
}

#[test]
fn canonical_ordinals_and_extent_coverage_fail_closed() {
    for invalid in ["D01", "D", "R1", "D-1", "D9007199254740992"] {
        assert!(ordinal_index(invalid, ObjectRole::Data).is_err());
    }
    let mut record = GenerationInventoryRecord {
        schema: GENERATION_INVENTORY_SCHEMA.to_owned(),
        base_member_id: "file".to_owned(),
        path: "member".to_owned(),
        total_length: MAX_EXTENT_BYTES + 10,
        whole_file_sha256: "1".repeat(64),
        extent_bytes: MAX_EXTENT_BYTES,
        first_member_ordinal: 0,
        extents: vec![
            InventoryExtent {
                index: 0,
                offset: 0,
                length: MAX_EXTENT_BYTES,
                logical_member_id: extent_member_id("file", 0).unwrap(),
                sha256: "2".repeat(64),
            },
            InventoryExtent {
                index: 1,
                offset: MAX_EXTENT_BYTES,
                length: 10,
                logical_member_id: extent_member_id("file", 1).unwrap(),
                sha256: "3".repeat(64),
            },
        ],
    };
    record.validate().unwrap();
    record.extents[1].offset -= 1;
    assert!(record.validate().is_err());
}

// Same deterministic fixtures exercise native recovery, Worker protection,
// and the isolated CLI. No production keys, credentials or network.
#[path = "../src/recovery_v2/shadow/test_support.rs"]
mod shadow_fixture;

#[test]
fn shadow_signed_metadata_marker_is_canonical_bounded_and_encrypted() {
    use carrack_backup_pack::recovery_v2::shadow::*;
    let f = shadow_fixture::Fixture::new();
    let (history, ciphertexts) = f.history(1);
    let marker = &history[0];
    let bytes = marker.signed.canonical_bytes().unwrap();
    assert_eq!(
        parse_canonical_json::<SignedCommitMarker>(&bytes).unwrap(),
        marker.signed
    );
    assert_eq!(sha256_bytes(&bytes), marker.commitment.marker_sha256_hex);
    let ciphertext = &ciphertexts[&marker.commitment.locator.provider_file_id];
    assert_eq!(
        sha256_bytes(ciphertext),
        marker.commitment.locator.cipher_sha256_hex
    );
    assert_eq!(
        SignedCommitMarker::decrypt(ciphertext, &f.keys, &f.scope, &f.signer.verifying_key_b64())
            .unwrap(),
        marker.signed
    );
    let mut changed = ciphertext.clone();
    *changed.last_mut().unwrap() ^= 1;
    assert!(
        SignedCommitMarker::decrypt(&changed, &f.keys, &f.scope, &f.signer.verifying_key_b64())
            .is_err()
    );
    assert!(
        SignedCommitMarker::decrypt(
            ciphertext,
            &f.keys,
            &f.scope,
            &f.operator.verifying_key_b64()
        )
        .is_err()
    );

    let mut changed = marker.signed.clone();
    changed.marker.authority.reservation.reservation_id = "reservation-substitution".into();
    assert!(
        changed
            .verify(&f.scope, &f.signer.verifying_key_b64())
            .is_err()
    );
    let mut scope = f.scope.clone();
    scope.sink.account_id = "other-account".into();
    assert!(
        marker
            .signed
            .verify(&scope, &f.signer.verifying_key_b64())
            .is_err()
    );
    changed.marker.authority.signed_checkpoint_b64 =
        "x".repeat(usize::try_from(MAX_MARKER_BYTES).unwrap());
    assert!(changed.canonical_bytes().is_err());
    let mut noncanonical = bytes;
    noncanonical.push(b'\n');
    assert!(parse_canonical_json::<SignedCommitMarker>(&noncanonical).is_err());
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "dual custody, partial replay and monotonic refresh regression"
)]
fn shadow_anchor_dual_receipts_bind_full_history_and_monotonic_refresh() {
    use carrack_backup_pack::recovery_v2::shadow::*;
    let f = shadow_fixture::Fixture::new();
    let (history, _) = f.history(2);
    let (old, old_receipts) = f.anchored(&history[..1]);
    let (head, head_receipts) = f.anchored(&history);
    let latest = AnchorPin {
        revision: head.anchor.anchor_revision,
        sha256_hex: head.digest().unwrap(),
    };
    let previous = old_receipts.map(|receipt| CustodyAppend {
        anchor: old.clone(),
        receipt,
    });
    let metadata = f.verify_metadata(&history);
    let chain = AnchoredChain::verify(
        metadata.clone(),
        head.clone(),
        head_receipts.clone(),
        &f.custody_pins,
        &[latest.clone(), latest.clone()],
    )
    .unwrap();
    let end = head.anchor.marker_verified_at_ms + ANCHOR_FRESHNESS_MS;
    assert!(chain.fresh_for_head(&head.anchor.head, end - 1));
    assert!(!chain.fresh_for_head(&head.anchor.head, end));
    assert!(!chain.fresh_for_head(&old.anchor.head, head.anchor.issued_at_ms + 20));
    assert!(
        AnchoredChain::verify(
            metadata.clone(),
            head.clone(),
            head_receipts.clone(),
            &f.custody_pins,
            &[
                AnchorPin {
                    revision: old.anchor.anchor_revision,
                    sha256_hex: old.digest().unwrap()
                },
                latest.clone()
            ]
        )
        .is_err()
    );
    assert!(
        AnchoredChain::verify(
            metadata.clone(),
            head.clone(),
            [head_receipts[0].clone(), head_receipts[0].clone()],
            &f.custody_pins,
            &[latest.clone(), latest]
        )
        .is_err()
    );

    // Loss of the first export's response: the domain can reconfirm the
    // SAME immutable anchor, even after a late partial export.
    let stored = head.anchor.issued_at_ms + 10;
    let first = SignedCustodyReceipt::for_durable_append(
        &head,
        &metadata,
        Some(&previous[0]),
        &f.custody_pins[0],
        &f.custodians[0],
        stored,
    )
    .unwrap();
    let partial = CustodyAppend {
        anchor: head.clone(),
        receipt: first.clone(),
    };
    let reconfirm = SignedCustodyReceipt::for_durable_append(
        &head,
        &metadata,
        Some(&partial),
        &f.custody_pins[0],
        &f.custodians[0],
        stored + ANCHOR_FRESHNESS_MS,
    )
    .unwrap();
    assert_eq!(
        first.receipt.anchor_sha256_hex,
        reconfirm.receipt.anchor_sha256_hex
    );
    assert_eq!(
        first.receipt.retained_metadata_sha256_hex,
        reconfirm.receipt.retained_metadata_sha256_hex
    );
    assert!(
        SignedCustodyReceipt::for_durable_append(
            &old,
            &f.verify_metadata(&history[..1]),
            Some(&partial),
            &f.custody_pins[0],
            &f.custodians[0],
            stored + 1
        )
        .is_err()
    );

    let refreshed = f.anchor(&history, Some(&head), end + 10);
    let prior = head_receipts.map(|receipt| CustodyAppend {
        anchor: head.clone(),
        receipt,
    });
    let fresh_receipts = f.receipts(&refreshed, &history, Some(&prior), end + 12);
    assert_eq!(refreshed.anchor.head, head.anchor.head);
    assert_eq!(
        refreshed.anchor.anchor_revision,
        head.anchor.anchor_revision + 1
    );
    let pin = AnchorPin {
        revision: refreshed.anchor.anchor_revision,
        sha256_hex: refreshed.digest().unwrap(),
    };
    let refreshed_chain = AnchoredChain::verify(
        metadata,
        refreshed,
        fresh_receipts,
        &f.custody_pins,
        &[pin.clone(), pin],
    )
    .unwrap();
    assert!(refreshed_chain.fresh_for_head(&head.anchor.head, end + 13));
}

#[test]
fn shadow_chain_rejects_missing_links_predecessor_forks_and_scope_drift() {
    use carrack_backup_pack::recovery_v2::shadow::*;
    let f = shadow_fixture::Fixture::new();
    let (history, _) = f.history(3);
    let key = f.signer.verifying_key_b64();
    assert!(
        VerifiedMetadata::verify(
            vec![history[0].clone(), history[2].clone()],
            &f.pins(),
            &key
        )
        .is_err()
    );
    assert!(
        VerifiedMetadata::verify(
            vec![history[0].clone(), history[0].clone()],
            &f.pins(),
            &key
        )
        .is_err()
    );
    let mut fork = history[1].signed.marker.authority.clone();
    fork.predecessor.reservation_id = Some("incorrect-reservation".into());
    let (fork, _) = f.retain(fork, "fork");
    assert!(VerifiedMetadata::verify(vec![history[0].clone(), fork], &f.pins(), &key).is_err());
    let mut scope = f.scope.clone();
    scope.activation_seq += 1;
    assert!(
        VerifiedMetadata::verify(
            history,
            &RecoveryHistory {
                enrollment: scope.enrollment(),
                activations: vec![scope.activation()]
            },
            &key
        )
        .is_err()
    );
}

#[test]
fn genesis_rejects_repair_and_repaired_anchor_claims() {
    use carrack_backup_pack::recovery_v2::shadow::*;
    let f = shadow_fixture::Fixture::new();
    let (history, _) = f.history(1);
    let mut marker = history[0].signed.marker.clone();
    marker.repair = Some(SignedHistoricalRepairLink {
        link: HistoricalRepairLink {
            schema: "carrack-v2-shadow-historical-repair-link/v1".into(),
            archive_id: f.scope.archive_id.clone(),
            scope_sha256_hex: f.scope.digest().unwrap(),
            affected_reservation_id: "old-reservation".into(),
            affected_proof_id: "old-proof".into(),
            affected_checkpoint_sha256_hex: "a".repeat(64),
            incident_id: "loss-id".into(),
            successor_reservation_id: "repair-reservation".into(),
            successor_checkpoint_sha256_hex: "b".repeat(64),
        },
        signature_b64: history[0].signed.signature_b64.clone(),
    });
    assert!(SignedCommitMarker::sign(marker, &f.scope, &f.signer).is_err());
    let (anchor, _) = f.anchored(&history);
    let mut repaired = anchor.anchor;
    repaired.repaired_chain = Some(RepairedChainBinding {
        signed_links_sha256_hex: "a".repeat(64),
        active_window_set_sha256_hex: "b".repeat(64),
    });
    assert!(SignedHeadAnchor::sign(repaired, &f.pins(), &f.signer).is_err());
}

#[test]
fn repaired_anchor_binds_non_head_and_repeated_supersession() {
    use carrack_backup_pack::recovery_v2::shadow::*;
    let f = shadow_fixture::Fixture::new();
    let (links, _) = f.repaired_history(&[(0, "loss-1"), (2, "loss-3")]);
    let chain = f.chain(&links);
    let m = chain.metadata();
    assert_eq!(m.windows().len(), 4);
    assert_eq!(m.active_window_indices(2).unwrap(), [0, 1]);
    assert_eq!(m.active_window_indices(3).unwrap(), [2, 1]);
    assert_eq!(m.active_window_indices(4).unwrap(), [3, 1]);
    assert_eq!(m.superseding_window(1).unwrap().retained(), &links[2]);
    assert_eq!(m.superseding_window(3).unwrap().retained(), &links[3]);
    assert!(m.superseding_window(2).is_none());
    assert_eq!(
        chain.anchor().anchor.repaired_chain.as_ref(),
        m.repaired_chain()
    );
    assert_eq!(
        links[2].signed.marker.authority.predecessor,
        links[1].signed.marker.authority.head()
    );

    // The first repair can anchor historic, already verified commits that
    // could not finish dual export before the live head advanced.
    let (prior, receipts) = f.anchored(&links[..1]);
    let old = receipts.map(|receipt| CustodyAppend {
        anchor: prior.clone(),
        receipt,
    });
    let repaired = f.anchor(
        &links[..3],
        Some(&prior),
        links[2].signed.marker.authority.committed_at_ms + 10,
    );
    assert_eq!(
        (
            repaired.anchor.anchor_revision,
            repaired.anchor.head.generation_seq
        ),
        (2, 3)
    );
    f.receipts(
        &repaired,
        &links[..3],
        Some(&old),
        repaired.anchor.issued_at_ms + 1,
    );

    let mut truncated = chain.anchor().anchor.clone();
    truncated.repaired_chain = None;
    assert!(truncated.verify_metadata(m).is_err());
    let mut changed = chain.anchor().anchor.clone();
    changed
        .repaired_chain
        .as_mut()
        .unwrap()
        .active_window_set_sha256_hex = shadow_fixture::hash("different active selection");
    assert!(changed.verify_metadata(m).is_err());
    changed.marker_verified_at_ms += 1;
    changed.issued_at_ms += 1;
    changed.anchor_revision += 1;
    changed.previous_anchor_sha256_hex = chain.anchor().digest().unwrap();
    assert!(changed.verify_append(Some(chain.anchor())).is_err());
}

#[test]
fn signed_repair_rejects_bad_target_repeated_incident_and_changed_roots() {
    use carrack_backup_pack::recovery_v2::{SignedPreparedCheckpoint, shadow::*};
    let f = shadow_fixture::Fixture::new();
    let (mut links, _) = f.repaired_history(&[(0, "loss-1")]);
    let key = f.signer.verifying_key_b64();
    let original = &links[0].signed.marker.authority;
    let successor = &links[2].signed.marker.authority;
    let head = links[1].signed.marker.authority.head();
    let verify = |prefix: &[RetainedMarker], a, signed_link| {
        let mut chain = prefix.to_vec();
        chain.push(f.retain_with_repair(a, "alternative", Some(signed_link)).0);
        VerifiedMetadata::verify(chain, &f.pins(), &key)
    };
    let exact = links[2].signed.marker.repair.as_ref().unwrap();
    let mut forged = links[2].signed.marker.clone();
    forged.repair.as_mut().unwrap().signature_b64 = links[1].signed.signature_b64.clone();
    assert!(SignedCommitMarker::sign(forged, &f.scope, &f.signer).is_err());
    let mut wrong_proof = exact.link.clone();
    wrong_proof.affected_proof_id = "different-proof".into();
    assert!(verify(&links[..2], successor.clone(), f.sign_repair(wrong_proof)).is_err());
    let mut missing = exact.link.clone();
    missing.affected_reservation_id = "absent-reservation".into();
    assert!(verify(&links[..2], successor.clone(), f.sign_repair(missing)).is_err());
    let mut wrong_checkpoint = exact.link.clone();
    wrong_checkpoint.affected_checkpoint_sha256_hex =
        shadow_fixture::hash("other committed checkpoint");
    assert!(
        verify(
            &links[..2],
            successor.clone(),
            f.sign_repair(wrong_checkpoint)
        )
        .is_err()
    );

    for membership in [true, false] {
        let mut cp = f.successor_checkpoint(&head, original);
        let different = shadow_fixture::hash("drift");
        if membership {
            cp.logical_membership_root = different;
        } else {
            cp.namespace_root = different;
        }
        let signed = SignedPreparedCheckpoint::sign(cp, &f.signer).unwrap();
        let a = f.authority(head.clone(), &signed, &f.manifest(3));
        let repair = f.repair_link(original, &a, "loss-1");
        assert!(verify(&links[..2], a, repair).is_err());
    }
    let repaired_head = successor.head();
    let cp = SignedPreparedCheckpoint::sign(
        f.successor_checkpoint(&repaired_head, successor),
        &f.signer,
    )
    .unwrap();
    let a = f.authority(repaired_head, &cp, &f.manifest(4));
    assert!(verify(&links, a.clone(), f.repair_link(successor, &a, "loss-1")).is_err());
    assert!(
        verify(
            &links,
            a.clone(),
            f.repair_link(original, &a, "forked-repair")
        )
        .is_err()
    );

    // A new signature over just the successor's ordinary predecessor no
    // longer matches the previously dual-exported metadata commitment.
    let anchored = f.chain(&links);
    let (stripped, _) = f.retain(successor.clone(), "stripped");
    links[2] = stripped;
    assert!(
        anchored
            .anchor()
            .anchor
            .verify_metadata(&f.verify_metadata(&links))
            .is_err()
    );
}

#[test]
fn shadow_prefix_contract_accepts_exact_upstream_namespace_forms() {
    use carrack_backup_pack::recovery_v2::shadow::*;
    for prefix in [
        "carrack-v2-shadow-hl-raw-".to_owned(),
        "carrack-v2-shadow-hl-raw".to_owned(),
        "carrack-v2-shadow-HL.raw-".to_owned(),
        format!("{SHADOW_PREFIX}{}", "X".repeat(128 - SHADOW_PREFIX.len())),
    ] {
        assert!(is_shadow_prefix(&prefix));
        let mut f = shadow_fixture::Fixture::new();
        f.scope.sink.object_prefix = prefix.clone();
        let (links, ciphertexts) = f.history(1);
        let marker = &links[0];
        assert!(
            marker
                .commitment
                .locator
                .object_name
                .starts_with(&format!("{prefix}gen-1-"))
        );
        assert_eq!(
            SignedCommitMarker::decrypt_for_history(
                &ciphertexts[&marker.commitment.locator.provider_file_id],
                &f.keys,
                &f.pins(),
                &f.signer.verifying_key_b64()
            )
            .unwrap(),
            marker.signed
        );
        f.chain(&links);
    }
    for invalid in [
        SHADOW_PREFIX,
        "carrack-v2-shadow-hl/raw",
        "carrack-v2-shadow-hl:raw",
        "carrack-v2-other",
        "carrack-v2-shadow-hl raw",
    ] {
        assert!(!is_shadow_prefix(invalid));
    }
    assert!(!is_shadow_prefix(&format!(
        "{SHADOW_PREFIX}{}",
        "x".repeat(129 - SHADOW_PREFIX.len())
    )));
}

#[test]
fn cross_activation_anchors_pin_monotonic_history_and_reject_rewrites() {
    use carrack_backup_pack::recovery_v2::shadow::*;
    let mut f = shadow_fixture::Fixture::new();
    let (mut links, _) = f.history(1);
    let (first, first_receipts) = f.anchored(&links);
    let old_pin = f.scope.activation();
    let prior = links[0].signed.marker.authority.head();
    f.reactivate_with_layout(true, "layout-v2");
    f.encoder_revision = shadow_fixture::ENCODER_V2.into();
    let cp = f.checkpoint(2, &prior);
    links.push(
        f.retain(f.authority(prior, &cp, &f.manifest(2)), "second")
            .0,
    );
    let pins = f.pins();
    let key = f.signer.verifying_key_b64();
    assert_eq!(pins.scope_for(1).unwrap().layout_spec_ref, "layout-v1");
    assert_eq!(pins.scope_for(2).unwrap().layout_spec_ref, "layout-v2");
    // First anchor remains authentic under the longer append-only history.
    first.verify(&pins, &key).unwrap();
    let second = f.anchor(
        &links,
        Some(&first),
        links[1].signed.marker.authority.committed_at_ms + 10,
    );
    assert_eq!(
        second.anchor.scope_sha256_hex,
        first.anchor.scope_sha256_hex
    );
    assert_ne!(
        second.anchor.activation_history_sha256_hex,
        first.anchor.activation_history_sha256_hex
    );
    let previous = first_receipts.map(|receipt| CustodyAppend {
        anchor: first.clone(),
        receipt,
    });
    let receipts = f.receipts(
        &second,
        &links,
        Some(&previous),
        second.anchor.issued_at_ms + 1,
    );
    let latest = AnchorPin {
        revision: second.anchor.anchor_revision,
        sha256_hex: second.digest().unwrap(),
    };
    let chain = AnchoredChain::verify(
        f.verify_metadata(&links),
        second.clone(),
        receipts,
        &f.custody_pins,
        &[latest.clone(), latest],
    )
    .unwrap();
    assert!(chain.fresh_for_head(&second.anchor.head, second.anchor.issued_at_ms + 2));
    assert!(!chain.fresh_for_head(&first.anchor.head, second.anchor.issued_at_ms + 2));

    let mut changed = pins.clone();
    changed.activations[0].approved_destinations_digest_hex = "a".repeat(64);
    assert!(first.verify(&changed, &key).is_err());
    assert!(second.verify(&changed, &key).is_err());
    assert!(VerifiedMetadata::verify(links.clone(), &changed, &key).is_err());
    let mut wrong_layout = pins.clone();
    wrong_layout.activations[0].layout_spec_ref = "layout-v2".into();
    assert!(first.verify(&wrong_layout, &key).is_err());
    assert!(second.verify(&wrong_layout, &key).is_err());
    assert!(VerifiedMetadata::verify(links.clone(), &wrong_layout, &key).is_err());
    let mut missing = pins.clone();
    missing.activations.pop();
    assert!(VerifiedMetadata::verify(links.clone(), &missing, &key).is_err());

    let mut refresh = first.anchor.clone();
    refresh.anchor_revision += 1;
    refresh.previous_anchor_sha256_hex = first.digest().unwrap();
    refresh.activation_seq = 2;
    refresh.policy_content_digest_hex = f.scope.policy_content_digest_hex.clone();
    refresh.activation_history_sha256_hex = pins.digest_through(2).unwrap();
    refresh.marker_verified_at_ms += 1;
    refresh.issued_at_ms += 1;
    assert!(refresh.verify_append(Some(&first)).is_err());

    // Even correctly signed historical scope cannot roll back the
    // activation sequence of the next committed generation.
    f.scope = pins.scope_for(old_pin.activation_seq).unwrap();
    let prior = links[1].signed.marker.authority.head();
    let cp = f.checkpoint(3, &prior);
    links.push(
        f.retain(f.authority(prior, &cp, &f.manifest(3)), "rollback")
            .0,
    );
    assert!(VerifiedMetadata::verify(links, &pins, &key).is_err());
}

#[test]
fn shadow_encoder_is_window_specific_even_within_one_activation() {
    let mut f = shadow_fixture::Fixture::new();
    let (mut links, _) = f.history(1);
    let first = f.anchored(&links).0;
    let prior = links[0].signed.marker.authority.head();
    let scope_digest = f.scope.digest().unwrap();
    f.encoder_revision = shadow_fixture::ENCODER_V2.into();
    let cp = f.checkpoint(2, &prior);
    links.push(
        f.retain(f.authority(prior, &cp, &f.manifest(2)), "new-encoder")
            .0,
    );
    let chain = f.chain(&links);
    assert_eq!(
        first.anchor.scope_sha256_hex,
        chain.anchor().anchor.scope_sha256_hex
    );
    assert_eq!(
        first.anchor.activation_history_sha256_hex,
        chain.anchor().anchor.activation_history_sha256_hex
    );
    assert_eq!(chain.metadata().windows().len(), 2);
    assert!(
        links
            .iter()
            .all(|link| link.signed.marker.scope_sha256_hex == scope_digest)
    );
    assert_eq!(
        links[0].signed.marker.authority.encoder_revision,
        shadow_fixture::ENCODER_V1
    );
    assert_eq!(
        links[1].signed.marker.authority.encoder_revision,
        shadow_fixture::ENCODER_V2
    );
    let mut wrong = links[1].signed.marker.authority.clone();
    // Both revisions are valid V4 identities, but the authority must bind
    // the exact encoder in the independently signed prepared checkpoint.
    wrong.encoder_revision = shadow_fixture::ENCODER_V1.into();
    assert!(
        wrong
            .verify(&f.scope, &f.signer.verifying_key_b64())
            .is_err()
    );
    assert_eq!(wrong.scope().digest().unwrap(), scope_digest);
}

#[test]
fn shadow_rejects_non_v4_encoder_identity_even_in_consistently_signed_documents() {
    use carrack_backup_pack::recovery_v2::shadow::*;
    let mut f = shadow_fixture::Fixture::new();
    let key = f.signer.verifying_key_b64();
    for revision in [
        "fixture-encoder/v1",
        "zstd/1.5/level-3/window-log-23/member-codes-v1",
        "zstd/1..6/level-3/window-log-23/member-codes-v1",
        "zstd/1.5.-6/level-3/window-log-23/member-codes-v1",
        "zstd/1.5.6/level-4/window-log-23/member-codes-v1",
        "zstd/1.5.6/level-3/window-log-0/member-codes-v1",
        "zstd/1.5.6/level-3/window-log-023/member-codes-v1",
        "zstd/1.5.6/level-3/window-log-256/member-codes-v1",
        "zstd/1.5.6/level-3/window-log-23/member-codes-v2",
        "zstd/1.5.6/level-3/window-log-23/member-codes-v1/extra",
    ] {
        f.encoder_revision = revision.into();
        let predecessor = HeadRef::genesis();
        // Legacy signed checkpoints deliberately permit arbitrary nonempty
        // revisions within their text bounds. Do not change their grammar.
        let checkpoint = f.checkpoint(1, &predecessor);
        let authority = f.authority(predecessor, &checkpoint, &f.manifest(1));
        assert!(
            authority.verify(&f.scope, &key).is_err(),
            "accepted {revision}"
        );
        // Explicitly check that the rejected authority carried the same
        // encoder as its signed checkpoint, not a digest/signature error.
        assert_eq!(
            authority.encoder_revision,
            checkpoint.checkpoint.encoder_revision
        );
        checkpoint.verify(&key).unwrap();
    }
    f.encoder_revision = shadow_fixture::ENCODER_V1.into();
    let (links, _) = f.history(1);
    let mut oversized = links[0].signed.marker.authority.clone();
    oversized.encoder_revision = format!(
        "zstd/1.5.{}/level-3/window-log-23/member-codes-v1",
        "7".repeat(256)
    );
    assert!(oversized.verify(&f.scope, &key).is_err());
}
