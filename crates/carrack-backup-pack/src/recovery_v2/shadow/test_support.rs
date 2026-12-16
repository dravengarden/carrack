//! Synthetic deterministic shadow recovery fixtures shared by local tests.
//! Included only by test modules in the recovery, data-plane and CLI crates.
#![allow(dead_code, reason = "shared synthetic recovery fixture helpers")]

use base64::{Engine as _, engine::general_purpose::STANDARD};
use carrack_backup_pack::{
    ArchiveKeyStatus, ArchiveMasterKey, ExportedArchiveKey, KEYRING_EXPORT_SCHEMA,
    KeyringExportBundle, V4_PACK_FORMAT_REVISION, canonical_physical_root_slug,
    carrenc1_encoded_bytes, encrypt_carrenc1_bytes,
    recovery_v2::{
        COMMIT_ATTESTATION_SCHEMA, CheckpointSigningKey, CommitAttestation, KeyringAnchor,
        NATIVE_VERIFIER_REVISION, ObjectRole, PREPARED_CHECKPOINT_SCHEMA, PreparedCheckpoint,
        REPLICA_MANIFEST_SCHEMA, ReplicaManifest, ReplicaManifestEntry, ReplicaVerificationMode,
        RestoreSinkPin, SignedPreparedCheckpoint, ZERO_SHA256, canonical_json_bytes,
        canonical_sha256, checkpoint_signer_key_id, counted_replica_set_digest, sha256_bytes,
        shadow::*,
    },
};
use serde_json::{Value, json};
use std::collections::BTreeMap;

pub const NOW: u64 = 1_700_000_000_000;
pub const ENCODER_V1: &str = "zstd/1.5.6/level-3/window-log-23/member-codes-v1";
pub const ENCODER_V2: &str = "zstd/1.5.7/level-3/window-log-23/member-codes-v1";

pub fn hash(s: &str) -> String {
    sha256_bytes(s.as_bytes())
}

pub struct Fixture {
    pub scope: RecoveryScope,
    pub encoder_revision: String,
    pub activations: Vec<ActivationBinding>,
    pub signer: CheckpointSigningKey,
    pub custodians: [CheckpointSigningKey; 2],
    pub custody_pins: [CustodyPin; 2],
    pub operator: CheckpointSigningKey,
    pub key: ArchiveMasterKey,
    pub keys: KeyringExportBundle,
}

impl Fixture {
    pub fn new() -> Self {
        let archive = "shadow-fixture".to_owned();
        let signer = CheckpointSigningKey::from_bytes(&[17; 32]);
        let custodians = [
            CheckpointSigningKey::from_bytes(&[18; 32]),
            CheckpointSigningKey::from_bytes(&[19; 32]),
        ];
        let custody_pins = [
            CustodyPin {
                domain: "offline-a".into(),
                signer: custodians[0].verifying_key_b64(),
            },
            CustodyPin {
                domain: "offline-b".into(),
                signer: custodians[1].verifying_key_b64(),
            },
        ];
        let key = ArchiveMasterKey::from_bytes([21; 32]);
        let keys = KeyringExportBundle {
            schema: KEYRING_EXPORT_SCHEMA.into(),
            archive_id: archive.clone(),
            exported_at_ms: NOW,
            ed25519_verify_public_key_b64: signer.verifying_key_b64(),
            keys: vec![ExportedArchiveKey {
                key_id: key.key_id_hex(),
                key_material_b64: STANDARD.encode([21; 32]).into(),
                created_at_ms: NOW - 1000,
                status: ArchiveKeyStatus::Active,
            }],
        };
        let scope = RecoveryScope {
            enrollment_id: "enrollment-fixture".into(),
            archive_id: archive.clone(),
            physical_root_slug: canonical_physical_root_slug(&archive).unwrap(),
            activation_seq: 1,
            policy_content_digest_hex: hash("policy"),
            approved_destinations_digest_hex: hash("policy destinations"),
            source_dataset_id: "raw-dataset".into(),
            source_archive_id: "raw-archive".into(),
            source_root_slug: "raw-root".into(),
            stream_id: "raw-feed".into(),
            layout_spec_ref: "layout-v1".into(),
            sink: RestoreSinkPin {
                sink_id: "gdrive-shadow".into(),
                account_id: "google-shadow".into(),
                endpoint_generation: "eg1".into(),
                drive_id: "my_drive".into(),
                root_folder_id: "shadow-folder".into(),
                object_prefix: "carrack-v2-shadow-fixture-".into(),
            },
        };
        Self {
            scope,
            encoder_revision: ENCODER_V1.into(),
            activations: Vec::new(),
            signer,
            custodians,
            custody_pins,
            operator: CheckpointSigningKey::from_bytes(&[20; 32]),
            key,
            keys,
        }
    }

    pub fn pins(&self) -> RecoveryHistory {
        RecoveryHistory {
            enrollment: self.scope.enrollment(),
            activations: if self.activations.is_empty() {
                vec![self.scope.activation()]
            } else {
                self.activations.clone()
            },
        }
    }

    pub fn reactivate(&mut self, move_destination: bool) {
        let layout = self.scope.layout_spec_ref.clone();
        self.reactivate_with_layout(move_destination, &layout);
    }

    pub fn reactivate_with_layout(&mut self, move_destination: bool, layout: &str) {
        if self.activations.is_empty() {
            self.activations.push(self.scope.activation());
        }
        self.scope.activation_seq += 1;
        self.scope.policy_content_digest_hex = hash("new approved policy");
        self.scope.approved_destinations_digest_hex = hash("new approved destinations");
        self.scope.layout_spec_ref = layout.into();
        if move_destination {
            self.scope.sink.root_folder_id = "shadow-new-root".into();
            self.scope.sink.object_prefix = "carrack-v2-shadow-HL.raw".into();
            self.scope.sink.endpoint_generation = "eg2".into();
        }
        self.activations.push(self.scope.activation());
    }

    pub fn keyring_anchor(&self) -> KeyringAnchor {
        KeyringAnchor {
            archive_id: self.scope.archive_id.clone(),
            key_ids: self.keys.keys.iter().map(|k| k.key_id.clone()).collect(),
            key_id_set_digest: self.keys.key_id_set_digest().unwrap(),
            ed25519_verify_public_key_b64: self.signer.verifying_key_b64(),
            export_sha256_hex: self.keys.encode_canonical().unwrap().1,
            anchor_seq: 1,
        }
    }

    pub fn manifest(&self, seq: u64) -> ReplicaManifest {
        let entries = [("D0", ObjectRole::Data), ("R0", ObjectRole::Recovery)]
            .into_iter()
            .map(|(ordinal, role)| {
                let name = format!("{seq}-{ordinal}");
                ReplicaManifestEntry {
                    ordinal: ordinal.into(),
                    role,
                    plaintext_sha256_hex: hash(&format!("plain-{name}")),
                    plaintext_bytes: 4096,
                    wire_version: 4,
                    member_range_digest_hex: if role == ObjectRole::Data {
                        Some(hash(&format!("range-{name}")))
                    } else {
                        None
                    },
                    key_id: self.key.key_id_hex(),
                    provider_file_id: format!("file-{name}"),
                    head_revision_id: format!("rev-{name}"),
                    remote_object_name: format!(
                        "{}gen-{name}-att-one.enc",
                        self.scope.sink.object_prefix
                    ),
                    encoded_bytes: carrenc1_encoded_bytes(4096).unwrap(),
                    cipher_sha256_hex: hash(&format!("cipher-{name}")),
                    frame_manifest_digest_hex: hash(&format!("frames-{name}")),
                    verification_mode: ReplicaVerificationMode::FullReadback,
                    verified_at_ms: NOW + seq * 1000,
                }
            })
            .collect();
        ReplicaManifest {
            schema: REPLICA_MANIFEST_SCHEMA.into(),
            entries,
        }
    }

    pub fn checkpoint(&self, seq: u64, previous: &HeadRef) -> SignedPreparedCheckpoint {
        SignedPreparedCheckpoint::sign(
            PreparedCheckpoint {
                schema: PREPARED_CHECKPOINT_SCHEMA.into(),
                archive_id: self.scope.archive_id.clone(),
                dataset_id: self.scope.archive_id.clone(),
                generation_seq: seq,
                predecessor_checkpoint_sha256: previous.checkpoint_sha256.clone(),
                logical_membership_root: hash(&format!("logical-{seq}")),
                namespace_root: hash(&format!("namespace-{seq}")),
                physical_plan_root: hash(&format!("physical-{seq}")),
                key_ids: self.keys.keys.iter().map(|k| k.key_id.clone()).collect(),
                key_id_set_digest: self.keys.key_id_set_digest().unwrap(),
                packer_revision: V4_PACK_FORMAT_REVISION.into(),
                encoder_revision: self.encoder_revision.clone(),
                native_verifier_revision: NATIVE_VERIFIER_REVISION.into(),
            },
            &self.signer,
        )
        .unwrap()
    }

    pub fn authority(
        &self,
        previous: HeadRef,
        checkpoint: &SignedPreparedCheckpoint,
        manifest: &ReplicaManifest,
    ) -> CommittedAuthority {
        let cp = &checkpoint.checkpoint;
        let seq = cp.generation_seq;
        let replica_root = manifest.replica_root_sha256().unwrap();
        let checkpoint_sha = checkpoint.reserved_checkpoint_sha256().unwrap();
        let att = CommitAttestation {
            schema: COMMIT_ATTESTATION_SCHEMA.into(),
            archive_id: cp.archive_id.clone(),
            generation_seq: seq,
            predecessor_checkpoint_sha256: previous.checkpoint_sha256.clone(),
            reserved_checkpoint_sha256: checkpoint_sha.clone(),
            replica_root_sha256: replica_root.clone(),
            counted_replica_set_digest: counted_replica_set_digest(&[(
                self.scope.sink.sink_id.clone(),
                self.scope.sink.account_id.clone(),
                self.scope.sink.endpoint_generation.clone(),
                replica_root.clone(),
            )])
            .unwrap(),
            committed_at_ms: NOW + seq * 1000 + 1,
        };
        CommittedAuthority {
            schema: COMMITTED_AUTHORITY_SCHEMA.into(),
            reservation: ReservationRef {
                enrollment_id: self.scope.enrollment_id.clone(),
                reservation_id: format!("reservation-{seq}"),
                generation_seq: seq,
            },
            archive_id: cp.archive_id.clone(),
            dataset_id: cp.dataset_id.clone(),
            physical_root_slug: self.scope.physical_root_slug.clone(),
            activation_seq: self.scope.activation_seq,
            policy_content_digest_hex: self.scope.policy_content_digest_hex.clone(),
            approved_destinations_digest_hex: self.scope.approved_destinations_digest_hex.clone(),
            source_dataset_id: self.scope.source_dataset_id.clone(),
            source_archive_id: self.scope.source_archive_id.clone(),
            source_root_slug: self.scope.source_root_slug.clone(),
            stream_id: self.scope.stream_id.clone(),
            predecessor: previous,
            reserved_checkpoint_sha256: checkpoint_sha,
            source_manifest_sha256_hex: cp.logical_membership_root.clone(),
            source_pin_sha256_hex: hash(&format!("source pin {seq}")),
            layout_spec_ref: self.scope.layout_spec_ref.clone(),
            encoder_revision: cp.encoder_revision.clone(),
            frozen_plan_digest_hex: hash(&format!("frozen plan {seq}")),
            signed_checkpoint_b64: STANDARD.encode(canonical_json_bytes(checkpoint).unwrap()),
            verifying_key_b64: self.signer.verifying_key_b64(),
            signer_key_id: checkpoint_signer_key_id(&self.signer.verifying_key_b64()).unwrap(),
            key_id_set_digest_hex: cp.key_id_set_digest.clone(),
            sink: self.scope.sink.clone(),
            proof_id: format!("proof-{seq}"),
            namespace_root_sha256: cp.namespace_root.clone(),
            replica_root_sha256_hex: replica_root,
            replica_manifest_b64: STANDARD.encode(canonical_json_bytes(manifest).unwrap()),
            commit_attestation_b64: STANDARD.encode(canonical_json_bytes(&att).unwrap()),
            commit_attestation_sha256_hex: canonical_sha256(&att).unwrap(),
            signature_b64: att.sign(&self.signer).unwrap(),
            committed_at_ms: att.committed_at_ms,
        }
    }

    pub fn retain(
        &self,
        authority: CommittedAuthority,
        attempt: &str,
    ) -> (RetainedMarker, Vec<u8>) {
        self.retain_with_repair(authority, attempt, None)
    }

    pub fn retain_with_repair(
        &self,
        authority: CommittedAuthority,
        attempt: &str,
        repair: Option<SignedHistoricalRepairLink>,
    ) -> (RetainedMarker, Vec<u8>) {
        let scope = authority.scope();
        let seq = authority.reservation.generation_seq;
        let head = authority.head();
        let signed = SignedCommitMarker::sign(
            CommitMarker {
                schema: COMMIT_MARKER_SCHEMA.into(),
                scope_sha256_hex: scope.digest().unwrap(),
                marker_key_id: self.key.key_id_hex(),
                authority,
                repair,
            },
            &scope,
            &self.signer,
        )
        .unwrap();
        let plaintext = signed.canonical_bytes().unwrap();
        let (_, ciphertext) = encrypt_carrenc1_bytes(&self.key, &plaintext).unwrap();
        let commitment = MarkerCommitment {
            attempt_id: attempt.into(),
            marker_sha256_hex: sha256_bytes(&plaintext),
            locator: ObjectLocator {
                drive_id: scope.sink.drive_id.clone(),
                parent_id: scope.sink.root_folder_id.clone(),
                provider_file_id: format!("marker-file-{seq}-{attempt}"),
                head_revision_id: format!("marker-rev-{seq}-{attempt}"),
                object_name: MarkerCommitment::expected_name(&scope, &head, attempt),
                encoded_bytes: ciphertext.len() as u64,
                cipher_sha256_hex: sha256_bytes(&ciphertext),
            },
        };
        (RetainedMarker { signed, commitment }, ciphertext)
    }

    pub fn sign_repair(&self, link: HistoricalRepairLink) -> SignedHistoricalRepairLink {
        SignedHistoricalRepairLink::sign(link, &self.signer).unwrap()
    }

    pub fn repair_link(
        &self,
        affected: &CommittedAuthority,
        successor: &CommittedAuthority,
        incident: &str,
    ) -> SignedHistoricalRepairLink {
        self.sign_repair(HistoricalRepairLink {
            schema: HISTORICAL_REPAIR_LINK_SCHEMA.into(),
            archive_id: successor.archive_id.clone(),
            scope_sha256_hex: successor.scope().digest().unwrap(),
            affected_reservation_id: affected.reservation.reservation_id.clone(),
            affected_proof_id: affected.proof_id.clone(),
            affected_checkpoint_sha256_hex: affected.reserved_checkpoint_sha256.clone(),
            incident_id: incident.into(),
            successor_reservation_id: successor.reservation.reservation_id.clone(),
            successor_checkpoint_sha256_hex: successor.reserved_checkpoint_sha256.clone(),
        })
    }

    pub fn successor_checkpoint(
        &self,
        head: &HeadRef,
        affected: &CommittedAuthority,
    ) -> PreparedCheckpoint {
        let mut cp = self.checkpoint(head.generation_seq + 1, head).checkpoint;
        cp.logical_membership_root
            .clone_from(&affected.source_manifest_sha256_hex);
        cp.namespace_root
            .clone_from(&affected.namespace_root_sha256);
        cp
    }

    pub fn repaired_history(
        &self,
        repairs: &[(usize, &str)],
    ) -> (Vec<RetainedMarker>, BTreeMap<String, Vec<u8>>) {
        let (mut links, mut ciphertexts) = self.history(2);
        for &(index, incident) in repairs {
            let prior = links.last().unwrap().signed.marker.authority.head();
            let affected = &links[index].signed.marker.authority;
            let cp = SignedPreparedCheckpoint::sign(
                self.successor_checkpoint(&prior, affected),
                &self.signer,
            )
            .unwrap();
            let authority =
                self.authority(prior, &cp, &self.manifest(cp.checkpoint.generation_seq));
            let repair = self.repair_link(affected, &authority, incident);
            let (retained, ciphertext) = self.retain_with_repair(authority, "copy-1", Some(repair));
            ciphertexts.insert(
                retained.commitment.locator.provider_file_id.clone(),
                ciphertext,
            );
            links.push(retained);
        }
        (links, ciphertexts)
    }

    pub fn history(&self, count: u64) -> (Vec<RetainedMarker>, BTreeMap<String, Vec<u8>>) {
        let mut links = Vec::new();
        let mut ciphertexts = BTreeMap::new();
        let mut prior = HeadRef::genesis();
        for seq in 1..=count {
            let cp = self.checkpoint(seq, &prior);
            let a = self.authority(prior, &cp, &self.manifest(seq));
            prior = a.head();
            let (link, ciphertext) = self.retain(a, "copy-1");
            ciphertexts.insert(link.commitment.locator.provider_file_id.clone(), ciphertext);
            links.push(link);
        }
        (links, ciphertexts)
    }

    pub fn verify_metadata(&self, links: &[RetainedMarker]) -> VerifiedMetadata {
        VerifiedMetadata::verify(
            links.to_vec(),
            &self.pins(),
            &self.signer.verifying_key_b64(),
        )
        .unwrap()
    }

    pub fn anchor(
        &self,
        links: &[RetainedMarker],
        previous: Option<&SignedHeadAnchor>,
        verified_at: u64,
    ) -> SignedHeadAnchor {
        let metadata = self.verify_metadata(links);
        let last = links.last().unwrap();
        let a = &last.signed.marker.authority;
        let rev = previous.map_or(1, |old| old.anchor.anchor_revision + 1);
        let intent = HeadAnchor {
            schema: HEAD_ANCHOR_SCHEMA.into(),
            enrollment_id: self.scope.enrollment_id.clone(),
            archive_id: self.scope.archive_id.clone(),
            scope_sha256_hex: self.scope.enrollment().digest().unwrap(),
            activation_seq: a.activation_seq,
            policy_content_digest_hex: a.policy_content_digest_hex.clone(),
            activation_history_sha256_hex: self.pins().digest_through(a.activation_seq).unwrap(),
            anchor_revision: rev,
            previous_anchor_sha256_hex: previous
                .map_or_else(|| ZERO_SHA256.into(), |old| old.digest().unwrap()),
            head: a.head(),
            commit_attestation_sha256_hex: a.commit_attestation_sha256_hex.clone(),
            marker: last.commitment.clone(),
            marker_verification_id: format!("marker-verification-{rev}"),
            marker_key_id: last.signed.marker.marker_key_id.clone(),
            key_id_set_digest_hex: a.key_id_set_digest_hex.clone(),
            signer_key_id: a.signer_key_id.clone(),
            marker_verified_at_ms: verified_at,
            issued_at_ms: verified_at + 1,
            retained_metadata_sha256_hex: metadata.digest().into(),
            repaired_chain: metadata.repaired_chain().cloned(),
        };
        intent.verify_append(previous).unwrap();
        SignedHeadAnchor::sign(intent, &self.pins(), &self.signer).unwrap()
    }

    pub fn receipts(
        &self,
        anchor: &SignedHeadAnchor,
        links: &[RetainedMarker],
        previous: Option<&[CustodyAppend; 2]>,
        stored_at: u64,
    ) -> [SignedCustodyReceipt; 2] {
        let metadata = self.verify_metadata(links);
        std::array::from_fn(|i| {
            SignedCustodyReceipt::for_durable_append(
                anchor,
                &metadata,
                previous.map(|p| &p[i]),
                &self.custody_pins[i],
                &self.custodians[i],
                stored_at,
            )
            .unwrap()
        })
    }

    pub fn anchored(
        &self,
        links: &[RetainedMarker],
    ) -> (SignedHeadAnchor, [SignedCustodyReceipt; 2]) {
        let mut prior: Option<[CustodyAppend; 2]> = None;
        for (i, link) in links.iter().enumerate() {
            let verified = link.signed.marker.authority.committed_at_ms + 10;
            let anchor = self.anchor(&links[..=i], prior.as_ref().map(|p| &p[0].anchor), verified);
            let receipts = self.receipts(&anchor, &links[..=i], prior.as_ref(), verified + 2);
            prior = Some(receipts.map(|receipt| CustodyAppend {
                anchor: anchor.clone(),
                receipt,
            }));
        }
        let [a, b] = prior.unwrap();
        (a.anchor, [a.receipt, b.receipt])
    }

    pub fn chain(&self, links: &[RetainedMarker]) -> AnchoredChain {
        let (anchor, receipts) = self.anchored(links);
        let pin = AnchorPin {
            revision: anchor.anchor.anchor_revision,
            sha256_hex: anchor.digest().unwrap(),
        };
        AnchoredChain::verify(
            self.verify_metadata(links),
            anchor,
            receipts,
            &self.custody_pins,
            &[pin.clone(), pin],
        )
        .unwrap()
    }

    pub fn locators(&self, links: &[RetainedMarker]) -> Vec<ObjectLocator> {
        self.verify_metadata(links)
            .windows()
            .iter()
            .flat_map(VerifiedWindow::protected_locators)
            .collect()
    }
}

pub fn listing_page(locators: &[ObjectLocator], next: Option<&str>, incomplete: bool) -> Vec<u8> {
    let files:Vec<Value>=locators.iter().map(|o| {
        let mut file=json!({"id":o.provider_file_id,"name":o.object_name,"parents":[o.parent_id],
            "mimeType":"application/octet-stream","trashed":false,"size":o.encoded_bytes.to_string(),
            "version":"1","sha256Checksum":o.cipher_sha256_hex,"headRevisionId":o.head_revision_id});
        if o.drive_id!="my_drive" {file["driveId"]=json!(o.drive_id);}
        file
    }).collect();
    serde_json::to_vec(&json!({"files":files,"nextPageToken":next,"incompleteSearch":incomplete}))
        .unwrap()
}
