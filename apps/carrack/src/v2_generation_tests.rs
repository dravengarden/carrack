use super::*;
use crate::v2_restore::{RestoreOptions, restore};
use carrack_backup_pack::{
    ArchiveKeyStatus, ArchiveMasterKey, CarrencStreamEncryptor, DestinationCapabilities,
    ExportedArchiveKey, KEYRING_EXPORT_SCHEMA, KeyringExportBundle,
    recovery_v2::{
        CommitAttestation, CommittedGenerationRow, ExpectedKeys, REPLICA_MANIFEST_SCHEMA,
        RESTORE_AUTHORITY_SCHEMA, ReplicaManifest, ReplicaManifestEntry, ReplicaProofRow,
        ReplicaVerificationMode, RestoreAuthority, RestoreSinkPin, checkpoint_signer_key_id,
        decode_canonical_base64,
    },
};
use std::os::unix::fs::OpenOptionsExt as _;

const DATASET: &str = "canary-v2-google-001";
const NOW: u64 = 1_800_000_000_000;

#[test]
fn canary_rejects_unadmitted_object_count_and_packing_geometry_before_reservation() {
    assert!(canary_plan_bounds(DATASET, 2 * 1024 * MIB, 24));
    assert!(!canary_plan_bounds(DATASET, 2 * 1024 * MIB + 1, 24));
    assert!(!canary_plan_bounds(DATASET, MIB, 25));
    assert!(!canary_plan_bounds(DATASET, MIB, 1));
    let mut policy = fixture_policy();
    assert!(policy.validate(DATASET).is_ok());
    policy.member_zstd_level = 1;
    assert!(policy.validate(DATASET).is_err());
    policy = fixture_policy();
    policy.extent_bytes = MIN_EXTENT_BYTES;
    policy.physical.standalone_threshold_bytes = MIN_EXTENT_BYTES + 1;
    assert!(policy.validate(DATASET).is_err());
}

fn gate_options(root: &Path) -> GateOptions {
    GateOptions {
        control_url: "https://control.invalid".parse().unwrap(),
        executor_id: "hawk".to_owned(),
        executor_generation: 1,
        max_read_bps: 150 * MIB,
        nvme0_root: root.to_owned(),
        fast0_root: root.to_owned(),
    }
}

fn fixture_policy() -> HawkPackingPolicy {
    let mut physical = PhysicalPlanPolicy::range_aware_v4(DestinationCapabilities {
        generation: "synthetic-range-1".to_owned(),
        capability_digest: sha256_bytes(b"synthetic-range-1"),
        maximum_object_bytes: 1024 * MIB,
        exact_range_reads: true,
        maximum_range_bytes: Some(1024 * MIB),
    });
    physical.planner_revision = PLANNER_REVISION.to_owned();
    physical.packer_revision = V4_PACK_FORMAT_REVISION.to_owned();
    physical.target_pack_bytes = 960 * MIB;
    physical.standalone_threshold_bytes = MAX_EXTENT_BYTES + 1;
    physical.honor_standalone_hints = false;
    HawkPackingPolicy {
        schema: POLICY_SCHEMA.to_owned(),
        dataset_id: DATASET.to_owned(),
        dataset_policy_digest_hex: sha256_bytes(b"synthetic frozen policy"),
        pack_format: PackFormat::Carrpkv2MemberCodecsV4,
        member_zstd_level: 3,
        extent_bytes: MAX_EXTENT_BYTES,
        physical,
    }
}

fn fixture_data(root: &Path, large: bool, external_sample: Option<&Path>) -> Result<PackOptions> {
    let source_root = external_sample.map_or_else(|| root.join("source"), Path::to_owned);
    if external_sample.is_none() {
        fs::create_dir(&source_root)?;
        fs::create_dir(source_root.join("nested"))?;
        let repeated = vec![b'x'; 128 * 1024];
        fs::write(source_root.join("empty"), [])?;
        fs::write(source_root.join("nested/a"), &repeated)?;
        fs::write(source_root.join("nested/b"), repeated)?;
        // A real byte stream, not a sparse or zero-filled file. Test randomness
        // makes the member raw fallback exercise the actual incompressible path.
        if large {
            let mut file = File::create_new(source_root.join("opaque"))?;
            let mut random = vec![0; usize::try_from(MIB)?];
            for _ in 0..1280 {
                getrandom::getrandom(&mut random)
                    .map_err(|_| anyhow::anyhow!("test randomness"))?;
                file.write_all(&random)?;
            }
            file.sync_all()?;
        }
    }
    let mut paths = Vec::new();
    collect_fixture_paths(&source_root, &source_root, &mut paths)?;
    paths.sort();
    let manifest = root.join(SOURCE_MANIFEST);
    let mut output = BufWriter::new(File::create_new(&manifest)?);
    for path in paths {
        let source = source_root.join(&path);
        write_line(
            &mut output,
            &fixture_record(
                DATASET,
                path.to_str().context("fixture path")?,
                source.metadata()?.len(),
                file_sha256(&source)?,
            )?,
        )?;
    }
    flush_document(output)?;
    let packing_policy = root.join("policy.json");
    let packing_policy_sha256 = write_canonical(&packing_policy, &fixture_policy())?;
    Ok(PackOptions {
        dataset: DATASET.to_owned(),
        source_root,
        manifest_sha256: file_sha256(&manifest)?,
        manifest,
        output: root.join("data"),
        packing_policy,
        packing_policy_sha256,
        dry_plan: false,
        max_spool_bytes: MAX_STAGING_BYTES,
        gate: gate_options(root),
    })
}

fn fixture_keyring(
    root: &Path,
    fixture_time: u64,
) -> Result<(KeyringExportBundle, ArchiveMasterKey, KeyringAnchor)> {
    let seed = [17; 32];
    let signer = CheckpointSigningKey::from_bytes(&seed);
    let master = ArchiveMasterKey::from_bytes([23; 32]);
    let bundle = KeyringExportBundle {
        schema: KEYRING_EXPORT_SCHEMA.to_owned(),
        archive_id: DATASET.to_owned(),
        exported_at_ms: fixture_time,
        ed25519_verify_public_key_b64: signer.verifying_key_b64(),
        keys: vec![ExportedArchiveKey {
            key_id: master.key_id_hex(),
            key_material_b64: Zeroizing::new(STANDARD.encode([23; 32])),
            created_at_ms: fixture_time - 1,
            status: ArchiveKeyStatus::Active,
        }],
    };
    let (secret_bytes, export_digest) = bundle.encode_canonical()?;
    let mut seed_file = fs::OpenOptions::new()
        .create_new(true)
        .mode(0o600)
        .write(true)
        .open(root.join("seed"))?;
    seed_file.write_all(&seed)?;
    let mut keyring = fs::OpenOptions::new()
        .create_new(true)
        .mode(0o600)
        .write(true)
        .open(root.join("keyring.json"))?;
    keyring.write_all(&secret_bytes)?;
    let anchor = KeyringAnchor {
        archive_id: DATASET.to_owned(),
        key_ids: vec![master.key_id_hex()],
        key_id_set_digest: bundle.key_id_set_digest()?,
        ed25519_verify_public_key_b64: signer.verifying_key_b64(),
        export_sha256_hex: export_digest,
        anchor_seq: 1,
    };
    write_canonical(&root.join("anchor.json"), &anchor)?;
    Ok((bundle, master, anchor))
}

fn encrypt_fixture(
    root: &Path,
    key: &ArchiveMasterKey,
    entry: &ObjectPlanEntry,
    plaintext_root: &Path,
    fixture_time: u64,
) -> Result<ReplicaManifestEntry> {
    let mut pack = open_regular(
        CWD,
        &pack_path(plaintext_root, entry.plaintext_sha256_hex()),
    )?;
    let seal = VerifiedSourceSeal::from_reader(&mut pack, "local-test-fixture")?;
    pack.rewind()?;
    let mut encoder = CarrencStreamEncryptor::new(key, seal, 0)?;
    let mut ciphertext = BufWriter::new(File::create_new(
        root.join(format!("renamed-{}", entry.ordinal())),
    )?);
    let mut hash = Sha256::new();
    ciphertext.write_all(encoder.header_bytes())?;
    hash.update(encoder.header_bytes());
    while let Some(request) = encoder.expected_next_frame_request() {
        let mut frame = vec![0; request.plaintext_len];
        pack.read_exact(&mut frame)?;
        let ciphertext_frame = encoder.encrypt_next_frame(&frame)?;
        hash.update(&ciphertext_frame);
        ciphertext.write_all(&ciphertext_frame)?;
    }
    ciphertext.flush()?;
    Ok(ReplicaManifestEntry {
        ordinal: entry.ordinal().to_owned(),
        role: entry.role(),
        plaintext_sha256_hex: entry.plaintext_sha256_hex().to_owned(),
        plaintext_bytes: entry.plaintext_bytes(),
        wire_version: entry.wire_version(),
        member_range_digest_hex: match entry {
            ObjectPlanEntry::Data(data) => Some(data.member_range.sha256()?),
            ObjectPlanEntry::Recovery(_) => None,
        },
        key_id: key.key_id_hex(),
        provider_file_id: format!("synthetic-file-{}", entry.ordinal()),
        head_revision_id: "synthetic-revision".to_owned(),
        remote_object_name: format!("carrack-v2-canary-{}", entry.ordinal()),
        encoded_bytes: ciphertext.get_ref().metadata()?.len(),
        cipher_sha256_hex: hex::encode(hash.finalize()),
        frame_manifest_digest_hex: entry.frame_manifest_digest_hex().to_owned(),
        verification_mode: ReplicaVerificationMode::FullReadback,
        verified_at_ms: fixture_time + 1,
    })
}

fn fixture_authority(
    root: &Path,
    prepared: &PreparedGeneration,
    replica: &ReplicaManifest,
    fixture_time: u64,
) -> Result<RestoreAuthority> {
    let prepared_checkpoint = prepared.checkpoint()?;
    let ckpt = &prepared_checkpoint.checkpoint;
    let signer = read_signing_key(&root.join("seed"))?;
    // Delayed commit does not change the original receipt timestamps.
    let commit_time = fixture_time + 3_700_000;
    let request = build_commit_request(
        prepared,
        replica,
        &signer,
        commit_time,
        "Synthetic commit acceptance".to_owned(),
    )?;
    let bytes = decode_canonical_base64(&request.commit_attestation_b64)?;
    let attestation: CommitAttestation = parse_canonical_json(&bytes)?;
    let r0 = replica.primary_recovery()?;
    let key_ids_json = serde_json::to_string(&ckpt.key_ids)?;
    let signer_key_id = checkpoint_signer_key_id(&signer.verifying_key_b64())?;
    Ok(RestoreAuthority {
        schema: RESTORE_AUTHORITY_SCHEMA.to_owned(),
        generation: CommittedGenerationRow {
            dataset_id: DATASET.to_owned(),
            generation_seq: 1,
            generation_id: "synthetic-generation-1".to_owned(),
            predecessor_generation_seq: 0,
            generation_kind: "standard".to_owned(),
            archive_id: DATASET.to_owned(),
            physical_root_slug: DATASET.to_owned(),
            activation_seq: 1,
            catalog_ids_json: "[\"synthetic-catalog\"]".to_owned(),
            state: "committed".to_owned(),
            reserved_checkpoint_sha256: prepared_checkpoint.reserved_checkpoint_sha256()?,
            namespace_root_sha256: ckpt.namespace_root.clone(),
            logical_membership_root_sha256: ckpt.logical_membership_root.clone(),
            key_ids_json: key_ids_json.clone(),
            key_id_set_digest_hex: ckpt.key_id_set_digest.clone(),
            commit_attestation_sha256: sha256_bytes(&bytes),
            commit_attestation_sig_b64: request.commit_attestation_sig_b64.clone(),
            commit_attestation_signer_key_id: signer_key_id.clone(),
            reserved_at_ms: fixture_time,
            committed_at_ms: commit_time,
        },
        ed25519_verify_public_key_b64: signer.verifying_key_b64(),
        signer_key_id,
        key_ids: ckpt.key_ids.clone(),
        key_id_set_digest: ckpt.key_id_set_digest.clone(),
        sink: RestoreSinkPin {
            sink_id: "gdrive-canary".to_owned(),
            account_id: "gdrive-acct-1".to_owned(),
            endpoint_generation: "gdrive-canary-eg1".to_owned(),
            drive_id: "my_drive".to_owned(),
            root_folder_id: "synthetic-folder".to_owned(),
            object_prefix: "carrack-v2-canary-".to_owned(),
        },
        replica_manifest_b64: request.replica_manifest_b64,
        commit_attestation_b64: request.commit_attestation_b64,
        commit_attestation_sig_b64: request.commit_attestation_sig_b64,
        proof: ReplicaProofRow {
            proof_id: "synthetic-proof".to_owned(),
            dataset_id: DATASET.to_owned(),
            generation_seq: 1,
            sink_id: "gdrive-canary".to_owned(),
            account_id: "gdrive-acct-1".to_owned(),
            physical_root_slug: DATASET.to_owned(),
            endpoint_generation: "gdrive-canary-eg1".to_owned(),
            codec: "carrenc1".to_owned(),
            reserved_checkpoint_sha256: prepared_checkpoint.reserved_checkpoint_sha256()?,
            namespace_root_sha256: ckpt.namespace_root.clone(),
            logical_membership_root_sha256: ckpt.logical_membership_root.clone(),
            replica_root_sha256: attestation.replica_root_sha256,
            key_id: r0.key_id.clone(),
            key_ids_json,
            key_id_set_digest_hex: ckpt.key_id_set_digest.clone(),
            encoded_bytes: r0.encoded_bytes,
            cipher_sha256: r0.cipher_sha256_hex.clone(),
            provider_file_id: r0.provider_file_id.clone(),
            provider_version: r0.head_revision_id.clone(),
            verified_at_ms: commit_time + 1,
        },
    })
}

fn create_generation_fixture(
    root: &Path,
    large: bool,
    external_sample: Option<&Path>,
    fixture_time: u64,
) -> Result<(PackOptions, RestoreOptions)> {
    let options = fixture_data(root, large, external_sample)?;
    let mut gate = WorkGate::local_test();
    prepare_with_gate(&options, &mut gate)?;
    let data: DataObjectPlan = read_canonical(&options.output.join(DATA_PLAN), MAX_DOCUMENT_BYTES)?;
    if large {
        assert_eq!(data.entries.len(), 2);
        assert_eq!(data.entries[1].member_range.member_count, 2);
        let manifest = read_frozen_manifest(
            &options.output,
            &ObjectPlanEntry::Data(data.entries[1].clone()),
        )?;
        assert!(
            manifest
                .members
                .iter()
                .all(|entry| entry.encoding.as_ref().unwrap().codec == PackMemberCodec::Raw)
        );
    } else if external_sample.is_none() {
        assert_eq!(data.entries.len(), 1);
    }
    let (_bundle, key, anchor) = fixture_keyring(root, fixture_time)?;
    let checkpoint = PrepareCheckpointOptions {
        data_bundle: options.output.clone(),
        data_bundle_sha256: file_sha256(&options.output.join(DATA_BUNDLE))?,
        output: root.join("prepared"),
        keyring_anchor: root.join("anchor.json"),
        signing_key: root.join("seed"),
        generation_seq: 1,
        predecessor_checkpoint_sha256: ZERO_SHA256.to_owned(),
        gate: gate_options(root),
    };
    prepare_checkpoint_with_gate(&checkpoint, &mut gate)?;
    let prepared = PreparedGeneration::read(&checkpoint.output)?;
    let objects = root.join("renamed-objects");
    fs::create_dir(&objects)?;
    let entries = prepared
        .object_plan
        .iter()
        .map(|entry| {
            encrypt_fixture(
                &objects,
                &key,
                entry,
                if entry.role() == ObjectRole::Data {
                    &options.output
                } else {
                    &checkpoint.output
                },
                fixture_time,
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let replica = ReplicaManifest {
        schema: REPLICA_MANIFEST_SCHEMA.to_owned(),
        entries,
    };
    let authority = fixture_authority(root, &prepared, &replica, fixture_time)?;
    let restore_options = RestoreOptions {
        authority: root.join("authority.json"),
        authority_sha256: write_canonical(&root.join("authority.json"), &authority)?,
        keyring_file: root.join("keyring.json"),
        keyring_sha256: anchor.export_sha256_hex,
        ciphertext_dir: objects.clone(),
        output: root.join("restored"),
        drill_self_check: false,
    };
    Ok((options, restore_options))
}

fn generation_round_trip(large: bool, external_sample: Option<&Path>) -> Result<()> {
    let directory = tempfile::tempdir()?;
    let root = directory.path();
    let (options, mut restore_options) =
        create_generation_fixture(root, large, external_sample, NOW)?;
    let objects = restore_options.ciphertext_dir.clone();
    restore(&restore_options)?;
    let mut paths = Vec::new();
    collect_fixture_paths(&options.source_root, &options.source_root, &mut paths)?;
    for path in paths {
        assert_eq!(
            file_sha256(&options.source_root.join(&path))?,
            file_sha256(&restore_options.output.join(&path))?
        );
    }
    if !large && external_sample.is_none() {
        restore_options.output = root.join("must-not-publish");
        let missing = objects.join("renamed-D0");
        fs::rename(&missing, root.join("temp-object"))?;
        assert!(restore(&restore_options).is_err());
        fs::rename(root.join("temp-object"), &missing)?;
        fs::copy(&missing, objects.join("extra"))?;
        assert!(restore(&restore_options).is_err());
        fs::remove_file(objects.join("extra"))?;
        let original = fs::read(&missing)?;
        let mut corrupt = original.clone();
        corrupt[0] ^= 1;
        fs::write(&missing, corrupt)?;
        assert!(restore(&restore_options).is_err());
        fs::write(&missing, original)?;
        fs::write(&restore_options.authority, b"{}")?;
        assert!(restore(&restore_options).is_err());
        assert!(!restore_options.output.exists());
    }
    Ok(())
}

#[test]
#[ignore = "explicit local synthetic age/isolation drill fixture; never real custody inputs"]
fn export_synthetic_drill_fixture() -> Result<()> {
    let root = PathBuf::from(
        std::env::var_os("CARRACK_LOCAL_SYNTHETIC_DRILL_FIXTURE")
            .context("missing private synthetic fixture output directory")?,
    );
    crate::v2_operator::owner_private_directory(&root)?;
    ensure!(
        fs::read_dir(&root)?.next().is_none(),
        "synthetic fixture directory must be empty"
    );
    let fixture_time = crate::v2_operator::now_ms()?
        .checked_sub(3_800_000)
        .context("synthetic fixture clock")?;
    let (_, restore_options) = create_generation_fixture(&root, false, None, fixture_time)?;
    write_canonical(
        &root.join("fixture-pins.json"),
        &serde_json::json!({
            "authority_sha256":restore_options.authority_sha256,
            "keyring_sha256":restore_options.keyring_sha256,
        }),
    )?;
    Ok(())
}

#[test]
fn generation_restore_renamed_objects_and_fail_closed() -> Result<()> {
    generation_round_trip(false, None)
}

#[test]
#[ignore = "explicit 1.25 GiB release-scale extent acceptance"]
fn generation_restore_large_incompressible_extents() -> Result<()> {
    generation_round_trip(true, None)
}

#[test]
fn keyring_escrow_requires_all_frozen_metadata() -> Result<()> {
    let root = tempfile::tempdir()?;
    let (mut bundle, _, _) = fixture_keyring(root.path(), NOW)?;
    let expected = ExpectedKeys::from_bundle(&bundle)?;
    expected.verify_bundle(&bundle)?;
    bundle.keys[0].created_at_ms -= 1;
    assert!(expected.verify_bundle(&bundle).is_err());
    bundle.keys[0].created_at_ms += 1;
    bundle.keys[0].status = ArchiveKeyStatus::RetiredReadOnly;
    assert!(expected.verify_bundle(&bundle).is_err());
    bundle.keys[0].status = ArchiveKeyStatus::Active;
    bundle.keys[0].key_material_b64 = Zeroizing::new(STANDARD.encode([24; 32]));
    assert!(expected.verify_bundle(&bundle).is_err());
    bundle.keys[0].key_material_b64 = Zeroizing::new(STANDARD.encode([23; 32]));
    bundle.ed25519_verify_public_key_b64 =
        CheckpointSigningKey::from_bytes(&[19; 32]).verifying_key_b64();
    assert!(expected.verify_bundle(&bundle).is_err());
    Ok(())
}

#[test]
#[ignore = "explicit read-only measured sample directory acceptance"]
fn generation_restore_read_only_sample_copy() -> Result<()> {
    let sample = PathBuf::from(
        std::env::var_os("CARRACK_V2_TEST_SAMPLE_DIR")
            .context("provide existing read-only sample copy")?,
    );
    generation_round_trip(false, Some(&sample))
}

fn shadow_policy() -> shadow::PackingPolicy {
    let mut hawk = fixture_policy();
    hawk.dataset_id = crate::v2_source_pin::tests::fixture_scope()
        .identity
        .dataset_id;
    hawk.physical.allow_cross_usage_batch_packs = false;
    shadow::PackingPolicy {
        hawk,
        max_objects: shadow::MAX_OBJECTS,
        max_stored_bytes: shadow::MAX_STORED_BYTES,
        max_encoded_bytes: shadow::MAX_ENCODED_BYTES,
    }
}

fn shadow_binding(scope: &crate::v2_source_pin::SourceScope) -> shadow::PreparationBinding {
    shadow::PreparationBinding {
        reservation: shadow::ReservationRef {
            enrollment_id: scope.enrollment_id.clone(),
            reservation_id: "reservation-1".into(),
            generation_seq: 1,
        },
        predecessor: shadow::HeadRef {
            generation_seq: 0,
            reservation_id: None,
            checkpoint_sha256: ZERO_SHA256.into(),
        },
        activation_seq: 1,
    }
}

#[test]
fn shadow_fixed_pilot_geometry_and_head_binding_reject_drift() {
    use crate::v2_source_pin::tests::fixture_scope;
    let scope = fixture_scope();
    let mut policy = shadow_policy();
    assert!(policy.validate(&scope).is_ok());
    policy.hawk.member_zstd_level = 1;
    assert!(policy.validate(&scope).is_err());
    policy = shadow_policy();
    policy.hawk.extent_bytes = MIN_EXTENT_BYTES;
    policy.hawk.physical.standalone_threshold_bytes = MIN_EXTENT_BYTES + 1;
    assert!(policy.validate(&scope).is_err());
    policy = shadow_policy();
    policy.max_stored_bytes += 1;
    assert!(policy.validate(&scope).is_err());
    policy = shadow_policy();
    policy.max_objects = 25;
    assert!(policy.validate(&scope).is_err());
    let mut binding = shadow_binding(&scope);
    assert!(binding.validate(&scope).is_ok());
    binding.reservation.generation_seq = 2;
    assert!(binding.validate(&scope).is_err());

    let d = |n: u32, bytes| {
        ObjectPlanEntry::Data(DataObjectPlanEntry {
            ordinal: format!("D{n}"),
            plaintext_sha256_hex: "a".repeat(64),
            plaintext_bytes: bytes,
            wire_version: 4,
            member_range: MemberRange {
                first_member_ordinal: u64::from(n),
                member_count: 1,
                frozen_manifest_sha256_hex: "b".repeat(64),
            },
            frame_manifest_digest_hex: "c".repeat(64),
        })
    };
    let r = ObjectPlanEntry::Recovery(RecoveryObjectPlanEntry {
        ordinal: "R0".into(),
        plaintext_sha256_hex: "d".repeat(64),
        plaintext_bytes: MIB,
        wire_version: 4,
        frozen_manifest_sha256_hex: "e".repeat(64),
        frame_manifest_digest_hex: "f".repeat(64),
    });
    let check = |objects: &[ObjectPlanEntry]| {
        shadow::validate_pilot_plan(objects, 24, 2 * 1024 * MIB, 1024 * MIB)
    };
    assert!(check(&[d(0, MIB), r.clone()]).is_ok());
    assert!(check(&[d(0, MIB)]).is_err());
    // Plaintext exactly 1 GiB exceeds the encoded ceiling.
    assert!(check(&[d(0, 1024 * MIB), r.clone()]).is_err());
    assert!(check(&[d(0, 800 * MIB), d(1, 800 * MIB), d(2, 800 * MIB), r.clone()]).is_err());
    let mut many: Vec<_> = (0..24).map(|i| d(i, MIB)).collect();
    many.push(r);
    assert!(check(&many).is_err());
}

#[expect(
    clippy::too_many_lines,
    reason = "complete prepare, loss, independent pin reopen and D/R byte comparison fixture"
)]
fn shadow_reconstruction(
    lengths: &[u64],
    reconstruct_recovery: bool,
    incompressible: Option<usize>,
) -> Result<()> {
    use crate::v2_source_pin::{
        SourcePin,
        tests::{custody_dir, fixture_pin_with_incompressible, fixture_scope},
    };
    let root = tempfile::tempdir()?;
    let scope = fixture_scope();
    let policy = shadow_policy();
    let pin =
        fixture_pin_with_incompressible(root.path(), &policy.digest()?, lengths, incompressible)?;
    let mut gate = WorkGate::local_shadow_test();
    let mut source = pin
        .clone()
        .synthetic_verify(&scope, None, NOW, 2 * 1024 * MIB, &mut gate)?;
    let custody_path = custody_dir(root.path())?.join("pin.json");
    let spool = root.path().join("spool");
    fs::create_dir(&spool)?;
    let data = spool.join("data");
    let recovery = spool.join("generation");
    // Cannot prepare until the immutable pin is independently retained.
    assert!(shadow::prepare_data(&source, &policy, &data, &mut gate).is_err());
    source.persist(&custody_path, &mut gate)?;
    let bundle = shadow::prepare_data(&source, &policy, &data, &mut gate)?;
    assert_eq!(
        bundle.source_manifest_sha256,
        source.frozen().source_manifest_sha256_hex
    );
    if incompressible.is_some() {
        // The >1 MiB compressible member runs the streamed-zstd path;
        // the equally large pseudo-random member falls back to FileRange.
        let plan: DataObjectPlan = read_canonical(&data.join(DATA_PLAN), MAX_DOCUMENT_BYTES)?;
        let mut codecs = Vec::new();
        for entry in plan.entries {
            let manifest = read_frozen_manifest(&data, &ObjectPlanEntry::Data(entry))?;
            codecs.extend(manifest.members.into_iter().map(|m| {
                assert!(m.length > MIB);
                m.encoding.unwrap().codec
            }));
        }
        assert_eq!(codecs, [PackMemberCodec::Zstd, PackMemberCodec::Raw]);
    }
    let inventory = load_shadow_generation_inventory(&data, &scope.raw_scope(), Some(&mut gate))?;
    assert_eq!(inventory.len(), lengths.len());
    assert!(load_generation_inventory(&data, &scope.identity.dataset_id, None).is_err());
    let mut other_stream = scope.raw_scope();
    other_stream.stream_id = "other-stream".into();
    assert!(load_shadow_generation_inventory(&data, &other_stream, None).is_err());
    for (record, length) in inventory.iter().zip(lengths) {
        assert_eq!(record.extent_bytes, MAX_EXTENT_BYTES);
        assert_eq!(record.total_length, *length);
        if *length > MAX_EXTENT_BYTES {
            assert_eq!(record.extents.len(), 2);
            assert_eq!(record.extents[0].length, MAX_EXTENT_BYTES);
            assert_eq!(record.extents[1].offset, MAX_EXTENT_BYTES);
        }
    }
    let (evidence, expected, signer) = crate::backup_keyring::shadow_tests::fixture(
        &scope.identity.archive_id,
        &scope.enrollment_id,
    )?;
    let custody = evidence.verify(&expected, NOW)?;
    let binding = shadow_binding(&scope);
    let prepared = shadow::sign_generation(
        &source,
        &policy,
        &binding,
        &custody,
        &signer,
        &data,
        &file_sha256(&data.join(DATA_BUNDLE))?,
        &recovery,
        &mut gate,
    )?;
    assert_eq!(prepared.window, *source.frozen());
    let generation = prepared.generation;
    let checkpoint = generation.checkpoint()?;
    assert_eq!(
        checkpoint.checkpoint.logical_membership_root,
        source.frozen().source_manifest_sha256_hex
    );
    assert_eq!(
        checkpoint.checkpoint.namespace_root,
        bundle.inventory_sha256
    );
    let authority = shadow::PlanAuthority {
        reservation: binding.reservation,
        archive_id: scope.identity.archive_id.clone(),
        activation_seq: binding.activation_seq,
        policy_digest_hex: generation.dataset_policy_digest_hex.clone(),
        source_pin_sha256_hex: source.frozen().source_pin_sha256_hex.clone(),
        reserved_checkpoint_sha256: checkpoint.reserved_checkpoint_sha256()?,
        frozen_plan_digest_hex: generation.frozen_plan_digest_hex.clone(),
        ed25519_verify_public_key_b64: signer.verifying_key_b64(),
    };
    let exact_bytes = generation
        .object_plan
        .iter()
        .filter(|e| reconstruct_recovery || e.role() == ObjectRole::Data)
        .map(|entry| -> Result<_> {
            let dir = if entry.role() == ObjectRole::Data {
                &data
            } else {
                &recovery
            };
            let files = [pack_path, manifest_path, frames_path]
                .map(|locate| fs::read(locate(dir, entry.plaintext_sha256_hex())));
            let [pack, manifest, frames] = files;
            Ok((entry.clone(), [pack?, manifest?, frames?]))
        })
        .collect::<Result<Vec<_>>>()?;
    // ALL local staging artifacts lost. No signer, R2, or recovery files
    // survive in the reconstruction path; only the independent source
    // pin, immutable bytes, and Control's exact original signed plan.
    fs::remove_dir_all(&data)?;
    fs::remove_dir_all(&recovery)?;
    drop(source);
    drop(signer);
    let persisted: SourcePin = read_canonical(&custody_path, 64 * MIB)?;
    let mut source = persisted.synthetic_verify(
        &scope,
        Some(&authority.source_pin_sha256_hex),
        NOW,
        2 * 1024 * MIB,
        &mut gate,
    )?;
    source.persist(&custody_path, &mut gate)?;
    let mut wrong = authority.clone();
    wrong.source_pin_sha256_hex = "0".repeat(64);
    let missing = spool.join("must-not-publish");
    assert!(
        shadow::reconstruct_ordinal(
            &source,
            &policy,
            &wrong,
            &generation,
            "D0",
            &missing,
            &mut gate
        )
        .is_err()
    );
    assert!(!missing.exists());
    for (entry, files) in exact_bytes {
        let output = spool.join(format!("replayed-{}", entry.ordinal()));
        let rebuilt = shadow::reconstruct_ordinal(
            &source,
            &policy,
            &authority,
            &generation,
            entry.ordinal(),
            &output,
            &mut gate,
        )?;
        assert_eq!(rebuilt, entry);
        for (locate, bytes) in [pack_path, manifest_path, frames_path]
            .into_iter()
            .zip(files)
        {
            assert_eq!(
                fs::read(locate(&output, entry.plaintext_sha256_hex()))?,
                bytes
            );
        }
    }
    Ok(())
}

#[test]
fn shadow_exact_reconstruction_after_staging_loss() -> Result<()> {
    shadow_reconstruction(&[8192, 16384], true, None)
}

#[test]
fn shadow_exact_extent_reconstruction_after_staging_loss() -> Result<()> {
    shadow_reconstruction(&[MAX_EXTENT_BYTES + 123], false, None)
}

#[test]
fn shadow_streamed_zstd_and_range_reconstruction_after_staging_loss() -> Result<()> {
    shadow_reconstruction(&[2 * MIB + 123, 2 * MIB + 321], true, Some(1))
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "real prepared V4 packs and a separately signed historical encoder fixture"
)]
fn historical_encoder_can_stage_but_cannot_encode_or_reconstruct() -> Result<()> {
    use crate::v2_source_pin::tests::{custody_dir, fixture_pin, fixture_scope};
    let root = tempfile::tempdir()?;
    let scope = fixture_scope();
    let policy = shadow_policy();
    let pin = fixture_pin(root.path(), &policy.digest()?, &[8192])?;
    let mut gate = WorkGate::local_shadow_test();
    let custody_path = custody_dir(root.path())?;
    let spool = root.path().join("spool");
    fs::create_dir(&spool)?;
    let data = spool.join("data");

    let mut current = pin
        .clone()
        .synthetic_verify(&scope, None, NOW, MIB, &mut gate)?;
    current.persist(&custody_path.join("current.json"), &mut gate)?;
    let mut bundle = shadow::prepare_data(&current, &policy, &data, &mut gate)?;
    let plan: DataObjectPlan = read_canonical(&data.join(DATA_PLAN), MAX_DOCUMENT_BYTES)?;
    let (evidence, expected, signer) = crate::backup_keyring::shadow_tests::fixture(
        &scope.identity.archive_id,
        &scope.enrollment_id,
    )?;
    let custody = evidence.verify(&expected, NOW)?;
    let binding = shadow_binding(&scope);
    let anchor = custody.require(
        &scope.enrollment_id,
        &scope.identity.archive_id,
        binding.activation_seq,
    )?;

    // Simulate an already admitted reservation made by a different
    // linked encoder. No need to link two zstd versions for a read-only
    // regression: the original V4 bytes and their commitments are fixed.
    let mut old_pin = pin;
    old_pin.encoder_revision =
        format!("zstd/0.0.1/level-3/window-log-{ZSTD_MEMBER_WINDOW_LOG}/member-codes-v1");
    assert_ne!(old_pin.encoder_revision, shadow_encoder_revision());
    let mut old = old_pin.synthetic_verify(&scope, None, NOW, MIB, &mut gate)?;
    old.persist(&custody_path.join("historical.json"), &mut gate)?;
    assert_eq!(
        old.frozen().source_manifest_sha256_hex,
        current.frozen().source_manifest_sha256_hex
    );
    assert_ne!(
        old.frozen().source_pin_sha256_hex,
        current.frozen().source_pin_sha256_hex
    );
    bundle.encoder_revision = old.frozen().encoder_revision.clone();
    let checkpoint = SignedPreparedCheckpoint::sign(
        PreparedCheckpoint {
            schema: PREPARED_CHECKPOINT_SCHEMA.into(),
            archive_id: anchor.archive_id.clone(),
            dataset_id: bundle.dataset_id.clone(),
            generation_seq: binding.reservation.generation_seq,
            predecessor_checkpoint_sha256: binding.predecessor.checkpoint_sha256.clone(),
            logical_membership_root: bundle.source_manifest_sha256.clone(),
            namespace_root: bundle.inventory_sha256.clone(),
            physical_plan_root: plan.physical_plan_root()?,
            key_ids: anchor.key_ids.clone(),
            key_id_set_digest: anchor.key_id_set_digest.clone(),
            packer_revision: V4_PACK_FORMAT_REVISION.into(),
            encoder_revision: bundle.encoder_revision.clone(),
            native_verifier_revision: NATIVE_VERIFIER_REVISION.into(),
        },
        &signer,
    )?;
    let recovery = spool.join("historical-recovery");
    fs::create_dir(&recovery)?;
    let generation = build_recovery_into(
        &recovery,
        &data,
        bundle,
        plan,
        &checkpoint,
        &signer.verifying_key_b64(),
        &RecoveryLimits {
            target_pack_bytes: (960 * MIB).min(policy.hawk.max_pack_bytes()?),
            max_pack_bytes: policy.hawk.max_pack_bytes()?,
            max_stored_bytes: policy.max_stored_bytes,
            max_objects: policy.max_objects,
        },
        &mut gate,
    )?;
    let authority = shadow::PlanAuthority {
        reservation: binding.reservation.clone(),
        archive_id: scope.identity.archive_id.clone(),
        activation_seq: binding.activation_seq,
        policy_digest_hex: generation.dataset_policy_digest_hex.clone(),
        source_pin_sha256_hex: old.frozen().source_pin_sha256_hex.clone(),
        reserved_checkpoint_sha256: checkpoint.reserved_checkpoint_sha256()?,
        frozen_plan_digest_hex: generation.frozen_plan_digest_hex.clone(),
        ed25519_verify_public_key_b64: signer.verifying_key_b64(),
    };
    // Same exact authority and pack-verification path used by stage_assigned.
    authority.verify(&old, &policy, &generation)?;
    for entry in &generation.object_plan {
        let dir = if entry.role() == ObjectRole::Data {
            &data
        } else {
            &recovery
        };
        crate::v2_staging::shadow::verify_stage_pack(dir, &old, entry, &mut gate)?;
    }
    let mut mismatched = authority.clone();
    mismatched.source_pin_sha256_hex = current.frozen().source_pin_sha256_hex.clone();
    assert!(mismatched.verify(&current, &policy, &generation).is_err());
    let out = spool.join("must-not-encode");
    let error = shadow::prepare_data(&old, &policy, &out, &mut gate).unwrap_err();
    assert!(error.to_string().contains("running encoder revision"));
    let error = shadow::sign_generation(
        &old,
        &policy,
        &binding,
        &custody,
        &signer,
        &data,
        &file_sha256(&data.join(DATA_BUNDLE))?,
        &out,
        &mut gate,
    )
    .unwrap_err();
    assert!(error.to_string().contains("running encoder revision"));
    let error = shadow::reconstruct_ordinal(
        &old,
        &policy,
        &authority,
        &generation,
        "D0",
        &out,
        &mut gate,
    )
    .unwrap_err();
    assert!(error.to_string().contains("running encoder revision"));
    assert!(!out.exists());
    Ok(())
}

#[test]
#[expect(
    clippy::too_many_lines,
    reason = "compiler-produced policy with exact topology, source and destination fixture"
)]
fn shadow_packing_projection_reproduces_compiled_policy() -> Result<()> {
    use carrack_backup_contract::dataset_policy as dp;
    use std::collections::BTreeMap;
    let scope = crate::v2_source_pin::tests::fixture_scope();
    let topology = dp::TopologySpec {
        schema: dp::TOPOLOGY_SPEC_SCHEMA.into(),
        spec_id: "shadow-topology".into(),
        spec_revision: 1,
        endpoints: vec![
            dp::TopologyEndpoint {
                endpoint_id: "pool-apac".into(),
                role: dp::TopologyEndpointRole::StagingPool,
                failure_domain: "r2:apac".into(),
            },
            dp::TopologyEndpoint {
                endpoint_id: "google".into(),
                role: dp::TopologyEndpointRole::CloudArchiveSink,
                failure_domain: "cloud:google".into(),
            },
        ],
        transfer_strategies: vec![],
    };
    let revision = dp::compile_topology_spec_digest(&topology)?;
    let spec = dp::ShadowDatasetPolicySpec {
        schema: dp::SHADOW_POLICY_SCHEMA.into(),
        mode: dp::ShadowPolicyMode::ShadowOnly,
        identity: scope.identity.clone(),
        source: scope.source.clone(),
        sink_id: "google".into(),
        layout_spec_ref: scope.layout_spec_ref.clone(),
        packing: dp::PackingPolicy {
            pack_format: PackFormat::Carrpkv2MemberCodecsV4,
            member_zstd_level: Some(3),
            extent_bytes: Some(MAX_EXTENT_BYTES),
            compaction_enabled: true,
            ingest_flush: dp::IngestFlushPolicy {
                max_flush_age_ms: 300_000,
                target_ingest_bytes: 64 * MIB,
                max_members: 4096,
            },
            compaction_target: dp::CompactionTargetPolicy {
                min_pack_bytes: 256 * MIB,
                target_pack_bytes: 512 * MIB,
                max_encoded_pack_bytes: dp::MAX_CARRENC1_ENCODED_PACK_BYTES,
                max_flush_age_ms: 43_200_000,
                max_members: 65_536,
            },
        },
        encryption_mode: dp::EncryptionMode::Carrenc1Required,
        max_generation_objects: 20,
        max_generation_stored_bytes: 1536 * MIB,
        scheduling: dp::SchedulingPolicy {
            topology_legs: vec![dp::TopologyLegPolicy::CfProxy {
                leg_id: "r2-to-google".into(),
                source_pool: "pool-apac".into(),
                target_sink: "google".into(),
                direction: dp::LegDirection::Upload,
                topology_revision_digest_hex: revision.clone(),
                chunk_alignment_bytes: 8 * MIB,
                max_concurrent_shards: 4,
            }],
            executor_pool_id: "hawk-pool".into(),
            priority_class: dp::PriorityClass::CriticalRealtime,
            quota_share: dp::QuotaSharePolicy {
                weight: 500,
                max_daily_file_creates: Some(200),
                max_daily_upload_bytes: None,
            },
        },
        retention: dp::StagingRetentionPolicy {
            safety_delay_ms: 86_400_000,
            warm_cache_ttl_ms: 86_400_000,
            max_staging_bytes: 8 * 1024 * MIB,
            archive_lifecycle: dp::ArchiveLifecycleMode::Permanent,
            deletion_protection: false,
        },
        scrub: dp::ScrubPolicy {
            inventory_cadence_days: 7,
            full_scrub_cycle_days: 30,
        },
        slo_cost: dp::SloCostPolicy {
            freshness_alert_tier: dp::FreshnessAlertTier::L3Page,
            freshness_slo: dp::FreshnessSloPolicy {
                max_ingest_lag_ms: 600_000,
                max_backup_rpo_lag_ms: 3_600_000,
                max_consumer_lag_ms: 7_200_000,
            },
            cost_guardrails: dp::CostGuardrailsPolicy {
                monthly_staging_budget_cents: 5000,
                monthly_transfer_budget_cents: 2000,
                over_budget_action: dp::CostOverBudgetAction::AlertOnly,
            },
        },
        tunable_bounds: None,
    };
    let sink = dp::SinkInventoryEntry {
        sink_id: "google".into(),
        account_id: "acct-google".into(),
        physical_destination_key: "gdrive:acct-google:drive:root".into(),
        endpoint_generation: "endpoint-1".into(),
        capability_revision: "22".repeat(32),
        authority_class: dp::SinkAuthorityClass::AuthoritativeBackup,
        transport_class: dp::SinkTransportClass::CloudApi,
        failure_domain: "cloud:google".into(),
        is_non_deletable_or_local: false,
        uses_managed_third_party_issuer: false,
        carrenc1_supported: true,
        max_encoded_pack_bytes: 768 * MIB,
        active: true,
        tags: [
            ("cf_provider_kind", "google_drive"),
            ("cf_policy_allows_lookup_verify", "true"),
            (
                "cf_lookup_verify_datasets",
                scope.identity.dataset_id.as_str(),
            ),
            ("cf_drive_id", "drive"),
            ("cf_root_folder_id", "root"),
            ("cf_object_prefix", "carrack-v2-shadow-fixture-"),
            ("cf_upload_grant_id", "grant"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v.to_owned()))
        .collect(),
    };
    let compiled = dp::compile_shadow_dataset_policy(
        &spec,
        &scope.source,
        &scope.identity,
        &[sink],
        &BTreeMap::from([(revision, topology)]),
    )?;
    let digest = &compiled.policy_content_digest_hex;
    let policy = shadow::PackingPolicy::from_compiled(&scope, &compiled, digest)?;
    assert_eq!(policy.hawk.dataset_policy_digest_hex, *digest);
    assert_eq!(policy.hawk.extent_bytes, MAX_EXTENT_BYTES);
    assert_eq!(policy.hawk.member_zstd_level, 3);
    assert_eq!(policy.max_objects, 20);
    assert_eq!(policy.max_stored_bytes, 1536 * MIB);
    assert_eq!(policy.max_encoded_bytes, 768 * MIB);
    assert_eq!(
        policy.hawk.max_pack_bytes()?,
        carrenc1_max_plaintext_for_encoded_ceiling(768 * MIB)?
    );
    assert_eq!(policy.hawk.physical.target_pack_bytes, 512 * MIB);
    assert!(!policy.hawk.physical.allow_cross_usage_batch_packs);
    assert!(!policy.hawk.physical.destination.exact_range_reads);
    assert!(shadow::PackingPolicy::from_compiled(&scope, &compiled, &"0".repeat(64)).is_err());
    let mut changed = compiled.clone();
    changed.spec.packing.member_zstd_level = Some(1);
    assert!(shadow::PackingPolicy::from_compiled(&scope, &changed, digest).is_err());
    let mut wrong = scope.clone();
    wrong.source.stream_id = "other-stream".into();
    assert!(shadow::PackingPolicy::from_compiled(&wrong, &compiled, digest).is_err());
    Ok(())
}

#[test]
fn read_signing_key_accepts_root_readonly_systemd_credential_mode_only_in_credentials_dir()
-> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;
    // Regular owner-private files remain accepted anywhere.
    assert!(signing_key_mode_allowed(false, 1000, 0o100_600));
    assert!(signing_key_mode_allowed(false, 1000, 0o100_400));
    // Group-readable 0440 (systemd LoadCredential with POSIX ACL mask) is allowed
    // only for root-owned read-only files directly inside CREDENTIALS_DIRECTORY.
    assert!(signing_key_mode_allowed(true, 0, 0o100_440));
    assert!(signing_key_mode_allowed(true, 0, 0o100_400));
    assert!(!signing_key_mode_allowed(false, 0, 0o100_440));
    assert!(!signing_key_mode_allowed(true, 1000, 0o100_440));
    assert!(!signing_key_mode_allowed(true, 0, 0o100_640));
    assert!(!signing_key_mode_allowed(true, 0, 0o100_444));
    assert!(!signing_key_mode_allowed(true, 0, 0o100_550));
    assert!(!signing_key_mode_allowed(true, 0, 0o104_440));

    let root = tempfile::tempdir()?;
    let seed_path = root.path().join("seed");
    fs::write(&seed_path, [7_u8; 32])?;
    fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o600))?;
    assert!(read_signing_key(&seed_path).is_ok());
    fs::set_permissions(&seed_path, fs::Permissions::from_mode(0o440))?;
    assert!(read_signing_key(&seed_path).is_err());
    Ok(())
}
