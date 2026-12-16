//! Shared-wire fixtures for local Control/D1 route acceptance. All key
//! seeds, digests, provider object identities and receipts are synthetic.
use base64::{Engine as _, engine::general_purpose::STANDARD};
use carrack_backup_pack::recovery_v2::{
    COMMIT_ATTESTATION_SCHEMA, CheckpointSigningKey, CommitAttestation, DataObjectPlan,
    DataObjectPlanEntry, FullObjectPlan, KeyringAnchor, MemberRange, NATIVE_VERIFIER_REVISION,
    ObjectPlanEntry, PREPARED_CHECKPOINT_SCHEMA, PreparedCheckpoint, REPLICA_MANIFEST_SCHEMA,
    RecoveryObjectPlanEntry, ReplicaManifest, ReplicaManifestEntry, ReplicaVerificationMode,
    RestoreAuthority, SignedPreparedCheckpoint, ZERO_SHA256, canonical_json_bytes,
    canonical_sha256, checkpoint_signer_key_id, counted_replica_set_digest, full_plan_digest,
    sha256_bytes,
};
use carrack_backup_pack::{
    V4_PACK_FORMAT_REVISION, carrenc1_encoded_bytes, key_id_set_digest_from_parts,
};
use carrack_cf_data_plane::attempt_grant::{
    AttemptGrantPayload, SignedAttemptGrant, signed_attempt_grant_digest_hex,
};
use carrack_cf_data_plane::crypto_keyring_attestation::encode_issuer_pubkey_hex;
use carrack_cf_data_plane::sink_scrub_receipt::{
    SignedSinkScrubReceipt, SinkScrubOutcome, sign_sink_scrub_receipt,
};
use p256::ecdsa::SigningKey;
use serde_json::{Value, json};
use std::path::Path;

const DATASET: &str = "canary-v2-google-001";
const SINK: &str = "gdrive-canary";
const ACCOUNT: &str = "gdrive-acct-1";
const ENDPOINT: &str = "gdrive-canary-eg1";

fn digest(label: &str) -> String {
    sha256_bytes(label.as_bytes())
}

fn signer() -> CheckpointSigningKey {
    CheckpointSigningKey::from_bytes(&[0x31; 32])
}

fn verifier() -> SigningKey {
    SigningKey::from_slice(&[0x33; 32]).unwrap()
}

fn now() -> u64 {
    u64::try_from(std::time::UNIX_EPOCH.elapsed().unwrap().as_millis()).unwrap()
}

fn load(path: &str) -> Value {
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

fn plan() -> FullObjectPlan {
    vec![
        ObjectPlanEntry::Data(DataObjectPlanEntry {
            ordinal: "D0".into(),
            plaintext_sha256_hex: digest("plain-D0"),
            plaintext_bytes: 11 * (32 << 20) + 987,
            wire_version: 4,
            member_range: MemberRange {
                first_member_ordinal: 0,
                member_count: 2,
                frozen_manifest_sha256_hex: digest("manifest-D0"),
            },
            frame_manifest_digest_hex: digest("frames-D0"),
        }),
        ObjectPlanEntry::Recovery(RecoveryObjectPlanEntry {
            ordinal: "R0".into(),
            plaintext_sha256_hex: digest("plain-R0"),
            plaintext_bytes: 16_384,
            wire_version: 4,
            frozen_manifest_sha256_hex: digest("manifest-R0"),
            frame_manifest_digest_hex: digest("frames-R0"),
        }),
    ]
}

fn canonical_string<T: serde::Serialize + ?Sized>(value: &T) -> String {
    String::from_utf8(canonical_json_bytes(value).unwrap()).unwrap()
}

fn prepare() -> Value {
    let signer = signer();
    let public_key = signer.verifying_key_b64();
    let key_id = "12".repeat(8);
    let keyset = key_id_set_digest_from_parts(DATASET, &public_key, &[&key_id]).unwrap();
    let plan = plan();
    let data = DataObjectPlan::from_full_plan(&plan).unwrap();
    let checkpoint = SignedPreparedCheckpoint::sign(
        PreparedCheckpoint {
            schema: PREPARED_CHECKPOINT_SCHEMA.into(),
            archive_id: DATASET.into(),
            dataset_id: DATASET.into(),
            generation_seq: 1,
            predecessor_checkpoint_sha256: ZERO_SHA256.into(),
            logical_membership_root: digest("membership"),
            namespace_root: digest("namespace"),
            physical_plan_root: data.physical_plan_root().unwrap(),
            key_ids: vec![key_id.clone()],
            key_id_set_digest: keyset.clone(),
            packer_revision: V4_PACK_FORMAT_REVISION.into(),
            encoder_revision: "local-v4-window21-level3".into(),
            native_verifier_revision: NATIVE_VERIFIER_REVISION.into(),
        },
        &signer,
    )
    .unwrap();
    let checkpoint_b64 = STANDARD.encode(canonical_json_bytes(&checkpoint).unwrap());
    let mut bad = checkpoint.clone();
    bad.signature_b64 = STANDARD.encode([0u8; 64]);
    let anchor = KeyringAnchor {
        archive_id: DATASET.into(),
        key_ids: vec![key_id],
        key_id_set_digest: keyset.clone(),
        ed25519_verify_public_key_b64: public_key.clone(),
        export_sha256_hex: digest("export"),
        anchor_seq: 1,
    };
    anchor.validate().unwrap();
    let anchor_sha = canonical_sha256(&anchor).unwrap();
    let entries = plan
        .iter()
        .map(|entry| (entry.ordinal().to_owned(), json!(canonical_string(entry))))
        .collect::<serde_json::Map<_, _>>();
    let range = plan[0].member_range().unwrap();
    json!({
        "public_key_b64": public_key,
        "issuer_pubkey_hex": encode_issuer_pubkey_hex(verifier().verifying_key()),
        "signer_key_id": checkpoint_signer_key_id(&public_key).unwrap(),
        "signed_checkpoint_b64": checkpoint_b64,
        "bad_signature_b64": STANDARD.encode(canonical_json_bytes(&bad).unwrap()),
        "entries": entries,
        "member_range_json": canonical_string(range),
        "digests": {
            "keyset": keyset,
            "checkpoint": checkpoint.reserved_checkpoint_sha256().unwrap(),
            "physical-plan": data.physical_plan_root().unwrap(),
            "full-plan": full_plan_digest(&plan).unwrap(),
            "range": range.sha256().unwrap(),
            "plan-D0": plan[0].plan_binding_digest_hex().unwrap(),
            "plan-R0": plan[1].plan_binding_digest_hex().unwrap(),
            "anchor": anchor_sha,
        },
        "freeze_request": {
            "signed_checkpoint_b64": checkpoint_b64,
            "ed25519_verify_public_key_b64": public_key,
            "object_plan": plan,
            "audit_reason": "Local signed generation fixture",
        },
        "keyring_audit_request": {
            "archive_id": DATASET,
            "anchor": anchor,
            "anchor_sha256_hex": anchor_sha,
            "control_key_id_set_digest_hex": keyset,
            "crypto_drift_result": {
                "archive_id": DATASET, "is_clean": true,
                "missing_key_ids": [], "unexpected_key_ids": [], "corrupted_key_ids": [],
                "observed_key_id_set_digest_hex": keyset,
                "expected_key_id_set_digest_hex": keyset,
            },
            "status": "clean",
            "observed_at_ms": 1,
            "audit_reason": "Synthetic matching offline anchor and Crypto metadata",
        },
    })
}

fn commit(wire: &Value, context: &Value, committed_at_ms: u64, wrong_manifest: bool) -> Value {
    let plan: FullObjectPlan =
        serde_json::from_value(wire["freeze_request"]["object_plan"].clone()).unwrap();
    let verified_at_ms = context["verified_at_ms"].as_u64().unwrap();
    let mut manifest = ReplicaManifest {
        schema: REPLICA_MANIFEST_SCHEMA.into(),
        entries: plan
            .iter()
            .map(|entry| ReplicaManifestEntry {
                ordinal: entry.ordinal().to_owned(),
                role: entry.role(),
                plaintext_sha256_hex: entry.plaintext_sha256_hex().to_owned(),
                plaintext_bytes: entry.plaintext_bytes(),
                wire_version: entry.wire_version(),
                member_range_digest_hex: entry.member_range().map(|range| range.sha256().unwrap()),
                key_id: context["key_id"].as_str().unwrap().to_owned(),
                provider_file_id: format!("file-{}", entry.ordinal()),
                head_revision_id: format!("rev-{}", entry.ordinal()),
                remote_object_name: format!("carrack-v2-canary-sink-{}.carrenc1", entry.ordinal()),
                encoded_bytes: carrenc1_encoded_bytes(entry.plaintext_bytes()).unwrap(),
                cipher_sha256_hex: context["cipher_digests"][entry.ordinal()]
                    .as_str()
                    .unwrap()
                    .to_owned(),
                frame_manifest_digest_hex: entry.frame_manifest_digest_hex().to_owned(),
                verification_mode: ReplicaVerificationMode::LookupEnvelope,
                verified_at_ms,
            })
            .collect(),
    };
    if wrong_manifest {
        manifest.entries[0].cipher_sha256_hex = digest("wrong-replica-cipher");
    }
    manifest.verify_full_plan(&plan).unwrap();
    let root = manifest.replica_root_sha256().unwrap();
    let attestation = CommitAttestation {
        schema: COMMIT_ATTESTATION_SCHEMA.into(),
        archive_id: DATASET.into(),
        generation_seq: 1,
        predecessor_checkpoint_sha256: ZERO_SHA256.into(),
        reserved_checkpoint_sha256: wire["digests"]["checkpoint"].as_str().unwrap().to_owned(),
        replica_root_sha256: root.clone(),
        counted_replica_set_digest: counted_replica_set_digest(&[(
            SINK.into(),
            ACCOUNT.into(),
            ENDPOINT.into(),
            root,
        )])
        .unwrap(),
        committed_at_ms,
    };
    json!({
        "replica_manifest_b64": STANDARD.encode(canonical_json_bytes(&manifest).unwrap()),
        "commit_attestation_b64": STANDARD.encode(canonical_json_bytes(&attestation).unwrap()),
        "commit_attestation_sig_b64": attestation.sign(&signer()).unwrap(),
        "audit_reason": "Local exact attested commit fixture",
    })
}

fn scrub_result(input: &Value, outcome: SinkScrubOutcome) -> Value {
    let grant: SignedAttemptGrant = serde_json::from_value(input["grant"].clone()).unwrap();
    let AttemptGrantPayload::SinkScrubVerify { scrub_id, mode, .. } = &grant.payload else {
        panic!("wrong local scrub grant");
    };
    let receipt = sign_sink_scrub_receipt(
        &verifier(),
        SignedSinkScrubReceipt {
            scrub_id: scrub_id.clone(),
            attempt_grant_digest_hex: signed_attempt_grant_digest_hex(&grant).unwrap(),
            mode: *mode,
            outcome,
            verified_at_ms: now(),
            issuer_pubkey_hex: String::new(),
            signature_hex: String::new(),
        },
    )
    .unwrap();
    json!({"receipt":receipt})
}

fn verify_authority(path: &Path) {
    let bytes = std::fs::read(path).unwrap();
    let checked = RestoreAuthority::parse_and_verify(&bytes, &sha256_bytes(&bytes)).unwrap();
    assert_eq!(checked.authority.generation.dataset_id, DATASET);
    assert_eq!(checked.replica_manifest.entries.len(), 2);
    assert_eq!(checked.authority.sink.root_folder_id, "root-canary");
    println!(
        "Local exported canonical authority verified: {}",
        checked.authority_sha256
    );
}

fn drill_receipt(path: &str, mode: &str, case: &str) -> Value {
    let bytes = std::fs::read(path).unwrap();
    let sha = sha256_bytes(&bytes);
    let authority = RestoreAuthority::parse_and_verify(&bytes, &sha).unwrap();
    let a = &authority.authority;
    let t = now();
    let api = mode == "api_clean_restore";
    let consent = format!(
        "gdrive-restore-online-{}",
        digest(&format!("{mode}-{case}"))
    );
    let mut fetch = json!({"schema":"carrack-v2-fetch-evidence/v1","consent_id":consent,
        "authority_sha256_hex":sha,"completed_at_ms":t,
        "revisions":authority.replica_manifest.entries.iter().map(|e|json!({
            "ordinal":e.ordinal,"provider_file_id":e.provider_file_id,"head_revision_id":e.head_revision_id,
            "cipher_sha256_hex":e.cipher_sha256_hex,"encoded_bytes":e.encoded_bytes
        })).collect::<Vec<_>>()});
    if case == "wrong-revision" {
        fetch["revisions"][0]["head_revision_id"] = json!("wrong");
    }
    let mut evidence = json!({"schema":"carrack-v2-drill-evidence/v1","run_id":format!("fixture-run-{mode}-{case}"),
        "authority_sha256_hex":sha,"custody_failure_domain":if api{"falcon"}else{"macbook-air"},
        "authority_escrow_sha256_hex":digest("authority-age"),"keyring_escrow_sha256_hex":digest("keyring-age"),
        "keyring_export_sha256_hex":digest("export"),"offline_evidence_sha256_hex":digest(&format!("offline-{mode}-{case}")),
        "offline_started_at_ms":t,"offline_completed_at_ms":t,"input_only_filesystem":true,"private_network":true,
        "restored_membership_root_sha256_hex":a.generation.logical_membership_root_sha256});
    if api {
        evidence["fetch_evidence_sha256_hex"] = json!(canonical_sha256(&fetch).unwrap());
        evidence["fetch"] = fetch;
    }
    if case == "wrong-custody" {
        evidence["custody_failure_domain"] = json!("hawk");
    }
    let mut request = json!({"receipt_id":format!("receipt-{mode}-{case}"),"receipt_kind":mode,
        "archive_id":DATASET,"ed25519_verify_public_key_b64":a.ed25519_verify_public_key_b64,"key_ids":a.key_ids,
        "generation_seq":1,"sink_id":SINK,"endpoint_generation":ENDPOINT,"grant_id":api.then_some(consent),
        "driver_revision":"a".repeat(40),"checkpoint_sha256":a.proof.reserved_checkpoint_sha256,
        "namespace_root_sha256":a.proof.namespace_root_sha256,"replica_root_sha256":a.proof.replica_root_sha256,
        "expires_at_ms":t+90*86_400_000,"audit_reason":"Synthetic independently isolated recovery drill",
        "drill_evidence":evidence});
    if case == "missing-evidence" {
        request.as_object_mut().unwrap().remove("drill_evidence");
    }
    if case == "long-expiry" {
        request["expires_at_ms"] = json!(t + 91 * 86_400_000);
    }
    request
}

fn executor_test_key() -> Value {
    use p256::pkcs8::EncodePublicKey as _;
    let key = verifier();
    let der = key.verifying_key().to_public_key_der().unwrap();
    json!({"spki":STANDARD.encode(der.as_bytes()),"sha256_hex":sha256_bytes(der.as_bytes())})
}

fn signed_request(method: &str, path: &str, bytes: &[u8], nonce: &str) -> Value {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use p256::ecdsa::{Signature, signature::Signer as _};
    let ts = now();
    let body = sha256_bytes(bytes);
    let canonical =
        format!("carrack-executor-request-v1\n{method}\n{path}\nhawk\n1\n{ts}\n{nonce}\n{body}");
    let sig: Signature = verifier().sign(canonical.as_bytes());
    json!({"carrack-executor-id":"hawk","carrack-executor-generation":"1","carrack-timestamp":ts.to_string(),
        "carrack-nonce":nonce,"carrack-body-sha256":body,"carrack-signature":URL_SAFE_NO_PAD.encode(sig.to_bytes())})
}

fn main() {
    let args = std::env::args().collect::<Vec<_>>();
    let result = match args[1].as_str() {
        "prepare" => prepare(),
        "drill-receipt" => drill_receipt(&args[2], &args[3], &args[4]),
        "executor-test-key" => executor_test_key(),
        "signed-health" => signed_request("GET", "/api/v1/executors/hawk/v1-health", b"", &args[2]),
        "signed-stage-result" => signed_request(
            "POST",
            "/api/v1/executors/hawk/tasks/task_0123456789abcdef0123456789abcdef01234567:result",
            &std::fs::read(&args[2]).unwrap(),
            &args[3],
        ),
        "commit" => commit(
            &load(&args[2]),
            &load(&args[3]),
            args[4].parse().unwrap(),
            args[5] == "wrong-manifest",
        ),
        "scrub-result" => scrub_result(
            &load(&args[2]),
            if args[3] == "ok" {
                SinkScrubOutcome::Ok
            } else {
                SinkScrubOutcome::Missing
            },
        ),
        "verify-authority" => {
            verify_authority(Path::new(&args[2]));
            return;
        }
        _ => panic!("prepare|commit|scrub-result|verify-authority"),
    };
    println!("{result}");
}
