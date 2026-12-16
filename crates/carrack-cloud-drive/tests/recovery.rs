//! Crash-recovery and durable-journal conformance tests.

use carrack_cloud_drive::{
    AdapterCapabilities, CapabilitySupport, CloudDriveError, ContentObjectKind, FailureClass,
    ObservedPart, RecoveryAction, RecoveryContext, RemoteObject, RemoteStat, SessionObservation,
    SessionState, UPLOAD_PLAN_SCHEMA, UploadJournal, UploadPlan, UploadSession, UploadState,
    UploadTransition, UploadedPartReceipt, VerificationLevel, decide_recovery, plan_parts,
};
use tempfile::tempdir;

const NOW: i64 = 1_784_000_000_000;

fn digest(byte: char) -> String {
    byte.to_string().repeat(64)
}

fn plan() -> UploadPlan {
    UploadPlan {
        schema: UPLOAD_PLAN_SCHEMA.to_owned(),
        attempt_id: "attempt-0001".to_owned(),
        destination_id: "aliyunpan-primary".to_owned(),
        destination_generation: "canary-2026-08-03".to_owned(),
        backup_set_id: "hyperliquid-2026h1".to_owned(),
        content_object_id: "pack-0001".to_owned(),
        object_kind: ContentObjectKind::Pack,
        remote_key: "hyperliquid/2026h1/packs/pack-0001.car".to_owned(),
        source_version: "sha256:source-v1".to_owned(),
        bytes: 10,
        sha256: digest('a'),
        part_bytes: 4,
        parts: plan_parts(10, 4).expect("valid parts"),
        verification: VerificationLevel::DeterministicRanges,
    }
}

fn session() -> UploadSession {
    UploadSession {
        native_object_id: "native-file-0001".to_owned(),
        native_upload_id: "native-upload-0001".to_owned(),
        expires_at_unix_ms: Some(NOW + 60_000),
    }
}

fn capabilities() -> AdapterCapabilities {
    AdapterCapabilities {
        adapter_kind: "aliyunpan".to_owned(),
        generation: "canary-2026-08-03".to_owned(),
        payload_transport_route: carrack_cloud_drive::PayloadTransportRoute::DirectNoAmbientProxy,
        maximum_object_bytes: 1024,
        minimum_non_final_part_bytes: 4,
        maximum_part_bytes: 16,
        maximum_parts: 100,
        resumable_multipart: CapabilitySupport::Supported,
        authoritative_part_listing: CapabilitySupport::Supported,
        listed_part_sha256: CapabilitySupport::Supported,
        idempotent_part_upload: CapabilitySupport::Unsupported,
        idempotent_complete: CapabilitySupport::Unsupported,
        exact_range_reads: CapabilitySupport::Supported,
        maximum_exact_range_read_bytes: Some(1_024),
    }
}

fn active_observation(parts: Vec<ObservedPart>) -> SessionObservation {
    SessionObservation {
        state: SessionState::Active,
        parts,
    }
}

#[test]
fn journal_reopens_and_preserves_the_pre_side_effect_part_marker() {
    let directory = tempdir().expect("temporary directory");
    let path = directory.path().join("upload.sqlite");
    let immutable_plan = plan();
    let mut journal = UploadJournal::open(&path).expect("open journal");
    let initial = journal.create(&immutable_plan, NOW).expect("create plan");
    let prepared = journal
        .transition(
            &initial,
            UploadTransition::RemotePrepared(session()),
            NOW + 1,
        )
        .expect("record session");
    let uploading = journal
        .transition(&prepared, UploadTransition::PartsStarted, NOW + 2)
        .expect("start parts");

    assert_eq!(
        decide_recovery(
            &uploading.plan,
            &uploading.state,
            &uploading.receipts,
            &capabilities(),
            &RecoveryContext {
                now_unix_ms: NOW + 3,
                ..RecoveryContext::default()
            }
        )
        .expect("recovery decision"),
        RecoveryAction::MarkPartStarted(immutable_plan.parts[0].clone())
    );
    let active = journal
        .transition(&uploading, UploadTransition::PartStarted(1), NOW + 3)
        .expect("persist part intent");
    drop(journal);

    let journal = UploadJournal::open(&path).expect("reopen journal");
    let recovered = journal
        .load(&immutable_plan.attempt_id)
        .expect("read journal")
        .expect("attempt exists");
    assert_eq!(recovered, active);
    assert_eq!(recovered.state.active_part_number, Some(1));
    assert_eq!(
        decide_recovery(
            &recovered.plan,
            &recovered.state,
            &recovered.receipts,
            &capabilities(),
            &RecoveryContext {
                now_unix_ms: NOW + 4,
                ..RecoveryContext::default()
            }
        )
        .expect("recovery decision"),
        RecoveryAction::InspectSession
    );
}

#[test]
fn ambiguous_non_idempotent_part_requires_exact_observation_or_blocks() {
    let directory = tempdir().expect("temporary directory");
    let mut journal =
        UploadJournal::open(directory.path().join("upload.sqlite")).expect("open journal");
    let plan = plan();
    let initial = journal.create(&plan, NOW).expect("create plan");
    let prepared = journal
        .transition(
            &initial,
            UploadTransition::RemotePrepared(session()),
            NOW + 1,
        )
        .expect("record session");
    let uploading = journal
        .transition(&prepared, UploadTransition::PartsStarted, NOW + 2)
        .expect("start parts");
    let active = journal
        .transition(&uploading, UploadTransition::PartStarted(1), NOW + 3)
        .expect("start part");

    let observed = ObservedPart {
        number: 1,
        bytes: 4,
        sha256: Some(digest('b')),
        provider_part_identity: Some("provider-part-1".to_owned()),
    };
    assert_eq!(
        decide_recovery(
            &active.plan,
            &active.state,
            &active.receipts,
            &capabilities(),
            &RecoveryContext {
                now_unix_ms: NOW + 4,
                session: Some(active_observation(vec![observed.clone()])),
                remote: None,
            }
        )
        .expect("exact observation is recoverable"),
        RecoveryAction::ValidateObservedPart {
            planned: plan.parts[0].clone(),
            observed,
        }
    );

    let mut weak = capabilities();
    weak.authoritative_part_listing = CapabilitySupport::Unsupported;
    weak.listed_part_sha256 = CapabilitySupport::Unsupported;
    assert_eq!(
        decide_recovery(
            &active.plan,
            &active.state,
            &active.receipts,
            &weak,
            &RecoveryContext {
                now_unix_ms: NOW + 4,
                ..RecoveryContext::default()
            }
        )
        .expect("unsafe ambiguity becomes a closed action"),
        RecoveryAction::Block(FailureClass::MultipartSessionLost)
    );
}

#[test]
fn receipt_and_state_commit_are_atomic_and_idempotent() {
    let directory = tempdir().expect("temporary directory");
    let mut journal =
        UploadJournal::open(directory.path().join("upload.sqlite")).expect("open journal");
    let plan = plan();
    let initial = journal.create(&plan, NOW).expect("create plan");
    let prepared = journal
        .transition(
            &initial,
            UploadTransition::RemotePrepared(session()),
            NOW + 1,
        )
        .expect("record session");
    let uploading = journal
        .transition(&prepared, UploadTransition::PartsStarted, NOW + 2)
        .expect("start parts");
    let active = journal
        .transition(&uploading, UploadTransition::PartStarted(1), NOW + 3)
        .expect("start part");
    let receipt = UploadedPartReceipt {
        number: 1,
        bytes: 4,
        sha256: digest('b'),
        provider_part_identity: Some("provider-part-1".to_owned()),
    };
    let committed = journal
        .record_part(&active, &receipt, NOW + 4)
        .expect("record part");
    assert_eq!(committed.state.active_part_number, None);
    assert_eq!(committed.receipts, vec![receipt.clone()]);

    let repeated = journal
        .record_part(&committed, &receipt, NOW + 5)
        .expect("exact repeat is idempotent");
    assert_eq!(repeated, committed);

    let conflict = UploadedPartReceipt {
        sha256: digest('c'),
        ..receipt
    };
    assert!(matches!(
        journal.record_part(&committed, &conflict, NOW + 6),
        Err(CloudDriveError::Conflict(_))
    ));
}

#[test]
fn stale_state_cannot_append_a_second_history() {
    let directory = tempdir().expect("temporary directory");
    let mut journal =
        UploadJournal::open(directory.path().join("upload.sqlite")).expect("open journal");
    let initial = journal.create(&plan(), NOW).expect("create plan");
    journal
        .transition(
            &initial,
            UploadTransition::RemotePrepared(session()),
            NOW + 1,
        )
        .expect("first transition");

    assert!(matches!(
        journal.transition(
            &initial,
            UploadTransition::RemotePrepared(session()),
            NOW + 2
        ),
        Err(CloudDriveError::Conflict(_))
    ));
}

#[test]
fn uncertain_completion_only_adopts_the_same_native_object() {
    let directory = tempdir().expect("temporary directory");
    let mut journal =
        UploadJournal::open(directory.path().join("upload.sqlite")).expect("open journal");
    let plan = plan();
    let initial = journal.create(&plan, NOW).expect("create plan");
    let prepared = journal
        .transition(
            &initial,
            UploadTransition::RemotePrepared(session()),
            NOW + 1,
        )
        .expect("record session");
    let uploading = journal
        .transition(&prepared, UploadTransition::PartsStarted, NOW + 2)
        .expect("start parts");
    let mut snapshot = uploading;
    for (index, part) in plan.parts.iter().enumerate() {
        snapshot = journal
            .transition(
                &snapshot,
                UploadTransition::PartStarted(part.number),
                NOW + 3 + i64::try_from(index * 2).expect("small index"),
            )
            .expect("start part");
        snapshot = journal
            .record_part(
                &snapshot,
                &UploadedPartReceipt {
                    number: part.number,
                    bytes: part.length,
                    sha256: digest(char::from(b'b' + u8::try_from(index).expect("small index"))),
                    provider_part_identity: Some(format!("provider-part-{}", part.number)),
                },
                NOW + 4 + i64::try_from(index * 2).expect("small index"),
            )
            .expect("record part");
    }
    let uncertain = journal
        .transition(&snapshot, UploadTransition::CompletionStarted, NOW + 20)
        .expect("enter completion");
    assert_eq!(uncertain.state.state, UploadState::CompletionUncertain);
    let object = RemoteObject {
        native_id: "native-file-0001".to_owned(),
        provider_version: "provider-version-1".to_owned(),
        bytes: 10,
        remote_identity_digest: digest('d'),
    };
    assert_eq!(
        decide_recovery(
            &uncertain.plan,
            &uncertain.state,
            &uncertain.receipts,
            &capabilities(),
            &RecoveryContext {
                now_unix_ms: NOW + 21,
                session: None,
                remote: Some(RemoteStat::Present(object.clone())),
            }
        )
        .expect("recovery decision"),
        RecoveryAction::AdoptRemoteObject(object)
    );

    let collision = RemoteObject {
        native_id: "different-native-file".to_owned(),
        provider_version: "provider-version-1".to_owned(),
        bytes: 10,
        remote_identity_digest: digest('e'),
    };
    assert_eq!(
        decide_recovery(
            &uncertain.plan,
            &uncertain.state,
            &uncertain.receipts,
            &capabilities(),
            &RecoveryContext {
                now_unix_ms: NOW + 21,
                session: None,
                remote: Some(RemoteStat::Present(collision)),
            }
        )
        .expect("recovery decision"),
        RecoveryAction::Block(FailureClass::RemoteCollision)
    );
}
