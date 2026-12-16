use super::{
    AliyunAdapter, AliyunAdapterConfig, CachedDownloadUrl, FileRecord, download_url_valid,
    remote_object,
};
use crate::ADAPTER_KIND;
use crate::credential::{AliyunAccessToken, AliyunAccessTokenSource};
use async_trait::async_trait;
use carrack_cloud_drive::{
    AdapterCapabilities, AdapterError, CapabilitySupport, CloudDriveAdapter, ContentObjectKind,
    FailureClass, PartBody, PrepareOutcome, RemoteStat, UploadPlan, UploadSession,
    VerificationLevel, plan_parts,
};
use httpmock::{
    Method::{GET, POST, PUT},
    MockServer,
};
use serde_json::json;
use sha2::{Digest as _, Sha256};
use std::io::Cursor;
use std::sync::Arc;
use std::time::Duration;

struct StaticToken;

#[async_trait]
impl AliyunAccessTokenSource for StaticToken {
    async fn access_token(&self, destination_id: &str) -> Result<AliyunAccessToken, FailureClass> {
        assert_eq!(destination_id, "aliyun-primary");
        AliyunAccessToken::new("ephemeral-test-token".to_owned())
    }
}

fn capabilities() -> AdapterCapabilities {
    AdapterCapabilities {
        adapter_kind: ADAPTER_KIND.to_owned(),
        generation: "canary-v1".to_owned(),
        payload_transport_route: carrack_cloud_drive::PayloadTransportRoute::DirectNoAmbientProxy,
        maximum_object_bytes: 1_024,
        minimum_non_final_part_bytes: 2,
        maximum_part_bytes: 2,
        maximum_parts: 512,
        resumable_multipart: CapabilitySupport::Unsupported,
        authoritative_part_listing: CapabilitySupport::Unsupported,
        listed_part_sha256: CapabilitySupport::Unsupported,
        idempotent_part_upload: CapabilitySupport::Unsupported,
        idempotent_complete: CapabilitySupport::Unsupported,
        exact_range_reads: CapabilitySupport::Supported,
        maximum_exact_range_read_bytes: Some(1_024),
    }
}

fn config(drive_id: &str) -> AliyunAdapterConfig {
    AliyunAdapterConfig {
        destination_id: "aliyun-primary".to_owned(),
        drive_id: drive_id.to_owned(),
        root_folder_id: "root-folder".to_owned(),
        capabilities: capabilities(),
        allowed_data_host_suffixes: vec!["example.invalid".to_owned()],
        maximum_api_response_bytes: 1024 * 1024,
        maximum_range_read_bytes: 1024 * 1024,
        maximum_list_pages: 8,
        download_url_expiry_seconds: 60,
    }
}

fn adapter(server: &MockServer) -> AliyunAdapter {
    AliyunAdapter::new_for_test(config("drive-1"), Arc::new(StaticToken), &server.base_url())
        .expect("valid test adapter")
}

#[tokio::test]
async fn destination_root_probe_is_one_read_only_exact_identity_request() {
    let server = MockServer::start();
    let adapter = adapter(&server);
    let probe = server.mock(|when, then| {
        when.method(POST)
            .path("/adrive/v1.0/openFile/list")
            .json_body(json!({
                "drive_id": "drive-1",
                "parent_file_id": "root-folder",
                "limit": 1,
                "marker": "",
                "order_by": "name",
                "order_direction": "ASC"
            }));
        then.status(200)
            .json_body(json!({"items": [], "next_marker": ""}));
    });
    let observed = adapter
        .probe_destination_root()
        .await
        .expect("read-only root probe");
    probe.assert_calls(1);
    assert_eq!(observed.drive_id, "drive-1");
    assert_eq!(observed.root_folder_id, "root-folder");
    assert_eq!(observed.root_identity_digest_hex.len(), 64);
}

fn plan() -> UploadPlan {
    UploadPlan {
        schema: carrack_cloud_drive::UPLOAD_PLAN_SCHEMA.to_owned(),
        attempt_id: "attempt-1".to_owned(),
        destination_id: "aliyun-primary".to_owned(),
        destination_generation: "canary-v1".to_owned(),
        backup_set_id: "backup-1".to_owned(),
        content_object_id: "object-1".to_owned(),
        object_kind: ContentObjectKind::Standalone,
        remote_key: "object-1".to_owned(),
        source_version: "source-1".to_owned(),
        bytes: 3,
        sha256: hex::encode(Sha256::digest(b"abc")),
        part_bytes: 2,
        parts: plan_parts(3, 2).expect("canonical parts"),
        verification: VerificationLevel::DeterministicRanges,
    }
}

fn body(bytes: &[u8]) -> PartBody {
    Box::pin(Cursor::new(bytes.to_vec()))
}

fn session(prepared: PrepareOutcome) -> UploadSession {
    match prepared {
        PrepareOutcome::Session(session) => session,
        PrepareOutcome::Existing(_) => panic!("expected a new upload session"),
    }
}

fn upload_session() -> UploadSession {
    UploadSession {
        native_object_id: "file-1".to_owned(),
        native_upload_id: "upload-1".to_owned(),
        expires_at_unix_ms: None,
    }
}

#[tokio::test]
async fn download_url_grant_recovers_from_transient_rate_limit() {
    let server = MockServer::start();
    let adapter = adapter(&server);
    let rate_limited = server.mock(|when, then| {
        when.method(POST)
            .path("/adrive/v1.0/openFile/getDownloadUrl");
        then.status(429)
            .header("retry-after", "1")
            .json_body(json!({"code": "TooManyRequests"}));
    });
    let download_url = server.url("/download");

    let replace_response = async {
        for _ in 0..200 {
            if rate_limited.calls_async().await == 1 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        rate_limited.assert_calls_async(1).await;
        rate_limited.delete_async().await;
        server
            .mock_async(|when, then| {
                when.method(POST)
                    .path("/adrive/v1.0/openFile/getDownloadUrl");
                then.status(200).json_body(json!({"url": download_url}));
            })
            .await
    };
    let (result, success) = tokio::join!(adapter.download_url("file-1"), replace_response);

    assert_eq!(result.expect("retry download URL grant"), download_url);
    success.assert_calls_async(1).await;
}

#[tokio::test]
async fn concurrent_parent_resolution_creates_one_shared_prefix() {
    let server = MockServer::start();
    let adapter = adapter(&server);
    let list = server.mock(|when, then| {
        when.method(POST)
            .path("/adrive/v1.0/openFile/list")
            .json_body(json!({
                "drive_id": "drive-1",
                "parent_file_id": "root-folder",
                "limit": 200,
                "marker": "",
                "order_by": "name",
                "order_direction": "ASC"
            }));
        then.status(200)
            .json_body(json!({"items": [], "next_marker": ""}));
    });
    let create = server.mock(|when, then| {
        when.method(POST)
            .path("/adrive/v1.0/openFile/create")
            .json_body(json!({
                "drive_id": "drive-1",
                "parent_file_id": "root-folder",
                "name": "shared",
                "type": "folder",
                "check_name_mode": "refuse"
            }));
        then.status(200).json_body(json!({
            "file_id": "shared-folder",
            "name": "shared",
            "type": "folder"
        }));
    });

    let (first, second) = tokio::join!(
        adapter.ensure_parent("shared/first.bin"),
        adapter.ensure_parent("shared/second.bin")
    );
    let (first_parent, first_name) = first.expect("first parent");
    let (second_parent, second_name) = second.expect("second parent");
    assert_eq!(first_parent.file_id, "shared-folder");
    assert_eq!(second_parent.file_id, "shared-folder");
    assert_eq!(first_name, "first.bin");
    assert_eq!(second_name, "second.bin");
    list.assert_calls(1);
    create.assert_calls(1);
}

#[tokio::test]
#[allow(
    clippy::too_many_lines,
    reason = "one protocol round trip keeps every provider side effect and exact byte check visible"
)]
async fn complete_round_trip_preserves_exact_bytes_and_identity() {
    let server = MockServer::start();
    let adapter = adapter(&server);
    let plan = plan();
    let create = server.mock(|when, then| {
        when.method(POST)
            .path("/adrive/v1.0/openFile/create")
            .header("authorization", "Bearer ephemeral-test-token")
            .json_body(json!({
                "drive_id": "drive-1",
                "parent_file_id": "root-folder",
                "name": "object-1",
                "type": "file",
                "check_name_mode": "refuse",
                "size": 3,
                "part_info_list": [{"part_number": 1}, {"part_number": 2}]
            }));
        then.status(200).json_body(json!({
            "file_id": "file-1",
            "upload_id": "upload-1",
            "rapid_upload": false,
            "part_info_list": [{"part_number": 1}, {"part_number": 2}]
        }));
    });
    let upload_one_url = server.url("/upload/1");
    let grant_one = server.mock(|when, then| {
        when.method(POST)
            .path("/adrive/v1.0/openFile/getUploadUrl")
            .json_body(json!({
                "drive_id": "drive-1",
                "file_id": "file-1",
                "upload_id": "upload-1",
                "part_info_list": [{"part_number": 1}]
            }));
        then.status(200).json_body(json!({
            "file_id": "file-1",
            "upload_id": "upload-1",
            "part_info_list": [{"part_number": 1, "upload_url": upload_one_url}]
        }));
    });
    let upload_one = server.mock(|when, then| {
        when.method(PUT)
            .path("/upload/1")
            .header("content-length", "2")
            .body("ab");
        then.status(200).header("etag", "part-1");
    });
    let upload_two_url = server.url("/upload/2");
    let grant_two = server.mock(|when, then| {
        when.method(POST)
            .path("/adrive/v1.0/openFile/getUploadUrl")
            .json_body(json!({
                "drive_id": "drive-1",
                "file_id": "file-1",
                "upload_id": "upload-1",
                "part_info_list": [{"part_number": 2}]
            }));
        then.status(200).json_body(json!({
            "file_id": "file-1",
            "upload_id": "upload-1",
            "part_info_list": [{"part_number": 2, "upload_url": upload_two_url}]
        }));
    });
    let upload_two = server.mock(|when, then| {
        when.method(PUT)
            .path("/upload/2")
            .header("content-length", "1")
            .body("c");
        then.status(200).header("etag", "part-2");
    });
    let complete = server.mock(|when, then| {
        when.method(POST)
            .path("/adrive/v1.0/openFile/complete")
            .json_body(json!({
                "drive_id": "drive-1",
                "file_id": "file-1",
                "upload_id": "upload-1"
            }));
        then.status(200).json_body(json!({"file_id": "file-1"}));
    });
    let list = server.mock(|when, then| {
        when.method(POST)
            .path("/adrive/v1.0/openFile/list")
            .json_body(json!({
                "drive_id": "drive-1",
                "parent_file_id": "root-folder",
                "limit": 200,
                "marker": "",
                "order_by": "name",
                "order_direction": "ASC"
            }));
        then.status(200).json_body(json!({
            "items": [{
                "file_id": "file-1",
                "name": "object-1",
                "size": 3,
                "content_hash": "provider-version-1",
                "type": "file"
            }],
            "next_marker": ""
        }));
    });
    let download_url = server.url("/download");
    let download_grant = server.mock(|when, then| {
        when.method(POST)
            .path("/adrive/v1.0/openFile/getDownloadUrl")
            .json_body(json!({
                "drive_id": "drive-1",
                "file_id": "file-1",
                "expire_sec": 60
            }));
        then.status(200).json_body(json!({"url": download_url}));
    });
    let range = server.mock(|when, then| {
        when.method(GET)
            .path("/download")
            .header("range", "bytes=1-2")
            .header("accept-encoding", "identity");
        then.status(206)
            .header("content-length", "2")
            .header("content-range", "bytes 1-2/3")
            .body("bc");
    });

    let session = session(adapter.prepare(&plan).await.expect("prepare upload"));
    let first = adapter
        .upload_part(&plan, &session, &plan.parts[0], body(b"ab"))
        .await
        .expect("upload first part");
    let second = adapter
        .upload_part(&plan, &session, &plan.parts[1], body(b"c"))
        .await
        .expect("upload second part");
    assert_eq!(first.sha256, hex::encode(Sha256::digest(b"ab")));
    assert_eq!(second.sha256, hex::encode(Sha256::digest(b"c")));
    let object = adapter
        .complete(&plan, &session, &[first, second])
        .await
        .expect("complete upload");
    assert_eq!(object.native_id, "file-1");
    assert_eq!(object.provider_version, "provider-version-1");
    assert_eq!(
        adapter.stat_exact_key(&plan).await.expect("stat object"),
        RemoteStat::Present(object.clone())
    );
    let read = adapter
        .read_range(&object, 1, 2)
        .await
        .expect("read exact range");
    assert_eq!(read.body, b"bc");

    create.assert();
    grant_one.assert();
    upload_one.assert();
    grant_two.assert();
    upload_two.assert();
    complete.assert();
    list.assert_calls(2);
    download_grant.assert();
    range.assert();
}

#[tokio::test]
async fn refuse_conflict_adopts_only_an_exact_size_candidate() {
    let server = MockServer::start();
    let adapter = adapter(&server);
    let plan = plan();
    let create = server.mock(|when, then| {
        when.method(POST).path("/adrive/v1.0/openFile/create");
        then.status(409)
            .json_body(json!({"code": "AlreadyExist.File"}));
    });
    let list = server.mock(|when, then| {
        when.method(POST).path("/adrive/v1.0/openFile/list");
        then.status(200).json_body(json!({
            "items": [{
                "file_id": "existing-1",
                "name": "object-1",
                "size": 3,
                "content_hash": "existing-version",
                "type": "file"
            }],
            "next_marker": ""
        }));
    });

    let outcome = adapter.prepare(&plan).await.expect("resolve conflict");
    let PrepareOutcome::Existing(object) = outcome else {
        panic!("conflict must not allocate a replacement session");
    };
    assert_eq!(object.native_id, "existing-1");
    create.assert();
    list.assert();
}

#[tokio::test]
async fn refuse_http_200_exist_record_adopts_the_exact_candidate() {
    let server = MockServer::start();
    let adapter = adapter(&server);
    let plan = plan();
    let create = server.mock(|when, then| {
        when.method(POST).path("/adrive/v1.0/openFile/create");
        then.status(200).json_body(json!({
            "file_id": "existing-1",
            "exist": true,
            "rapid_upload": null,
            "part_info_list": null,
            "type": "file"
        }));
    });
    let list = server.mock(|when, then| {
        when.method(POST).path("/adrive/v1.0/openFile/list");
        then.status(200).json_body(json!({
            "items": [{
                "file_id": "existing-1",
                "name": "object-1",
                "size": 3,
                "content_hash": "existing-version",
                "type": "file"
            }],
            "next_marker": ""
        }));
    });

    let outcome = adapter
        .prepare(&plan)
        .await
        .expect("resolve 200 exist record");
    let PrepareOutcome::Existing(object) = outcome else {
        panic!("exist response must not allocate a replacement session");
    };
    assert_eq!(object.native_id, "existing-1");
    create.assert();
    list.assert();
}

#[tokio::test]
async fn malformed_mutation_success_remains_ambiguous() {
    let server = MockServer::start();
    let adapter = adapter(&server);
    let create = server.mock(|when, then| {
        when.method(POST).path("/adrive/v1.0/openFile/create");
        then.status(200).body("not-json");
    });

    assert_eq!(
        adapter.prepare(&plan()).await,
        Err(AdapterError::Ambiguous(FailureClass::RemoteIdentityChanged))
    );
    create.assert();
}

#[tokio::test]
async fn download_url_cache_reuses_one_grant_across_range_reads() {
    let server = MockServer::start();
    let adapter = adapter(&server);
    let record = FileRecord {
        file_id: "file-1".to_owned(),
        name: "object-1".to_owned(),
        file_name: String::new(),
        size: 3,
        content_hash: "provider-version-1".to_owned(),
        kind: "file".to_owned(),
    };
    let object = remote_object("drive-1", &record, 3).expect("remote identity");
    let download_url = server.url("/download");
    let grant = server.mock(|when, then| {
        when.method(POST)
            .path("/adrive/v1.0/openFile/getDownloadUrl");
        then.status(200).json_body(json!({"url": download_url}));
    });
    let range = server.mock(|when, then| {
        when.method(GET)
            .path("/download")
            .header("range", "bytes=0-0");
        then.status(206)
            .header("content-length", "1")
            .header("content-range", "bytes 0-0/3")
            .body("a");
    });
    let range2 = server.mock(|when, then| {
        when.method(GET)
            .path("/download")
            .header("range", "bytes=1-2");
        then.status(206)
            .header("content-length", "2")
            .header("content-range", "bytes 1-2/3")
            .body("bc");
    });

    let (first, second) = tokio::join!(
        adapter.read_range(&object, 0, 1),
        adapter.read_range(&object, 1, 2)
    );
    let first = first.expect("first range");
    let second = second.expect("second range");
    assert_eq!(first.body, b"a");
    assert_eq!(second.body, b"bc");
    grant.assert_calls(1);
    range.assert_calls(1);
    range2.assert_calls(1);
}

#[test]
fn download_url_cache_is_valid_only_until_requested_expiry() {
    let cached = CachedDownloadUrl {
        url: "https://example.invalid/download".to_owned(),
        obtained_at_unix_ms: 1_000,
        expiry_seconds: 60,
    };
    assert!(download_url_valid(&cached, 1_000));
    assert!(download_url_valid(&cached, 30_999));
    assert!(!download_url_valid(&cached, 31_000));
}

#[tokio::test]
async fn range_reads_cannot_exceed_the_frozen_verified_capability() {
    let server = MockServer::start();
    let mut bounded = config("drive-1");
    bounded.capabilities.maximum_exact_range_read_bytes = Some(1);
    let adapter = AliyunAdapter::new_for_test(bounded, Arc::new(StaticToken), &server.base_url())
        .expect("bounded adapter");
    let record = FileRecord {
        file_id: "file-1".to_owned(),
        name: "object-1".to_owned(),
        file_name: String::new(),
        size: 3,
        content_hash: "provider-version-1".to_owned(),
        kind: "file".to_owned(),
    };
    let object = remote_object("drive-1", &record, 3).expect("remote identity");

    assert_eq!(
        adapter.read_range(&object, 0, 2).await,
        Err(AdapterError::Rejected(FailureClass::ResourceBudgetExceeded))
    );
}

#[tokio::test]
async fn malformed_partial_content_is_remote_corruption() {
    let server = MockServer::start();
    let adapter = adapter(&server);
    let record = FileRecord {
        file_id: "file-1".to_owned(),
        name: "object-1".to_owned(),
        file_name: String::new(),
        size: 3,
        content_hash: "provider-version-1".to_owned(),
        kind: "file".to_owned(),
    };
    let object = remote_object("drive-1", &record, 3).expect("remote identity");
    let download_url = server.url("/download");
    let grant = server.mock(|when, then| {
        when.method(POST)
            .path("/adrive/v1.0/openFile/getDownloadUrl");
        then.status(200).json_body(json!({"url": download_url}));
    });
    let range = server.mock(|when, then| {
        when.method(GET).path("/download");
        then.status(206)
            .header("content-length", "2")
            .header("content-range", "bytes 0-1/4")
            .body("ab");
    });

    assert_eq!(
        adapter.read_range(&object, 0, 2).await,
        Err(AdapterError::Rejected(FailureClass::RemoteBytesCorrupt))
    );
    grant.assert();
    range.assert();
}

#[tokio::test]
async fn remote_identity_is_bound_to_the_registered_drive() {
    let server = MockServer::start();
    let source = adapter(&server);
    let record = FileRecord {
        file_id: "file-1".to_owned(),
        name: "object-1".to_owned(),
        file_name: String::new(),
        size: 3,
        content_hash: "provider-version-1".to_owned(),
        kind: "file".to_owned(),
    };
    let object = remote_object("drive-1", &record, 3).expect("remote identity");
    let other =
        AliyunAdapter::new_for_test(config("drive-2"), Arc::new(StaticToken), &server.base_url())
            .expect("second adapter");

    assert_eq!(
        other.read_range(&object, 0, 1).await,
        Err(AdapterError::Rejected(FailureClass::RemoteIdentityChanged))
    );
    drop(source);
}

#[tokio::test]
async fn unapproved_signed_data_host_is_rejected_before_upload() {
    let server = MockServer::start();
    let adapter = adapter(&server);
    let grant = server.mock(|when, then| {
        when.method(POST).path("/adrive/v1.0/openFile/getUploadUrl");
        then.status(200).json_body(json!({
            "file_id": "file-1",
            "upload_id": "upload-1",
            "part_info_list": [{
                "part_number": 1,
                "upload_url": "https://unapproved.invalid/upload"
            }]
        }));
    });
    let plan = plan();

    assert_eq!(
        adapter
            .upload_part(&plan, &upload_session(), &plan.parts[0], body(b"ab"))
            .await,
        Err(AdapterError::Rejected(FailureClass::RemoteIdentityChanged))
    );
    grant.assert();
}

#[tokio::test]
async fn signed_data_redirect_is_not_followed() {
    let server = MockServer::start();
    let adapter = adapter(&server);
    let upload_url = server.url("/redirect");
    let escaped_url = server.url("/escaped");
    let grant = server.mock(|when, then| {
        when.method(POST).path("/adrive/v1.0/openFile/getUploadUrl");
        then.status(200).json_body(json!({
            "file_id": "file-1",
            "upload_id": "upload-1",
            "part_info_list": [{"part_number": 1, "upload_url": upload_url}]
        }));
    });
    let redirect = server.mock(|when, then| {
        when.method(PUT).path("/redirect");
        then.status(302).header("location", &escaped_url);
    });
    let escaped = server.mock(|when, then| {
        when.method(PUT).path("/escaped");
        then.status(200);
    });
    let plan = plan();

    assert_eq!(
        adapter
            .upload_part(&plan, &upload_session(), &plan.parts[0], body(b"ab"))
            .await,
        Err(AdapterError::Rejected(FailureClass::RemoteCollision))
    );
    grant.assert();
    redirect.assert();
    escaped.assert_calls(0);
}

#[test]
fn contradictory_capabilities_fail_at_construction() {
    let server = MockServer::start();
    let mut invalid = config("drive-1");
    invalid.capabilities.authoritative_part_listing = CapabilitySupport::Supported;
    assert!(
        AliyunAdapter::new_for_test(invalid, Arc::new(StaticToken), &server.base_url()).is_err()
    );

    let mut invalid_range = config("drive-1");
    invalid_range.capabilities.maximum_object_bytes = 2 * 1024 * 1024;
    invalid_range.capabilities.maximum_exact_range_read_bytes = Some(2 * 1024 * 1024);
    assert!(
        AliyunAdapter::new_for_test(invalid_range, Arc::new(StaticToken), &server.base_url())
            .is_err()
    );

    let mut missing_range_bound = config("drive-1");
    missing_range_bound
        .capabilities
        .maximum_exact_range_read_bytes = None;
    assert!(
        AliyunAdapter::new_for_test(
            missing_range_bound,
            Arc::new(StaticToken),
            &server.base_url()
        )
        .is_err()
    );
}
