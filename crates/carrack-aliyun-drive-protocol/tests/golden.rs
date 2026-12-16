//! Golden protocol fixtures captured before migration from Carrack f8ef5335
//! and Pika 76499fc. All values are synthetic or public provider host shapes.
use carrack_aliyun_drive_protocol::*;
use serde_json::{Value, json};

fn golden() -> Value {
    serde_json::from_str(include_str!("golden.json")).unwrap()
}

#[test]
fn golden_create_wire_and_consumer_policies() {
    let golden = golden();
    let native: CreateFileResponse = serde_json::from_value(golden["native_new"].clone()).unwrap();
    let ignored = classify_create_response(&native, 2, CreatePartUrls::Ignored, false).unwrap();
    assert!(
        matches!(ignored,AliyunCreateOutcome::NewSession {file_id,upload_id,part_info_list}
        if file_id=="file-1" && upload_id=="upload-1" && part_info_list.len()==2
        && part_info_list.iter().all(|p|p.upload_url.is_none()))
    );
    assert!(classify_create_response(&native, 2, CreatePartUrls::Required, false).is_err());
    for shape in ["existing", "worker_existing"] {
        let existing: CreateFileResponse = serde_json::from_value(golden[shape].clone()).unwrap();
        for policy in [CreatePartUrls::Required, CreatePartUrls::Ignored] {
            assert!(
                matches!(classify_create_response(&existing,2,policy,false).unwrap(),
                AliyunCreateOutcome::ExistingFinalized {file_id} if file_id=="existing-1")
            );
        }
    }
    let worker: CreateFileResponse = serde_json::from_value(golden["worker_new"].clone()).unwrap();
    assert!(
        matches!(classify_create_response(&worker,1,CreatePartUrls::Required,false).unwrap(),
        AliyunCreateOutcome::NewSession {part_info_list,..}
        if part_info_list[0].upload_url.as_ref().unwrap().as_str()==golden["upload_url"].as_str().unwrap())
    );
    let mut invalid = golden["native_new"].clone();
    invalid["rapid_upload"] = json!(true);
    let rapid = serde_json::from_value(invalid).unwrap();
    assert_eq!(
        classify_create_response(&rapid, 2, CreatePartUrls::Ignored, false),
        Err(AliyunError::RapidUpload)
    );
    for invalid in [json!(null), json!(""), json!(" ")] {
        let mut value = golden["native_new"].clone();
        value["upload_id"] = invalid;
        assert!(
            classify_create_response(
                &serde_json::from_value(value).unwrap(),
                2,
                CreatePartUrls::Ignored,
                false
            )
            .is_err()
        );
    }
    let request = CreateFileRequest::new("drive-1", "root-folder", "object-1", 3, 2).unwrap();
    assert_eq!(
        serde_json::to_value(&request).unwrap(),
        json!({
            "drive_id":"drive-1","parent_file_id":"root-folder","name":"object-1","type":"file","check_name_mode":"refuse",
            "size":3,"part_info_list":[{"part_number":1},{"part_number":2}]
        })
    );
}

#[test]
fn golden_split_url_and_read_error_classification() {
    let golden = golden();
    let upload = golden["upload_url"].as_str().unwrap();
    let download = golden["download_url"].as_str().unwrap();
    assert_eq!(
        AliyunUploadPartUrl::parse(upload, false).unwrap().as_str(),
        upload
    );
    assert_eq!(
        AliyunDownloadUrl::parse(download, false).unwrap().as_str(),
        download
    );
    assert!(AliyunUploadPartUrl::parse(download, false).is_err());
    assert!(AliyunDownloadUrl::parse(upload, false).is_err());
    for invalid in [
        "https://bucket.aliyuncs.com/data",
        "https://foo.alipan.com/data",
        "https://aliyundrive.net/data",
        "https://evilaliyundrive.net/data",
        "https://user@cn.aliyundrive.net/data",
        "https://cn.aliyundrive.net/data#fragment",
    ] {
        assert!(AliyunUploadPartUrl::parse(invalid, false).is_err());
        assert!(AliyunDownloadUrl::parse(invalid, false).is_err());
    }
    assert!(AliyunUploadPartUrl::parse("http://127.0.0.1:1234/part", true).is_ok());
    assert!(AliyunUploadPartUrl::parse("http://127.0.0.1:1234/part", false).is_err());
    for row in golden["read_errors"].as_array().unwrap() {
        let status = u16::try_from(row[0].as_u64().unwrap()).unwrap();
        let class =
            AliyunReadErrorClassifier::classify(status, row[1].as_str().unwrap().as_bytes());
        if row[2] == "rate_limited" {
            assert!(
                matches!(class,AliyunReadErrorClassifier::RateLimited{connection_close:true,retry_delay}
                if retry_delay.as_secs()>60 && retry_delay.as_secs()<=120)
            );
        } else {
            assert_eq!(class, AliyunReadErrorClassifier::AuthRejected);
        }
    }
    assert!(validate_aliyun_api_origin("https://openapi.alipan.com", false).is_ok());
    assert!(validate_aliyun_api_origin("https://other.alipan.com", false).is_err());
    assert!(validate_aliyun_endpoint_allowed("adrive/v1.0/openFile/delete", true).is_err());
}

#[test]
fn exact_part_geometry_and_duplicate_candidates_fail_closed() {
    let mut tracker = AliyunSequentialPartTracker::with_geometry(3, 2).unwrap();
    assert_eq!(tracker.next_range(), Some((0, 2)));
    assert!(tracker.mark_part_uploaded_bytes(2, 2).is_err());
    assert!(tracker.mark_part_uploaded_bytes(1, 1).is_err());
    tracker.mark_part_uploaded_bytes(1, 2).unwrap();
    assert_eq!(tracker.next_range(), Some((2, 1)));
    tracker.mark_part_uploaded_bytes(2, 1).unwrap();
    assert!(tracker.is_complete());
    assert!(tracker.mark_part_uploaded_bytes(2, 1).is_err());
    // Zero-length single-part object support (used by Pika's create-only Aliyun target).
    let empty_req = CreateFileRequest::new("drive-1", "root-folder", "empty-1", 0, 1).unwrap();
    assert_eq!(
        serde_json::to_value(&empty_req).unwrap(),
        json!({
            "drive_id":"drive-1","parent_file_id":"root-folder","name":"empty-1","type":"file","check_name_mode":"refuse",
            "size":0,"part_info_list":[{"part_number":1}]
        })
    );
    assert_eq!(
        CreateFileRequest::new("drive-1", "root-folder", "empty-bad", 0, 2).unwrap_err(),
        AliyunError::Part
    );
    let mut empty_tracker = AliyunSequentialPartTracker::with_geometry(0, 1024).unwrap();
    assert_eq!(empty_tracker.total_parts(), 1);
    assert_eq!(empty_tracker.next_range(), Some((0, 0)));
    empty_tracker.mark_part_uploaded_bytes(1, 0).unwrap();
    assert!(empty_tracker.is_complete());
    assert_eq!(empty_tracker.next_range(), None);
    let mut scan = ExactNameCandidate::default();
    let record: FileRecord =
        serde_json::from_value(json!({"file_id":"a","name":"same","type":"file","size":3}))
            .unwrap();
    scan.push_page("same", vec![record.clone()]).unwrap();
    assert_eq!(
        scan.push_page("same", vec![record]),
        Err(AliyunError::DuplicateName)
    );
}

#[test]
fn redact_urls_upload_ids_and_prepared_requests() {
    let golden = golden();
    let upload = AliyunUploadPartUrl::parse(golden["upload_url"].as_str().unwrap(), false).unwrap();
    let download =
        AliyunDownloadUrl::parse(golden["download_url"].as_str().unwrap(), false).unwrap();
    let response: CreateFileResponse =
        serde_json::from_value(golden["worker_new"].clone()).unwrap();
    let created = classify_create_response(&response, 1, CreatePartUrls::Required, false).unwrap();
    let request = CompleteFileRequest {
        drive: "drive",
        file: "file",
        upload: "upload-1",
    };
    for debug in [
        format!("{upload:?}"),
        format!("{download:?}"),
        format!("{response:?}"),
        format!("{created:?}"),
        format!("{request:?}"),
    ] {
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("signature=synthetic"));
        assert!(!debug.contains("upload-1"));
    }
}

#[test]
fn get_upload_url_and_revision_readback_are_exact() {
    let response:GetUploadUrlResponse=serde_json::from_value(json!({
        "file_id":"file-1","upload_id":"upload-1",
        "part_info_list":[{"part_number":2,"upload_url":"https://cn-beijing-data.aliyundrive.net/part?signature=synthetic"}]
    })).unwrap();
    validate_upload_url_binding(&response, "file-1", "upload-1").unwrap();
    assert!(validate_upload_url_binding(&response, "file-1", "other").is_err());
    assert!(upload_part_url(&response, 1, false).is_err());
    assert!(upload_part_url(&response, 2, false).is_ok());
    let meta: AliyunFileMetadata = serde_json::from_value(json!({
        "drive_id":"drive-1","file_id":"file-1","parent_file_id":"root-folder","name":"object-1",
        "revision_id":"revision-1","content_hash":"0123456789ABCDEF0123456789ABCDEF01234567",
        "size":3,"trashed":false,"status":"available"
    }))
    .unwrap();
    let before =
        validate_file_metadata(&meta, "drive-1", "file-1", "root-folder", "object-1", 3).unwrap();
    let sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert!(verify_readback_digests(&before, sha, sha, &meta.content_hash).is_ok());
    assert_eq!(
        verify_readback_digests(&before, sha, &"0".repeat(64), &meta.content_hash),
        Err(AliyunError::Sha256)
    );
    assert_eq!(
        verify_readback_digests(&before, sha, sha, &"0".repeat(40)),
        Err(AliyunError::Sha1)
    );
    let mut after = meta.clone();
    after.revision_id = "revision-2".to_owned();
    let changed =
        validate_file_metadata(&after, "drive-1", "file-1", "root-folder", "object-1", 3).unwrap();
    assert_eq!(
        validate_readback_stable(&before, &changed),
        Err(AliyunError::Drift)
    );
    after.trashed = Some(true);
    assert_eq!(
        validate_file_metadata(&after, "drive-1", "file-1", "root-folder", "object-1", 3),
        Err(AliyunError::Scope)
    );
}
