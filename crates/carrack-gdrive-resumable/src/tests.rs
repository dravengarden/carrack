// Golden fixtures captured from Pika 76499fc47fe6421d7c1b77868be22e9f44eac605 (MIT).
use super::*;
use serde_json::{Value, json};

const FILE: &str = "example-file-id";
const PARENT: &str = "example-parent-id";
const ROOT: &str = "example-root-id";
const NAME: &str = "object";
const TOTAL: u64 = DEFAULT_DRIVE_CHUNK_BYTES + 29;
const DIGEST: [u8; 32] = [0xa1; 32];

fn expected() -> ExpectedFile<'static> {
    ExpectedFile {
        id: FILE,
        parent_id: PARENT,
        name: NAME,
        size: TOTAL,
        drive_id: FieldExpectation::AbsentMeans {
            expected: "my_drive",
            absent_sentinel: "my_drive",
        },
        mime_type: FieldExpectation::Require(BINARY_MIME_TYPE),
        ..ExpectedFile::location(FILE, PARENT, NAME, TOTAL)
    }
}

fn file_value(id: &str, parent: &str, name: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "parents": [parent],
        "mimeType": BINARY_MIME_TYPE,
        "trashed": false,
        "size": TOTAL.to_string(),
        "version": "9",
        "sha256Checksum": hex::encode(DIGEST),
        "headRevisionId": "revision-1",
    })
}

fn file_metadata(value: &Value) -> DriveFileMetadata {
    parse_file_metadata(&serde_json::to_vec(value).unwrap()).unwrap()
}

fn folder_value(id: &str, parent: &str, name: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "parents": [parent],
        "mimeType": FOLDER_MIME_TYPE,
        "trashed": false,
        "version": "11",
    })
}

fn file_page(files: Vec<Value>, next: Option<&str>) -> Vec<u8> {
    let mut page = json!({"incompleteSearch": false});
    page["files"] = Value::Array(files);
    if let Some(next) = next {
        page["nextPageToken"] = next.into();
    }
    serde_json::to_vec(&page).unwrap()
}

fn exact_siblings(parent: &str, name: &str, files: Vec<Value>) -> ExactNameSiblings {
    let mut scan = ExactNameScan::new(parent, name).unwrap();
    scan.push_page(None, &file_page(files, None)).unwrap();
    scan.finish().unwrap()
}

fn header<'a>(request: &'a DriveRequest, name: &str) -> Option<&'a str> {
    request
        .headers
        .iter()
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.as_str())
}

#[test]
fn generate_ids_and_create_request_bind_exact_preallocated_file_without_bearer() {
    let generate = generate_id_request();
    assert_eq!(generate.method, "GET");
    let url = Url::parse(&generate.url).unwrap();
    assert_eq!(url.path(), "/drive/v3/files/generateIds");
    assert!(url.query_pairs().any(|(k, v)| k == "count" && v == "1"));
    assert!(url.query_pairs().any(|(k, v)| k == "space" && v == "drive"));
    assert!(generate.headers.is_empty());
    assert_eq!(generate.redirect_policy(), RedirectPolicy::Manual);
    let id = parse_generated_id(br#"{"ids":["example-file-id"],"space":"drive"}"#).unwrap();
    assert_eq!(id, FILE);
    for body in [
        br#"{"ids":[]}"#.as_slice(),
        br#"{"ids":["one","two"]}"#,
        br#"{"ids":[""]}"#,
        br#"{"ids":["../x"]}"#,
        br#"{"ids":["one"],"ids":["two"]}"#,
    ] {
        assert!(parse_generated_id(body).is_err());
    }

    let name = "exact name é \"quote\"";
    let request = create_session_request(&id, PARENT, name, TOTAL).unwrap();
    assert_eq!(request.method, "POST");
    let url = Url::parse(&request.url).unwrap();
    assert_eq!(url.path(), "/upload/drive/v3/files");
    assert!(
        url.query_pairs()
            .any(|(k, v)| k == "uploadType" && v == "resumable")
    );
    assert!(
        url.query_pairs()
            .any(|(k, v)| k == "fields" && v == FILE_FIELDS)
    );
    let body: Value = serde_json::from_str(request.body.as_deref().unwrap()).unwrap();
    assert_eq!(
        body,
        json!({
            "id": FILE,
            "name": name,
            "parents": [PARENT],
            "mimeType": "application/octet-stream",
        })
    );
    assert_eq!(
        header(&request, "x-upload-content-type"),
        Some(BINARY_MIME_TYPE)
    );
    assert_eq!(
        header(&request, "x-upload-content-length"),
        Some(TOTAL.to_string().as_str())
    );
    assert!(header(&request, "authorization").is_none());
    assert_eq!(request.redirect_policy(), RedirectPolicy::Manual);
    for id in ["", "../id", "a/b", "id?x=y", "id\n", PARENT] {
        assert!(create_session_request(id, PARENT, name, 1).is_err());
    }
    assert!(create_session_request(FILE, PARENT, "", 1).is_err());
    assert!(create_session_request(FILE, PARENT, name, 0).is_err());
}

#[test]
fn upload_session_uri_has_exact_allowed_origin_path_and_opaque_id() {
    const URI: &str = "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&upload_id=opaque%2B%2Fid";
    let session = validate_upload_uri(URI).unwrap();
    assert_eq!(session.as_str(), URI); // never re-encode the capability
    assert!(!format!("{session:?}").contains("opaque"));
    assert!(validate_upload_uri(
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=opaque&upload_protocol=resumable&fields=id%2Cname",
    ).is_ok());
    let with_crd = validate_upload_uri(
        "https://www.googleapis.com/upload/drive/v3/files?uploadType=resumable&fields=id%2Cname%2Cparents&upload_id=opaque-id&session_crd=opaque-crd-token",
    )
    .unwrap();
    assert!(!format!("{with_crd:?}").contains("opaque-crd-token"));

    for uri in [
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=x&session_crd=",
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=x&session_crd=a&session_crd=b",
        "https://www.googleapis.com/upload/drive/v3/files?session_crd=opaque-only",
        "http://www.googleapis.com/upload/drive/v3/files?upload_id=x",
        "https://www.googleapis.com.evil.example/upload/drive/v3/files?upload_id=x",
        "https://oauth2.googleapis.com/upload/drive/v3/files?upload_id=x",
        "https://user@www.googleapis.com/upload/drive/v3/files?upload_id=x",
        "https://www.googleapis.com:444/upload/drive/v3/files?upload_id=x",
        "https://www.googleapis.com/upload/drive/v3/files/existing?upload_id=x",
        "https://www.googleapis.com/drive/v3/files?upload_id=x",
        "https://www.googleapis.com/upload/drive/v3/../v3/files?upload_id=x",
        "https://www.googleapis.com/upload/drive/v3/files",
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=",
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=x#fragment",
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=x&upload_id=y",
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=x&upload%5fid=y",
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=x&access_token=synthetic",
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=x&uploadType=media",
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=x%0D%0A",
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=x%",
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=x%20",
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=x\\",
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=x\n",
    ] {
        assert!(validate_upload_uri(uri).is_err(), "{uri:?}");
    }
}

#[test]
fn chunk_planner_uses_aligned_64_mib_ranges_and_exact_final_remainder() {
    let first = plan_chunk(TOTAL, 0).unwrap().unwrap();
    assert_eq!(first.offset(), 0);
    assert_eq!(first.length(), DEFAULT_DRIVE_CHUNK_BYTES);
    assert_eq!(first.end_exclusive(), DEFAULT_DRIVE_CHUNK_BYTES);
    assert_eq!(first.length() % DRIVE_CHUNK_ALIGNMENT, 0);
    assert_eq!(first.content_range(), "bytes 0-67108863/67108893");
    let final_chunk = plan_chunk(TOTAL, first.end_exclusive()).unwrap().unwrap();
    assert_eq!(final_chunk.offset(), DEFAULT_DRIVE_CHUNK_BYTES);
    assert_eq!(final_chunk.length(), 29);
    assert_eq!(final_chunk.end_exclusive(), TOTAL);
    assert_eq!(
        final_chunk.content_range(),
        "bytes 67108864-67108892/67108893"
    );
    assert!(plan_chunk(TOTAL, TOTAL).unwrap().is_none());

    let short = plan_chunk(3, 0).unwrap().unwrap();
    assert_eq!(short.content_range(), "bytes 0-2/3");
    let smaller = plan_chunk_with_size(TOTAL, DRIVE_CHUNK_ALIGNMENT, DRIVE_CHUNK_ALIGNMENT)
        .unwrap()
        .unwrap();
    assert_eq!(smaller.length(), DRIVE_CHUNK_ALIGNMENT);
    for (total, offset, chunk) in [
        (0, 0, DEFAULT_DRIVE_CHUNK_BYTES),
        (TOTAL, 1, DEFAULT_DRIVE_CHUNK_BYTES),
        (TOTAL, TOTAL + 1, DEFAULT_DRIVE_CHUNK_BYTES),
        (TOTAL, 0, 0),
        (TOTAL, 0, DRIVE_CHUNK_ALIGNMENT - 1),
        (TOTAL, 0, DRIVE_CHUNK_ALIGNMENT + 1),
        (TOTAL, 0, DEFAULT_DRIVE_CHUNK_BYTES + DRIVE_CHUNK_ALIGNMENT),
    ] {
        assert!(plan_chunk_with_size(total, offset, chunk).is_err());
    }
    // Arithmetic remains bounded even at the representable integer limit.
    let last = plan_chunk(u64::MAX, u64::MAX - (DRIVE_CHUNK_ALIGNMENT - 1))
        .unwrap()
        .unwrap();
    assert_eq!(last.length(), DRIVE_CHUNK_ALIGNMENT - 1);
    assert_eq!(last.end_exclusive(), u64::MAX);
}

#[test]
fn transfer_and_status_query_requests_are_token_free_manual_puts() {
    let session =
        validate_upload_uri("https://www.googleapis.com/upload/drive/v3/files?upload_id=synthetic")
            .unwrap();
    let chunk = plan_chunk(TOTAL, DEFAULT_DRIVE_CHUNK_BYTES)
        .unwrap()
        .unwrap();
    let request = session.chunk_request(chunk);
    assert_eq!(request.method, "PUT");
    assert_eq!(request.url, session.as_str());
    assert_eq!(request.redirect_policy(), RedirectPolicy::Manual);
    assert_eq!(request.body, None);
    assert_eq!(header(&request, "content-length"), Some("29"));
    assert_eq!(header(&request, "content-type"), Some(BINARY_MIME_TYPE));
    assert_eq!(
        header(&request, "content-range"),
        Some(chunk.content_range().as_str())
    );
    assert!(header(&request, "authorization").is_none());
    assert!(!format!("{request:?}").contains("upload_id"));

    let query = session.status_query_request(TOTAL).unwrap();
    assert_eq!(query.method, "PUT");
    assert_eq!(query.url, session.as_str());
    assert_eq!(query.body, None);
    assert_eq!(header(&query, "content-length"), Some("0"));
    assert_eq!(header(&query, "content-range"), Some("bytes */67108893"));
    assert_eq!(query.redirect_policy(), RedirectPolicy::Manual);
    assert!(header(&query, "authorization").is_none());
    assert!(session.status_query_request(0).is_err());
}

#[test]
fn parse_308_range_strictly_and_reconcile_only_confirmed_bytes() {
    assert_eq!(parse_308_range(None).unwrap(), 0);
    assert_eq!(parse_308_range(Some("bytes=0-0")).unwrap(), 1);
    assert_eq!(
        parse_308_range(Some(" bytes=0-262143\t")).unwrap(),
        DRIVE_CHUNK_ALIGNMENT
    );
    for malformed in [
        "",
        "bytes 0-1",
        "bytes=1-2",
        "bytes=00-2",
        "bytes=0-",
        "bytes=0--1",
        "bytes=0-+1",
        "bytes=0-1,5-6",
        "bytes=0-1/5",
        "bytes=0-18446744073709551615",
        "bytes=0-18446744073709551616",
    ] {
        assert_eq!(parse_308_range(Some(malformed)), Err(DriveError::AckRange));
    }
    let next =
        reconcile_308_offset(Some("bytes=0-262143"), 0, DEFAULT_DRIVE_CHUNK_BYTES, TOTAL).unwrap();
    assert_eq!(next, DRIVE_CHUNK_ALIGNMENT);
    assert_eq!(plan_chunk(TOTAL, next).unwrap().unwrap().offset(), next);
    assert_eq!(
        reconcile_308_offset(None, 0, DEFAULT_DRIVE_CHUNK_BYTES, TOTAL).unwrap(),
        0
    );
    assert_eq!(
        reconcile_308_offset(
            Some("bytes=0-262143"),
            next,
            DEFAULT_DRIVE_CHUNK_BYTES,
            TOTAL
        )
        .unwrap(),
        next // unchanged, caller accounts for no progress
    );
    assert_eq!(
        reconcile_308_offset(
            Some("bytes=0-67108892"),
            DEFAULT_DRIVE_CHUNK_BYTES,
            TOTAL,
            TOTAL
        )
        .unwrap(),
        TOTAL
    );
    for (range, confirmed, attempted, total) in [
        (None, next, DEFAULT_DRIVE_CHUNK_BYTES, TOTAL),
        (Some("bytes=0-262142"), 0, DEFAULT_DRIVE_CHUNK_BYTES, TOTAL),
        (
            Some("bytes=0-67108864"),
            0,
            DEFAULT_DRIVE_CHUNK_BYTES,
            TOTAL,
        ),
        (
            Some("bytes=0-67108892"),
            0,
            DEFAULT_DRIVE_CHUNK_BYTES,
            TOTAL,
        ),
        (Some("bytes=0-67108893"), 0, TOTAL, TOTAL),
        (
            Some("bytes=0-262143"),
            next + 1,
            DEFAULT_DRIVE_CHUNK_BYTES,
            TOTAL,
        ),
        (None, 0, TOTAL + 1, TOTAL),
        (None, DEFAULT_DRIVE_CHUNK_BYTES, 0, TOTAL),
    ] {
        assert_eq!(
            reconcile_308_offset(range, confirmed, attempted, total),
            Err(DriveError::AckOffset)
        );
    }
}

#[test]
fn direct_and_status_query_responses_reject_premature_final_success() {
    let meta = serde_json::to_vec(&file_value(FILE, PARENT, NAME)).unwrap();
    let expected = expected();
    let attempted = DEFAULT_DRIVE_CHUNK_BYTES;
    assert_eq!(
        parse_resumable_response(308, Some("bytes=0-262143"), b"", expected, 0, attempted).unwrap(),
        ResumableStatus::Incomplete {
            confirmed_offset: DRIVE_CHUNK_ALIGNMENT
        }
    );
    assert_eq!(
        parse_resumable_response(200, None, &meta, expected, 0, attempted),
        Err(DriveError::PrematureCompletion)
    );
    // Acknowledging the final byte is not terminal; status polling is required.
    assert_eq!(
        parse_resumable_response(
            308,
            Some("bytes=0-67108892"),
            b"",
            expected,
            attempted,
            TOTAL
        )
        .unwrap(),
        ResumableStatus::Incomplete {
            confirmed_offset: TOTAL
        }
    );
    let complete = parse_resumable_response(200, None, &meta, expected, TOTAL, TOTAL).unwrap();
    let ResumableStatus::Complete(created) = complete else {
        panic!("expected final metadata");
    };
    assert_eq!(created.metadata.id, FILE);
    assert_eq!(created.metadata.size, Some(TOTAL));
    assert_eq!(created.metadata.version, Some(9));

    for (field, value) in [
        ("id", json!("other-file")),
        ("name", json!("renamed")),
        ("parents", json!(["other-parent"])),
        ("size", json!((TOTAL - 1).to_string())),
        ("trashed", json!(true)),
        ("mimeType", json!(FOLDER_MIME_TYPE)),
    ] {
        let mut wrong = file_value(FILE, PARENT, NAME);
        wrong[field] = value;
        assert!(
            parse_resumable_response(
                201,
                None,
                &serde_json::to_vec(&wrong).unwrap(),
                expected,
                attempted,
                TOTAL
            )
            .is_err(),
            "{field}"
        );
    }
    for code in [404, 410] {
        assert_eq!(
            parse_resumable_response(code, None, b"", expected, 0, attempted).unwrap(),
            ResumableStatus::SessionExpired
        );
    }
    for code in [408, 429, 500, 503] {
        assert_eq!(
            parse_resumable_response(code, None, b"", expected, 0, attempted).unwrap(),
            ResumableStatus::Retryable { status: code }
        );
    }
    for code in [301, 302, 307, 401, 403, 202, 204] {
        assert_eq!(
            parse_resumable_response(code, None, b"", expected, 0, attempted),
            Err(DriveError::HttpStatus(code))
        );
    }
    assert!(parse_resumable_response(200, None, b"{}", expected, 0, TOTAL).is_err());
    assert_eq!(
        parse_resumable_response(
            200,
            None,
            &vec![b'x'; MAX_METADATA_BYTES + 1],
            expected,
            0,
            TOTAL
        ),
        Err(DriveError::ResponseTooLarge)
    );
}

#[test]
fn metadata_parse_preserves_lossless_version_size_and_validates_projected_fields() {
    let mut value = file_value(FILE, PARENT, NAME);
    value["size"] = json!("9007199254740993");
    value["version"] = json!("9007199254740995");
    value["sha256Checksum"] = json!(hex::encode_upper(DIGEST));
    let meta = file_metadata(&value);
    assert_eq!(meta.size, Some(9_007_199_254_740_993));
    assert_eq!(meta.version, Some(9_007_199_254_740_995));
    assert_eq!(meta.sha256_checksum, Some(DIGEST));
    assert_eq!(meta.parents, [PARENT]);
    assert_eq!(meta.head_revision_id.as_deref(), Some("revision-1"));

    for (field, invalid) in [
        ("size", json!(-1)),
        ("size", json!("-1")),
        ("size", json!("+1")),
        ("size", json!("18446744073709551616")),
        ("version", json!("")),
        ("version", json!("0")),
        ("version", json!("1.2")),
        ("sha256Checksum", json!("abc")),
        ("sha256Checksum", json!("z".repeat(64))),
        ("headRevisionId", json!("")),
        ("name", json!("")),
        ("mimeType", json!("not-a-media-type")),
        ("mimeType", json!("application/octet-stream;foo=bar")),
        ("parents", json!([FILE])),
        ("parents", json!([PARENT, "other"])),
        ("trashed", json!("false")),
    ] {
        let mut bad = value.clone();
        bad[field] = invalid;
        assert!(
            parse_file_metadata(&serde_json::to_vec(&bad).unwrap()).is_err(),
            "{field}"
        );
    }
    for field in ["id", "mimeType", "name", "trashed"] {
        let mut bad = value.clone();
        bad.as_object_mut().unwrap().remove(field);
        assert!(parse_file_metadata(&serde_json::to_vec(&bad).unwrap()).is_err());
    }
    let mut no_parent = value.clone();
    no_parent.as_object_mut().unwrap().remove("parents");
    let no_parent = file_metadata(&no_parent);
    assert!(validate_file_identity(&no_parent, expected()).is_err());

    let meta = file_metadata(&file_value(FILE, PARENT, NAME));
    assert!(validate_file_identity(&meta, expected()).is_ok());
    for mime in [
        FOLDER_MIME_TYPE,
        "APPLICATION/VND.GOOGLE-APPS.FOLDER",
        "application/vnd.google-apps.shortcut",
        "application/vnd.google-apps.document",
    ] {
        let mut wrong = meta.clone();
        wrong.mime_type = mime.into();
        assert!(validate_file_identity(&wrong, expected()).is_err());
    }
    let request = metadata_request(FILE).unwrap();
    assert_eq!(request.method, "GET");
    assert!(
        request
            .url
            .starts_with("https://www.googleapis.com/drive/v3/files/example-file-id?")
    );
    assert_eq!(request.redirect_policy(), RedirectPolicy::Manual);
    assert!(metadata_request("../file").is_err());
}

#[test]
fn stable_readback_is_separate_from_creation_time_and_rejects_intra_read_drift() {
    let value = file_value(FILE, PARENT, NAME);
    let ResumableStatus::Complete(created) = parse_resumable_response(
        201,
        None,
        &serde_json::to_vec(&value).unwrap(),
        expected(),
        0,
        TOTAL,
    )
    .unwrap() else {
        panic!("expected creation metadata")
    };
    assert_eq!(created.metadata.version, Some(9));
    let mut pre_propagation = value.clone();
    pre_propagation.as_object_mut().unwrap().remove("version");
    pre_propagation
        .as_object_mut()
        .unwrap()
        .remove("sha256Checksum");
    assert!(matches!(
        parse_resumable_response(
            201,
            None,
            &serde_json::to_vec(&pre_propagation).unwrap(),
            expected(),
            0,
            TOTAL
        ),
        Ok(ResumableStatus::Complete(_))
    ));
    let pre_propagation = file_metadata(&pre_propagation);
    assert_eq!(
        validate_stable_readback(expected(), &pre_propagation, &pre_propagation, &DIGEST),
        Err(DriveError::Version)
    );
    // Drive advances its file version after the create response. The
    // independent full-readback window starts with the new stable metadata.
    let mut stable_value = value.clone();
    stable_value["version"] = json!("10");
    let pre_read = file_metadata(&stable_value);
    let post_read = pre_read.clone();
    let stable = validate_stable_readback(expected(), &pre_read, &post_read, &DIGEST).unwrap();
    assert_eq!(stable.version(), Some(10));
    assert_eq!(stable.metadata().sha256_checksum, Some(DIGEST));
    assert_ne!(stable.version(), created.metadata.version);

    for (field, change) in [
        ("version", json!("11")),
        ("sha256Checksum", json!(hex::encode([0xb2; 32]))),
        ("sha256Checksum", Value::Null),
        ("headRevisionId", json!("revision-2")),
        ("driveId", json!("other-drive")),
        ("mimeType", json!("application/zip")),
        ("name", json!("renamed")),
        ("parents", json!(["moved-parent"])),
        ("size", json!((TOTAL + 1).to_string())),
        ("trashed", json!(true)),
    ] {
        let mut changed = stable_value.clone();
        changed[field] = change;
        assert!(
            validate_stable_readback(expected(), &pre_read, &file_metadata(&changed), &DIGEST)
                .is_err(),
            "{field}"
        );
    }
    assert_eq!(
        validate_stable_readback(expected(), &pre_read, &post_read, &[0; 32]),
        Err(DriveError::Checksum)
    );

    // The checksum is optional for legacy objects, but a bare ID/revision
    // without a monotonic version is insufficient.
    let mut version_only = pre_read.clone();
    version_only.sha256_checksum = None;
    assert!(validate_stable_readback(expected(), &version_only, &version_only, &DIGEST).is_ok());
    version_only.version = None;
    assert_eq!(
        validate_stable_readback(expected(), &version_only, &version_only, &DIGEST),
        Err(DriveError::Version)
    );
    let mut checksum_only = pre_read.clone();
    checksum_only.version = None;
    assert!(validate_stable_readback(expected(), &checksum_only, &checksum_only, &DIGEST).is_ok());
}

#[test]
fn listing_preserves_every_physical_sibling_and_rejects_incomplete_search() {
    let page = parse_file_list_page(&file_page(
        vec![
            file_value("one", PARENT, NAME),
            file_value("two", PARENT, NAME),
        ],
        Some("cursor+/="),
    ))
    .unwrap();
    assert_eq!(page.files.len(), 2);
    assert_eq!(page.files[0].id, "one");
    assert_eq!(page.files[1].id, "two");
    assert_eq!(page.next_page_token.as_deref(), Some("cursor+/="));
    assert_eq!(
        parse_file_list_page(br#"{"files":[],"incompleteSearch":true}"#),
        Err(DriveError::IncompleteSearch)
    );
    for malformed in [
        br#"{"files":[]}"#.as_slice(),
        br#"{"incompleteSearch":false}"#,
        br#"{"files":[],"incompleteSearch":false,"nextPageToken":""}"#,
        br#"{"files":[],"incompleteSearch":false,"nextPageToken":" "}"#,
    ] {
        assert!(parse_file_list_page(malformed).is_err());
    }
    assert_eq!(
        parse_file_list_page(&file_page(
            vec![
                file_value("one", PARENT, NAME),
                file_value("one", PARENT, NAME)
            ],
            None
        )),
        Err(DriveError::DuplicateFile)
    );
    let request = parent_list_request(PARENT, 32, Some("cursor+/=")).unwrap();
    let url = Url::parse(&request.url).unwrap();
    assert!(
        url.query_pairs()
            .any(|(k, v)| k == "q" && v == "'example-parent-id' in parents and trashed = false")
    );
    assert!(
        url.query_pairs()
            .any(|(k, v)| k == "pageToken" && v == "cursor+/=")
    );
    assert!(parent_list_request(PARENT, 0, None).is_err());
}

#[test]
fn exact_name_scan_requires_all_pages_and_enforces_cumulative_32_sibling_cap() {
    assert!(ExactNameScan::new(PARENT, NAME).unwrap().finish().is_err());
    let mut scan = ExactNameScan::new(PARENT, NAME).unwrap();
    let first: Vec<_> = (0..16)
        .map(|i| file_value(&format!("file-{i}"), PARENT, NAME))
        .collect();
    scan.push_page(None, &file_page(first, Some("next")))
        .unwrap();
    assert!(!scan.is_complete());
    assert!(scan.push_page(None, &file_page(vec![], None)).is_err());
    // Wrong parent/name, repeated IDs and repeated cursors never advance the scan.
    for bad in [
        file_page(vec![file_value("new", "wrong", NAME)], None),
        file_page(vec![file_value("new", PARENT, "wrong")], None),
        file_page(vec![file_value("file-0", PARENT, NAME)], None),
        file_page(vec![], Some("next")),
    ] {
        assert!(scan.push_page(Some("next"), &bad).is_err());
        assert_eq!(scan.next_page_token(), Some("next"));
    }
    let oversized: Vec<_> = (16..33)
        .map(|i| file_value(&format!("file-{i}"), PARENT, NAME))
        .collect();
    assert_eq!(
        scan.push_page(Some("next"), &file_page(oversized, None)),
        Err(DriveError::SiblingLimit)
    );
    let remaining: Vec<_> = (16..32)
        .map(|i| file_value(&format!("file-{i}"), PARENT, NAME))
        .collect();
    scan.push_page(Some("next"), &file_page(remaining, None))
        .unwrap();
    assert!(scan.is_complete());
    assert!(scan.next_request().is_err());
    assert!(scan.push_page(None, &file_page(vec![], None)).is_err());
    assert_eq!(scan.finish().unwrap().files().len(), MAX_SIBLINGS);

    let mut scan = ExactNameScan::new(PARENT, NAME).unwrap();
    let mut cursor: Option<String> = None;
    for i in 0..MAX_SIBLING_PAGES {
        let next = format!("page-{i}");
        let result = scan.push_page(cursor.as_deref(), &file_page(vec![], Some(&next)));
        if i == MAX_SIBLING_PAGES - 1 {
            assert_eq!(result, Err(DriveError::Pagination));
        } else {
            result.unwrap();
            cursor = Some(next);
        }
    }
    assert!(scan.finish().is_err());
}

#[test]
fn exact_lookup_escapes_names_and_followup_cursor_before_fetch() {
    let name = "example'\\name";
    let mut scan = ExactNameScan::new(PARENT, name).unwrap();
    let url = Url::parse(&scan.next_request().unwrap().url).unwrap();
    let query = url.query_pairs().find(|(k, _)| k == "q").unwrap().1;
    assert_eq!(
        query,
        "'example-parent-id' in parents and name = 'example\\'\\\\name' and trashed = false"
    );
    scan.push_page(None, &file_page(vec![], Some("cursor")))
        .unwrap();
    let url = Url::parse(&scan.next_request().unwrap().url).unwrap();
    assert!(
        url.query_pairs()
            .any(|(k, v)| k == "pageToken" && v == "cursor")
    );
    scan.push_page(
        Some("cursor"),
        &file_page(vec![file_value(FILE, PARENT, name)], None),
    )
    .unwrap();
    assert_eq!(scan.finish().unwrap().files()[0].name, name);
}

#[test]
fn rooted_folder_chain_requires_fresh_complete_uniquely_named_edges() {
    let root = file_metadata(&folder_value(ROOT, "external-parent", "root"));
    let observed = [
        exact_siblings(
            ROOT,
            "first",
            vec![folder_value("folder-one", ROOT, "first")],
        ),
        exact_siblings(
            "folder-one",
            "second",
            vec![folder_value(PARENT, "folder-one", "second")],
        ),
    ];
    let edges = [
        FolderEdge {
            name: "first",
            folder_id: "folder-one",
        },
        FolderEdge {
            name: "second",
            folder_id: PARENT,
        },
    ];
    assert_eq!(
        verify_rooted_folder_chain(ROOT, &root, &edges, &observed).unwrap(),
        PARENT
    );
    assert_eq!(
        verify_rooted_folder_chain(ROOT, &root, &[], &[]).unwrap(),
        ROOT
    );
    assert!(verify_rooted_folder_chain("other-root", &root, &edges, &observed).is_err());
    assert!(verify_rooted_folder_chain(ROOT, &root, &edges, &observed[..1]).is_err());
    let mut trashed_root = root.clone();
    trashed_root.trashed = true;
    assert!(verify_rooted_folder_chain(ROOT, &trashed_root, &edges, &observed).is_err());
    for (parent, name, files) in [
        (ROOT, "first", vec![]), // missing
        (
            ROOT,
            "first",
            vec![folder_value("replacement-folder", ROOT, "first")],
        ),
        (
            ROOT,
            "first",
            vec![
                folder_value("folder-one", ROOT, "first"),
                folder_value("duplicate", ROOT, "first"),
            ],
        ),
        (ROOT, "first", vec![file_value("folder-one", ROOT, "first")]),
        (
            "wrong-root",
            "first",
            vec![folder_value("folder-one", "wrong-root", "first")],
        ),
        (
            ROOT,
            "renamed",
            vec![folder_value("folder-one", ROOT, "renamed")],
        ),
    ] {
        let changed = [exact_siblings(parent, name, files), observed[1].clone()];
        assert!(verify_rooted_folder_chain(ROOT, &root, &edges, &changed).is_err());
    }
}

#[test]
fn rooted_chain_rejects_cross_drive_drift_and_cycles() {
    let root = file_metadata(&folder_value(ROOT, "external-parent", "root"));
    let observed = [
        exact_siblings(
            ROOT,
            "first",
            vec![folder_value("folder-one", ROOT, "first")],
        ),
        exact_siblings(
            "folder-one",
            "second",
            vec![folder_value(PARENT, "folder-one", "second")],
        ),
    ];
    let edges = [
        FolderEdge {
            name: "first",
            folder_id: "folder-one",
        },
        FolderEdge {
            name: "second",
            folder_id: PARENT,
        },
    ];
    let mut moved_drive = folder_value("folder-one", ROOT, "first");
    moved_drive["driveId"] = json!("other-drive");
    assert!(
        verify_rooted_folder_chain(
            ROOT,
            &root,
            &edges,
            &[
                exact_siblings(ROOT, "first", vec![moved_drive]),
                observed[1].clone(),
            ]
        )
        .is_err()
    );

    let cycle = [
        FolderEdge {
            name: "first",
            folder_id: "folder-one",
        },
        FolderEdge {
            name: "second",
            folder_id: ROOT,
        },
    ];
    assert!(
        verify_rooted_folder_chain(
            ROOT,
            &root,
            &cycle,
            &[
                observed[0].clone(),
                exact_siblings(
                    "folder-one",
                    "second",
                    vec![folder_value(ROOT, "folder-one", "second")]
                ),
            ]
        )
        .is_err()
    );
}

#[test]
fn root_alias_query_accepts_opaque_root_parent_only_in_my_drive() {
    let mut scan = ExactNameScan::new("root", "first").unwrap();
    let req = scan.next_request().unwrap();
    assert!(
        Url::parse(&req.url)
            .unwrap()
            .query_pairs()
            .any(|(k, v)| k == "q"
                && v == "'root' in parents and name = 'first' and trashed = false")
    );
    let first = folder_value("folder-one", ROOT, "first");
    scan.push_page(None, &file_page(vec![first.clone()], Some("next")))
        .unwrap();
    let mut shared = folder_value("folder-two", ROOT, "first");
    shared["driveId"] = json!("shared-drive");
    let mut parentless = folder_value("folder-two", ROOT, "first");
    parentless["parents"] = json!([]);
    for bad in [
        shared,
        parentless,
        folder_value("folder-two", "other-root", "first"),
        folder_value("folder-two", ROOT, "renamed"),
    ] {
        assert!(
            scan.push_page(Some("next"), &file_page(vec![bad], None))
                .is_err()
        );
    }
    scan.push_page(Some("next"), &file_page(vec![], None))
        .unwrap();
    assert_eq!(
        scan.finish().unwrap().unique_folder().unwrap().unwrap().id,
        "folder-one"
    );
    // A concrete-ID query never treats an opaque different parent as an alias.
    let mut concrete = ExactNameScan::new("other-root", "first").unwrap();
    assert!(
        concrete
            .push_page(None, &file_page(vec![first], None))
            .is_err()
    );
}

#[test]
fn alias_root_preserves_descendant_parent_drive_and_cycle_checks() {
    let mut root_value = folder_value(ROOT, "unused-parent", "My Drive");
    root_value["parents"] = json!([]);
    let root = file_metadata(&root_value);
    assert!(validate_root_folder("root", &root).is_ok());
    assert!(validate_root_folder("other-root", &root).is_err());
    let mut shared = root.clone();
    shared.drive_id = Some("shared-drive".into());
    assert!(validate_root_folder("root", &shared).is_err());

    let first = exact_siblings(
        "root",
        "first",
        vec![folder_value("folder-one", ROOT, "first")],
    );
    let edges = [
        FolderEdge {
            name: "first",
            folder_id: "folder-one",
        },
        FolderEdge {
            name: "second",
            folder_id: PARENT,
        },
    ];
    let second = exact_siblings(
        "folder-one",
        "second",
        vec![folder_value(PARENT, "folder-one", "second")],
    );
    assert_eq!(
        verify_rooted_folder_chain("root", &root, &edges, &[first.clone(), second]).unwrap(),
        PARENT
    );
    let mut wrong_drive = folder_value(PARENT, "folder-one", "second");
    wrong_drive["driveId"] = json!("shared-drive");
    assert!(
        verify_rooted_folder_chain(
            "root",
            &root,
            &edges,
            &[
                first.clone(),
                exact_siblings("folder-one", "second", vec![wrong_drive])
            ]
        )
        .is_err()
    );
    let mut wrong_parent = ExactNameScan::new("folder-one", "second").unwrap();
    assert!(
        wrong_parent
            .push_page(
                None,
                &file_page(vec![folder_value(PARENT, ROOT, "second")], None)
            )
            .is_err()
    );
    let cycle = [
        edges[0],
        FolderEdge {
            name: "second",
            folder_id: ROOT,
        },
    ];
    assert!(
        verify_rooted_folder_chain(
            "root",
            &root,
            &cycle,
            &[
                first,
                exact_siblings(
                    "folder-one",
                    "second",
                    vec![folder_value(ROOT, "folder-one", "second")]
                )
            ]
        )
        .is_err()
    );
}

#[test]
fn golden_carrack_revision_projection_and_session_allowlist() {
    let golden: Value = serde_json::from_str(include_str!("../tests/golden.json")).unwrap();
    for row in golden["sessions"].as_array().unwrap() {
        let uri = row[0].as_str().unwrap();
        let accepted = row[1].as_bool().unwrap();
        let parsed = validate_upload_uri_with_loopback(uri, true);
        assert_eq!(parsed.is_ok(), accepted);
        if let Ok(parsed) = parsed {
            assert_eq!(parsed.as_str(), uri);
        }
        if uri.starts_with("http:") {
            assert!(validate_upload_uri(uri).is_err());
        }
    }
    let expected_sha = decode_sha256(golden["expected_sha256"].as_str().unwrap()).unwrap();
    for (shape, drive, decision) in [
        (
            "my_drive",
            "my_drive",
            DriveVerificationDecision::LookupPlusEnvelopeRangeVerify,
        ),
        (
            "shared_drive",
            "drive-shared-01",
            DriveVerificationDecision::LookupPlusEnvelopeRangeVerify,
        ),
        (
            "scrub_no_checksum",
            "my_drive",
            DriveVerificationDecision::RequireFullByobReadback,
        ),
    ] {
        let meta: ProjectedFileMetadata = serde_json::from_value(golden[shape].clone()).unwrap();
        let expected = ExpectedFile {
            drive_id: FieldExpectation::AbsentMeans {
                expected: drive,
                absent_sentinel: "my_drive",
            },
            sha256_checksum: FieldExpectation::Optional {
                expected: expected_sha,
            },
            head_revision_id: FieldExpectation::Require(meta.head_revision_id.as_deref().unwrap()),
            ..ExpectedFile::location(&meta.id, &meta.parents[0], &meta.name, 72)
        };
        assert_eq!(
            expected.projected_verification_decision(&meta, true),
            decision
        );
        assert_eq!(
            expected.projected_verification_decision(&meta, false),
            DriveVerificationDecision::RequireFullByobReadback
        );
        let mut wrong = meta.clone();
        wrong.drive_id = Some("other-drive".into());
        assert_eq!(
            expected.projected_verification_decision(&wrong, true),
            DriveVerificationDecision::RejectMismatch
        );
        wrong = meta.clone();
        wrong.sha256_checksum = Some("bad".into());
        assert_eq!(
            expected.projected_verification_decision(&wrong, true),
            DriveVerificationDecision::RejectMismatch
        );
    }
    let create = create_session_request_with_projection(
        "file-1",
        "folder-1",
        "object",
        72,
        FileProjection::RevisionPinned,
    )
    .unwrap();
    assert_eq!(
        create.api_path(),
        Some(
            "upload/drive/v3/files?uploadType=resumable&supportsAllDrives=true&keepRevisionForever=true&fields=id,name,parents,size,sha256Checksum,headRevisionId,driveId,trashed"
        )
    );
    assert_eq!(
        create.body.as_deref(),
        Some(r#"{"id":"file-1","name":"object","parents":["folder-1"]}"#)
    );
    assert_eq!(
        generate_id_request_with_projection(FileProjection::RevisionPinned).api_path(),
        Some("drive/v3/files/generateIds?count=1&space=drive")
    );
    assert!(validate_google_drive_operation_allowed("DELETE", "drive/v3/files/file-1").is_err());
    assert!(validate_google_drive_operation_allowed("PATCH", "drive/v3/files/file-1").is_err());
    assert!(validate_google_drive_operation_allowed("GET", "drive/v3/filesXYZ").is_err());
}

#[test]
fn redact_session_uri_and_prepared_request() {
    let uri = validate_upload_uri(
        "https://www.googleapis.com/upload/drive/v3/files?upload_id=secret-session-opaque",
    )
    .unwrap();
    let request = uri.status_query_request(1).unwrap();
    let media=DriveDownloadUrl::parse("https://www.googleapis.com/drive/v3/files/file-1?alt=media&capability=secret-session-opaque",false).unwrap();
    assert!(validate_upload_uri(media.as_str()).is_err());
    assert!(DriveDownloadUrl::parse(uri.as_str(), false).is_err());
    for debug in [
        format!("{uri:?}"),
        format!("{request:?}"),
        format!("{media:?}"),
    ] {
        assert!(debug.contains("REDACTED"));
        assert!(!debug.contains("secret-session-opaque"));
        assert!(!debug.contains("upload_id"));
    }
}
