// Golden fixtures captured from Pika 76499fc47fe6421d7c1b77868be22e9f44eac605 (MIT).
use super::*;

const KEY: &str = "object";
const BUCKET: &str = "example-bucket";
const UPLOAD_ID: &str = "upload+/=id";
const MD5: &str = "AAAAAAAAAAAAAAAAAAAAAA==";

fn signer() -> R2Signer<'static> {
    R2Signer::new(
        "https://abcdef.r2.cloudflarestorage.com",
        BUCKET,
        "EXAMPLE",
        "synthetic-secret",
    )
    .unwrap()
}

fn time() -> PresignTime {
    PresignTime::new(1_700_000_000, 600).unwrap()
}

fn session() -> IncompleteMultipartUpload {
    IncompleteMultipartUpload::new(BUCKET, KEY, UPLOAD_ID).unwrap()
}

fn header<'a>(request: &'a PresignedS3Request, name: &str) -> Option<&'a str> {
    request
        .required_headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn signed_headers(request: &PresignedS3Request) -> String {
    Url::parse(&request.url)
        .unwrap()
        .query_pairs()
        .find(|(k, _)| k == "X-Amz-SignedHeaders")
        .unwrap()
        .1
        .into_owned()
}

#[test]
fn aws_official_presign_reference_vector() {
    // The published AWS example uses intentionally fake example credentials.
    // https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html
    let (date, amz_date) = amz_timestamps(1_369_353_600).unwrap();
    assert_eq!(date, "20130524");
    let canonical = canonical_request(
        "GET",
        "/test.txt",
        &[],
        &[("host", "examplebucket.s3.amazonaws.com".to_owned())],
        "AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request",
        &amz_date,
        86_400, // private algorithm fixture only; public R2 TTL is <= 600
    );
    assert_eq!(
        canonical.request,
        concat!(
            "GET\n/test.txt\n",
            "X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request",
            "&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host\n",
            "host:examplebucket.s3.amazonaws.com\n\nhost\nUNSIGNED-PAYLOAD"
        )
    );
    assert_eq!(
        sigv4_signature(
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            &date,
            &amz_date,
            "us-east-1",
            &canonical.request
        ),
        "aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
    );
}

#[test]
fn r2_put_matches_independent_canonical_and_signature_fixture() {
    // Cross-checked with Python stdlib urllib.parse.quote, hashlib and hmac.
    let digest =
        crate::decode_sha256("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
            .unwrap();
    let request = signer()
        .presign_create_only_put("path/hello +%?#é", 3, &digest, time())
        .unwrap();
    assert_eq!(request.method, "PUT");
    assert_eq!(request.expires_at_ms, 1_700_000_600_000);
    assert_eq!(
        request.url,
        concat!(
            "https://abcdef.r2.cloudflarestorage.com/example-bucket/path/hello%20%2B%25%3F%23%C3%A9",
            "?X-Amz-Algorithm=AWS4-HMAC-SHA256",
            "&X-Amz-Credential=EXAMPLE%2F20231114%2Fauto%2Fs3%2Faws4_request",
            "&X-Amz-Date=20231114T221320Z&X-Amz-Expires=600",
            "&X-Amz-SignedHeaders=content-length%3Bhost%3Bif-none-match%3Bx-amz-checksum-sha256",
            "&X-Amz-Signature=e4a0a4519ea5efebe55947ae6c6ebb23f5a99c18dcb2b81b14febbedf5cf81ed"
        )
    );
    assert_eq!(header(&request, "if-none-match"), Some("*"));
    assert_eq!(header(&request, "content-length"), Some("3"));
    assert_eq!(
        header(&request, "x-amz-checksum-sha256"),
        Some("ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=")
    );
    assert_eq!(header(&request, "host"), None);
    let canonical = canonical_request(
        "PUT",
        "/example-bucket/path/hello%20%2B%25%3F%23%C3%A9",
        &[],
        &[
            ("content-length", "3".to_owned()),
            ("host", "abcdef.r2.cloudflarestorage.com".to_owned()),
            ("if-none-match", "*".to_owned()),
            (
                "x-amz-checksum-sha256",
                "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=".to_owned(),
            ),
        ],
        "EXAMPLE/20231114/auto/s3/aws4_request",
        "20231114T221320Z",
        600,
    );
    assert_eq!(
        hex::encode(Sha256::digest(canonical.request)),
        "90364bc3181e0b284c0ae2bda052164bb8e87d13aeca1162fc0757d9775a625e"
    );
    let debug = format!("{request:?}");
    assert!(!debug.contains("X-Amz-"));
    assert!(!debug.contains("synthetic-secret"));
}

#[test]
fn put_binds_object_length_checksum_and_ttl_and_condition() {
    let signer = signer();
    let put = signer
        .presign_create_only_put(KEY, 1, &[0; 32], time())
        .unwrap();
    for different in [
        signer.presign_create_only_put("other", 1, &[0; 32], time()),
        signer.presign_create_only_put(KEY, 2, &[0; 32], time()),
        signer.presign_create_only_put(KEY, 1, &[1; 32], time()),
        signer.presign_create_only_put(
            KEY,
            1,
            &[0; 32],
            PresignTime::new(1_700_000_000, 599).unwrap(),
        ),
    ] {
        assert_ne!(put.url, different.unwrap().url);
    }
    // Privately build the stripped-condition canonical request to prove
    // that the public signature cannot be reused without the precondition.
    let stripped = signer
        .sign_object(
            "PUT",
            KEY,
            &[],
            vec![
                ("content-length", "1".to_owned()),
                (
                    "x-amz-checksum-sha256",
                    encode_s3_checksum_sha256_b64(&[0; 32]),
                ),
            ],
            time(),
        )
        .unwrap();
    assert_ne!(
        put.url.split("X-Amz-Signature=").last(),
        stripped.url.split("X-Amz-Signature=").last()
    );
    assert_eq!(
        signed_headers(&put),
        "content-length;host;if-none-match;x-amz-checksum-sha256"
    );
    assert!(
        signer
            .presign_create_only_put(KEY, 0, &[0; 32], time())
            .is_err()
    );
    assert!(
        signer
            .presign_create_only_put(KEY, MAX_SINGLE_PUT_BYTES, &[0; 32], time())
            .is_ok()
    );
    assert!(
        signer
            .presign_create_only_put(KEY, MAX_SINGLE_PUT_BYTES + 1, &[0; 32], time())
            .is_err()
    );
}

#[test]
fn signing_lifetime_epoch_and_dates_are_bounded() {
    for ttl in [0, 601, u64::MAX] {
        assert_eq!(PresignTime::new(1_700_000_000, ttl), Err(S3Error::Lifetime));
    }
    assert!(PresignTime::new(u64::MAX, 1).is_err());
    assert!(PresignTime::new(253_402_300_799, 1).is_err());
    assert!(PresignTime::new(253_402_300_798, 1).is_ok());
    assert_eq!(PresignTime::new(0, 1).unwrap().expires_at_ms(), 1_000);
    for (time, expected) in [
        (0, "19700101T000000Z"),
        (951_782_400, "20000229T000000Z"),
        (1_709_164_799, "20240228T235959Z"),
        (1_709_164_800, "20240229T000000Z"),
        (253_402_300_799, "99991231T235959Z"),
    ] {
        assert_eq!(amz_timestamps(time).unwrap().1, expected);
    }
}

#[test]
fn endpoint_bucket_and_key_are_not_injectable() {
    for endpoint in [
        "http://abcdef.r2.cloudflarestorage.com",
        "https://abcdef.r2.cloudflarestorage.com.evil.example",
        "https://user@abcdef.r2.cloudflarestorage.com",
        "https://abcdef.r2.cloudflarestorage.com:123",
        "https://abcdef.r2.cloudflarestorage.com/path",
        "https://abcdef.r2.cloudflarestorage.com/a/..",
        "https://abcdef.r2.cloudflarestorage.com?x=y",
        "https://abcdef.r2.cloudflarestorage.com/#",
        "https://abcdef.r2.cloudflarestorage.com\\",
    ] {
        assert!(R2Signer::new(endpoint, BUCKET, "EXAMPLE", "secret").is_err());
    }
    assert!(
        R2Signer::new(
            "https://abcdef.eu.r2.cloudflarestorage.com/",
            BUCKET,
            "EXAMPLE",
            "secret"
        )
        .is_ok()
    );
    for bucket in ["", "Upper", "a", "-bad", "bucket/path", "bucket?x=y"] {
        assert!(
            R2Signer::new(
                "https://abcdef.r2.cloudflarestorage.com",
                bucket,
                "EXAMPLE",
                "secret"
            )
            .is_err()
        );
    }
    for key in ["", ".", "..", "a/../b", "a/./b", "/x", "a//b", "x/", "a\n"] {
        assert!(
            signer()
                .presign_get_if_match(key, "etag", None, time())
                .is_err(),
            "{key:?}"
        );
    }
    // Literal %, ?, #, UTF-8 and backslash are percent-encoded rather than
    // interpreted as URL components. Dot segments themselves are rejected.
    let request = signer()
        .presign_get_if_match("a/%2e/\\x?y#é", "etag", None, time())
        .unwrap();
    assert_eq!(
        Url::parse(&request.url).unwrap().path(),
        "/example-bucket/a/%252e/%5Cx%3Fy%23%C3%A9"
    );
}

#[test]
fn multipart_init_and_part_bind_the_session_and_exact_bytes() {
    let signer = signer();
    let layout = MultipartLayout::new(33 * MIB).unwrap();
    assert_eq!(layout.part_count(), 2);
    assert_eq!(layout.part_length(1).unwrap(), 32 * MIB);
    assert_eq!(layout.part_length(2).unwrap(), MIB);
    assert_eq!(
        MultipartLayout::new(MAX_OBJECT_BYTES).unwrap().part_count(),
        4
    );
    let init = signer.presign_create_multipart_upload(KEY, time()).unwrap();
    assert_eq!(init.method, "POST");
    assert_eq!(header(&init, "if-none-match"), Some("*"));
    assert_eq!(signed_headers(&init), "host;if-none-match");
    assert!(init.url.contains("&uploads=&X-Amz-Signature="));

    let upload = session();
    let part = signer
        .presign_upload_part(&upload, layout, 2, MD5, time())
        .unwrap();
    assert_eq!(part.method, "PUT");
    assert_eq!(header(&part, "content-length"), Some("1048576"));
    assert_eq!(header(&part, "content-md5"), Some(MD5));
    assert_eq!(signed_headers(&part), "content-length;content-md5;host");
    assert!(
        part.url
            .contains("&partNumber=2&uploadId=upload%2B%2F%3Did")
    );
    assert!(part.url.ends_with(
        "&X-Amz-Signature=0e0ffef13d81676ce2531286eac05bbd7e836b05567d17a5ba134196e9e8eaba"
    ));
    assert_ne!(
        part.url,
        signer
            .presign_upload_part(&upload, layout, 1, MD5, time())
            .unwrap()
            .url
    );
    assert_ne!(
        part.url,
        signer
            .presign_upload_part(
                &upload,
                layout,
                2,
                &encode_checksum_md5_b64(&[1; 16]),
                time()
            )
            .unwrap()
            .url
    );
    for malformed in [
        "",
        "x",
        "AAAAAAAAAAAAAAAAAAAAAA",
        "AAAAAAAAAAAAAAAAAAAAAB==",
    ] {
        assert!(
            signer
                .presign_upload_part(&upload, layout, 1, malformed, time())
                .is_err()
        );
    }
    for number in [0, 3, 10_001] {
        assert!(
            signer
                .presign_upload_part(&upload, layout, number, MD5, time())
                .is_err()
        );
    }
}

#[test]
fn multipart_completion_and_abort_are_scoped_and_conditional() {
    let signer = signer();
    let layout = MultipartLayout::new(33 * MIB).unwrap();
    let upload = session();
    let parts = [
        CompletedPart {
            number: 1,
            etag: "\"etag-1\"".into(),
        },
        CompletedPart {
            number: 2,
            etag: "tag&<2>".into(),
        },
    ];
    let completion = signer
        .presign_complete_multipart_upload(&upload, layout, &parts, time())
        .unwrap();
    assert_eq!(completion.request.method, "POST");
    assert_eq!(header(&completion.request, "if-none-match"), Some("*"));
    assert_eq!(
        signed_headers(&completion.request),
        "content-length;content-type;host;if-none-match"
    );
    assert_eq!(
        header(&completion.request, "content-length"),
        Some(completion.body.len().to_string().as_str())
    );
    assert_eq!(
        completion.body,
        concat!(
            "<CompleteMultipartUpload>",
            "<Part><PartNumber>1</PartNumber><ETag>&quot;etag-1&quot;</ETag></Part>",
            "<Part><PartNumber>2</PartNumber><ETag>&quot;tag&amp;&lt;2&gt;&quot;</ETag></Part>",
            "</CompleteMultipartUpload>"
        )
    );
    assert!(
        completion
            .request
            .url
            .contains("&uploadId=upload%2B%2F%3Did&")
    );
    assert!(build_complete_multipart_xml(layout, &parts[..1]).is_err());
    assert!(build_complete_multipart_xml(layout, &[parts[1].clone(), parts[0].clone()]).is_err());
    assert!(build_complete_multipart_xml(layout, &[parts[0].clone(), parts[0].clone()]).is_err());

    let abort = signer
        .presign_abort_multipart_upload(&upload, time())
        .unwrap();
    assert_eq!(abort.method, "DELETE");
    // An abort signature always has the exact upload subresource; it is not
    // a signature for deletion of the object.
    assert!(abort.url.contains("&uploadId=upload%2B%2F%3Did&"));
    assert_eq!(signed_headers(&abort), "host");
    let other_bucket = IncompleteMultipartUpload::new("other-bucket", KEY, UPLOAD_ID).unwrap();
    assert!(
        signer
            .presign_abort_multipart_upload(&other_bucket, time())
            .is_err()
    );
    assert!(
        signer
            .presign_upload_part(&other_bucket, layout, 1, MD5, time())
            .is_err()
    );
    assert!(
        signer
            .presign_complete_multipart_upload(&other_bucket, layout, &parts, time())
            .is_err()
    );
    assert!(!format!("{upload:?}").contains(UPLOAD_ID));
}

#[test]
fn invalid_multipart_geometry_and_ids_fail_closed() {
    for (total, part) in [
        (0, DEFAULT_MULTIPART_PART_BYTES),
        (MAX_OBJECT_BYTES + 1, DEFAULT_MULTIPART_PART_BYTES),
        (MIB, 0),
        (64 * MIB, 4 * MIB),
        (MAX_OBJECT_BYTES, MAX_SINGLE_PUT_BYTES + 1),
    ] {
        assert!(MultipartLayout::with_part_size(total, part).is_err());
    }
    for id in ["", "abc def", "ab\r\ncd"] {
        assert!(IncompleteMultipartUpload::new(BUCKET, KEY, id).is_err());
    }
    assert!(
        IncompleteMultipartUpload::new(BUCKET, KEY, &"x".repeat(MAX_UPLOAD_ID_BYTES + 1)).is_err()
    );
}

#[test]
fn multipart_xml_requires_complete_correct_result_not_http_200_error() {
    let init = br#"<InitiateMultipartUploadResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
        <Bucket>example-bucket</Bucket><Key>object</Key><UploadId>upload+/=id</UploadId>
        </InitiateMultipartUploadResult>"#;
    assert_eq!(
        parse_create_multipart_upload_result(init, BUCKET, KEY).unwrap(),
        session()
    );
    assert!(parse_create_multipart_upload_result(init, BUCKET, "other").is_err());
    assert!(parse_create_multipart_upload_result(init, "other-bucket", KEY).is_err());
    let complete =
        br"<CompleteMultipartUploadResult><Bucket>example-bucket</Bucket><Key>object</Key>
        <ETag>&quot;opaque-2&quot;</ETag></CompleteMultipartUploadResult>";
    assert_eq!(
        parse_complete_multipart_upload_result(complete, &session()).unwrap(),
        "opaque-2"
    );
    let http_200_error = b"<Error><Code>InternalError</Code></Error>";
    assert!(parse_complete_multipart_upload_result(http_200_error, &session()).is_err());
    assert!(parse_create_multipart_upload_result(http_200_error, BUCKET, KEY).is_err());
    assert!(
        parse_complete_multipart_upload_result(&complete[..complete.len() - 1], &session())
            .is_err()
    );
}

#[test]
fn read_only_get_signs_bounded_range_and_optional_etag_pin() {
    let signer = signer();
    let range = ByteRange::new(65_536, 128).unwrap();
    // The approved closed operation enum replaces unpinned GET with HEAD and
    // a mandatory If-Match read. Preserve the exact pinned GET wire shape.
    let head = signer
        .presign_operation(KEY, &S3Operation::HeadObject, time())
        .unwrap();
    assert_eq!(head.method, "HEAD");
    assert!(head.required_headers.is_empty());
    let unpinned_whole = signer.presign_get(KEY, None, time()).unwrap();
    assert_eq!(unpinned_whole.method, "GET");
    assert!(unpinned_whole.required_headers.is_empty());
    assert_eq!(signed_headers(&unpinned_whole), "host");
    let unpinned_ranged = signer.presign_get(KEY, Some(range), time()).unwrap();
    assert_eq!(unpinned_ranged.method, "GET");
    assert_eq!(header(&unpinned_ranged, "range"), Some("bytes=65536-65663"));
    assert_eq!(header(&unpinned_ranged, "if-match"), None);
    assert_eq!(signed_headers(&unpinned_ranged), "host;range");
    let get = signer
        .presign_get_if_match(KEY, "etag", Some(range), time())
        .unwrap();
    assert_ne!(unpinned_ranged.url, get.url);
    assert_eq!(get.method, "GET");
    assert_eq!(header(&get, "range"), Some("bytes=65536-65663"));
    assert_eq!(header(&get, "if-match"), Some("\"etag\""));
    assert_eq!(signed_headers(&get), "host;if-match;range");
    let pinned = signer
        .presign_get_if_match(KEY, "\"etag\"", Some(range), time())
        .unwrap();
    assert_eq!(pinned, get);
    assert!(ByteRange::new(0, 0).is_err());
    assert!(ByteRange::new(0, MAX_OBJECT_BYTES + 1).is_err());
    assert!(ByteRange::new(u64::MAX, 2).is_err());
    for invalid in ["", "\"bad", "bad\"", "\"a b\"", "W/\"weak\"", "a\r\nb"] {
        assert!(normalize_etag(invalid).is_err());
        assert!(
            signer
                .presign_get_if_match(KEY, invalid, None, time())
                .is_err()
        );
    }
}

#[test]
fn listing_presign_canonicalizes_opaque_cursor_and_prefix() {
    let list = signer()
        .presign_list_objects_v2("prefix/subdir/", Some("cursor+=/&"), 1000, time())
        .unwrap();
    assert_eq!(list.method, "GET");
    let url = Url::parse(&list.url).unwrap();
    assert_eq!(url.path(), "/example-bucket");
    assert!(list.url.contains(
        "&continuation-token=cursor%2B%3D%2F%26&list-type=2&max-keys=1000&prefix=prefix%2Fsubdir%2F&"
    ));
    assert!(
        signer()
            .presign_list_objects_v2("", None, 1, time())
            .is_err()
    );
    assert!(
        signer()
            .presign_list_objects_v2("prefix/", Some(""), 1, time())
            .is_err()
    );
    assert!(
        signer()
            .presign_list_objects_v2("prefix/", None, 1001, time())
            .is_err()
    );
}

#[test]
fn list_objects_v2_retains_physical_metadata_and_opaque_tokens() {
    let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
        <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
          <Name>example-bucket</Name><Prefix>prefix/</Prefix><KeyCount>2</KeyCount>
          <IsTruncated>true</IsTruncated>
          <Contents>
            <Key>prefix/a&amp;b&lt;&gt; </Key><ETag>&quot;ABC-4&quot;</ETag>
            <Size>9007199254740993</Size><VersionId>opaque-version</VersionId>
            <ChecksumSHA256>c3ludGhldGlj-4</ChecksumSHA256>
          </Contents>
          <Contents><Key>prefix/b</Key><ETag>"123"</ETag><Size>0</Size></Contents>
          <NextContinuationToken>next&amp;+/%</NextContinuationToken>
        </ListBucketResult>"#;
    let page = parse_list_objects_v2(xml).unwrap();
    assert!(page.is_truncated);
    assert_eq!(page.next_continuation_token.as_deref(), Some("next&+/%"));
    assert_eq!(page.objects.len(), 2);
    assert_eq!(
        page.objects[0],
        ListedObject {
            key: "prefix/a&b<> ".into(),
            etag: "ABC-4".into(),
            size: 9_007_199_254_740_993,
            version_id: Some("opaque-version".into()),
            checksum_sha256: Some("c3ludGhldGlj-4".into()),
        }
    );
    assert_eq!(
        page.objects[1],
        ListedObject {
            key: "prefix/b".into(),
            etag: "123".into(),
            size: 0,
            version_id: None,
            checksum_sha256: None,
        }
    );
    let empty = parse_list_objects_v2(
        b"<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>",
    )
    .unwrap();
    assert!(empty.objects.is_empty());
    assert!(!empty.is_truncated);
    assert!(empty.next_continuation_token.is_none());
}

#[test]
fn listing_rejects_ambiguous_or_truncated_xml_and_missing_metadata() {
    for xml in [
        "<Error><Code>AccessDenied</Code><IsTruncated>false</IsTruncated></Error>",
        "<ListBucketResult/>",
        "<ListBucketResult><IsTruncated>true</IsTruncated></ListBucketResult>",
        "<ListBucketResult><IsTruncated>true</IsTruncated><NextContinuationToken/></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><NextContinuationToken>x</NextContinuationToken></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated>",
        "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult><Other/>",
        "<ListBucketResult><IsTruncated>false</IsTruncated></ListBucketResult>junk",
        "<ListBucketResult><IsTruncated>false</IsTruncated><IsTruncated>true</IsTruncated></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>x</Key><Size>1</Size></Contents></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>x</Key><ETag>abc</ETag><Size>-1</Size></Contents></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><EncodingType>url</EncodingType></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><KeyCount>1</KeyCount></ListBucketResult>",
        "<ListBucketResult><IsTruncated>false</IsTruncated><CommonPrefixes><Prefix>p/</Prefix></CommonPrefixes></ListBucketResult>",
        "<!DOCTYPE ListBucketResult [<!ENTITY x 'false'>]><ListBucketResult><IsTruncated>&x;</IsTruncated></ListBucketResult>",
    ] {
        assert!(parse_list_objects_v2(xml.as_bytes()).is_err(), "{xml}");
    }
    let duplicate = "<Contents><Key>x</Key><ETag>abc</ETag><Size>1</Size></Contents>";
    let xml = format!(
        "<ListBucketResult><IsTruncated>false</IsTruncated>{duplicate}{duplicate}</ListBucketResult>"
    );
    assert_eq!(
        parse_list_objects_v2(xml.as_bytes()),
        Err(S3Error::ListPage)
    );
    assert_eq!(
        parse_list_objects_v2(&vec![b'x'; MAX_LIST_XML_BYTES + 1]),
        Err(S3Error::ResponseTooLarge)
    );
    let deeply_nested = format!(
        "<ListBucketResult><IsTruncated>false</IsTruncated>{}{}</ListBucketResult>",
        "<unknown>".repeat(32),
        "</unknown>".repeat(32),
    );
    assert_eq!(
        parse_list_objects_v2(deeply_nested.as_bytes()),
        Err(S3Error::Xml)
    );
}

#[test]
fn classify_specific_s3_xml_codes_not_substrings_or_other_statuses() {
    assert_eq!(classify_s3_failure(412, b""), S3FailureKind::CreateConflict);
    for code in [
        "ObjectLockedByBucketPolicy",
        "ConditionalRequestConflict",
        "PreconditionFailed",
    ] {
        let xml = format!("<Error><Code>{code}</Code><Message>synthetic</Message></Error>");
        assert_eq!(parse_s3_error(xml.as_bytes()).unwrap().code, code);
        assert_eq!(
            classify_s3_failure(409, xml.as_bytes()),
            S3FailureKind::CreateConflict
        );
        assert_eq!(
            classify_s3_failure(403, xml.as_bytes()),
            S3FailureKind::Other
        );
    }
    for xml in [
        "<Error><Code>Other</Code><Message>ConditionalRequestConflict</Message></Error>",
        "<Other><Code>ConditionalRequestConflict</Code></Other>",
        "<Error><Code>ConditionalRequestConflictTypo</Code></Error>",
        "<Error><Code>ConditionalRequestConflict</Code>",
        "<Error><Code>ConditionalRequestConflict</Code><Code>Other</Code></Error>",
    ] {
        assert_eq!(
            classify_s3_failure(409, xml.as_bytes()),
            S3FailureKind::Other
        );
    }
    let expired = b"<Error><Code>ExpiredRequest</Code></Error>";
    assert_eq!(
        classify_s3_failure(403, expired),
        S3FailureKind::ExpiredRequest
    );
    assert_eq!(classify_s3_failure(409, expired), S3FailureKind::Other);
    assert_eq!(
        classify_s3_failure(403, b"<Error><Code>SignatureDoesNotMatch</Code></Error>"),
        S3FailureKind::Other
    );
}

#[test]
fn redact_credentials_requests_and_upload_capabilities() {
    let endpoint = S3Endpoint::r2("https://abcdef.r2.cloudflarestorage.com", false).unwrap();
    let creds =
        S3Credentials::new(endpoint, BUCKET, "synthetic-access-id", "synthetic-secret").unwrap();
    let op = S3Operation::UploadPart {
        upload_id: UPLOAD_ID.to_owned(),
        part_number: 1,
        content_length: 1,
        checksum_sha256: None,
        content_md5: None,
    };
    let header =
        sign_s3_operation(&creds, KEY, &op, 1_700_000_000_000, S3Bounds::default()).unwrap();
    let query = signer().presign_operation(KEY, &op, time()).unwrap();
    let upload = session();
    for debug in [
        format!("{creds:?}"),
        format!("{header:?}"),
        format!("{query:?}"),
        format!("{upload:?}"),
        format!("{op:?}"),
        format!("{:?}", signer()),
    ] {
        assert!(!debug.contains("synthetic-secret"));
        assert!(!debug.contains("synthetic-access-id"));
        assert!(!debug.contains(UPLOAD_ID));
        assert!(!debug.contains("X-Amz-"));
        assert!(!debug.contains("Signature="));
        assert!(debug.contains("REDACTED"));
    }
}

#[test]
fn protocol_bounds_and_conditional_query_policy_tighten_only() {
    let bounds = S3Bounds::protocol_maximum();
    for invalid in [
        S3Bounds::new(MAX_PROTOCOL_OBJECT_BYTES + 1, 1, 1, 1),
        S3Bounds::new(1, MAX_PROTOCOL_PUT_BYTES + 1, 1, 1),
        S3Bounds::new(1, 1, 10_001, 1),
        S3Bounds::new(1, 1, 1, 86_401),
    ] {
        assert_eq!(invalid, Err(S3Error::Bounds));
    }
    let time = PresignTime::with_bounds(1_700_000_000, 86_400, bounds).unwrap();
    assert!(PresignTime::with_bounds(1_700_000_000, 86_401, bounds).is_err());
    let signer = R2Signer::with_endpoint(
        S3Endpoint::new("https://s3.example.com", "us-east-1", false).unwrap(),
        BUCKET,
        "EXAMPLE",
        "synthetic-secret",
        bounds,
    )
    .unwrap();
    assert!(
        signer
            .presign_operation(
                KEY,
                &S3Operation::CreateMultipartUpload {
                    conditional_create: ConditionalCreate::DeferredToComplete,
                },
                time
            )
            .is_err()
    );
    let create = signer
        .presign_operation(
            KEY,
            &S3Operation::CreateMultipartUpload {
                conditional_create: ConditionalCreate::RequireIfNoneMatch,
            },
            time,
        )
        .unwrap();
    assert_eq!(header(&create, "if-none-match"), Some("*"));
    for (size, expected) in [
        (MAX_PROTOCOL_PUT_BYTES, true),
        (MAX_PROTOCOL_PUT_BYTES + 1, false),
    ] {
        assert_eq!(
            signer
                .presign_operation(
                    KEY,
                    &S3Operation::PutObjectCreateOnly {
                        content_length: size,
                        checksum_sha256: None,
                        content_md5: None,
                    },
                    time
                )
                .is_ok(),
            expected
        );
    }
}

#[test]
fn multipart_inventory_and_nested_http_200_errors_are_fail_closed() {
    let xml = b"<ListMultipartUploadsResult><Prefix>exact</Prefix><IsTruncated>false</IsTruncated><Upload><Key>exact-a</Key><UploadId>opaque&amp;+/</UploadId></Upload></ListMultipartUploadsResult>";
    let page = parse_list_multipart_uploads(xml).unwrap();
    assert_eq!(page.prefix, "exact");
    assert_eq!(page.uploads[0].upload_id, "opaque&+/");
    assert!(!format!("{page:?}").contains("opaque"));
    assert!(!format!("{:?}", page.uploads[0]).contains("opaque"));
    for xml in [
        "<ListMultipartUploadsResult><Prefix>exact</Prefix></ListMultipartUploadsResult>",
        "<ListMultipartUploadsResult><Prefix>exact</Prefix><IsTruncated>true</IsTruncated></ListMultipartUploadsResult>",
        "<ListMultipartUploadsResult><Prefix>exact</Prefix><IsTruncated>false</IsTruncated><Upload><Key>exact</Key></Upload></ListMultipartUploadsResult>",
    ] {
        assert!(parse_list_multipart_uploads(xml.as_bytes()).is_err());
    }
    for xml in [
        "<Error/>",
        "<CompleteMultipartUploadResult><ETag>abc</ETag><Error/></CompleteMultipartUploadResult>",
        "<CompleteMultipartUploadResult><Unknown><Error><Code>InternalError</Code></Error></Unknown><ETag>abc</ETag></CompleteMultipartUploadResult>",
    ] {
        assert!(parse_complete_multipart_etag_optional(xml.as_bytes()).is_err());
    }
}

#[test]
fn matches_aws_sigv4_official_presigned_url_reference_vector() {
    // Carrack's original virtual-host-style AWS vector now tests the private
    // canonicalization kernel, rather than exposing an unpinned public GET.
    let (date, amz_date) = amz_timestamps(1_369_353_600).unwrap();
    let canonical = canonical_request(
        "GET",
        "/test.txt",
        &[],
        &[("host", "examplebucket.s3.amazonaws.com".into())],
        "AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request",
        &amz_date,
        86_400,
    );
    let signature = sigv4_signature(
        "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        &date,
        &amz_date,
        "us-east-1",
        &canonical.request,
    );
    assert_eq!(
        format!(
            "https://examplebucket.s3.amazonaws.com/test.txt?{}&X-Amz-Signature={signature}",
            canonical.query
        ),
        "https://examplebucket.s3.amazonaws.com/test.txt?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404"
    );
}
