//! Carrack compatibility exports for the create-only S3 protocol leaf.

pub use carrack_s3_create_only::{
    CompletedPart, ConditionalCreate, S3Bounds, S3Credentials as R2S3Credentials, S3Endpoint,
    S3Operation, SignedS3Request, build_completion_xml, encode_s3_checksum_sha256_b64,
    normalize_etag, parse_complete_multipart_etag, parse_complete_multipart_etag_optional,
    parse_create_multipart_upload_id, sign_s3_operation,
};

/// Validate a configured R2 S3 origin, optionally allowing explicit local tests.
///
/// # Errors
/// Returns a static error if the endpoint violates the transport policy.
pub fn validate_r2_s3_endpoint(
    raw: &str,
    allow_local_loopback_http: bool,
) -> Result<String, &'static str> {
    carrack_s3_create_only::validate_s3_endpoint(raw, allow_local_loopback_http)
        .map_err(|_| "invalid R2 S3 endpoint URL")
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest as _, Sha256};

    #[test]
    fn golden_header_sigv4_modes_and_completion() {
        let creds = R2S3Credentials::new(
            S3Endpoint::new("https://synthetic.r2.cloudflarestorage.com", "auto", false).unwrap(),
            "example-bucket",
            "EXAMPLE",
            "synthetic-secret",
        )
        .unwrap();
        let xml = build_completion_xml(&[CompletedPart {
            number: 1,
            etag: "abc".into(),
        }])
        .unwrap();
        assert_eq!(
            xml,
            "<CompleteMultipartUpload><Part><PartNumber>1</PartNumber><ETag>&quot;abc&quot;</ETag></Part></CompleteMultipartUpload>"
        );
        let full = Sha256::digest(xml.as_bytes()).into();
        let signed = sign_s3_operation(
            &creds,
            "object",
            &S3Operation::CreateMultipartUpload {
                conditional_create: ConditionalCreate::DeferredToComplete,
            },
            1_700_000_000_000,
            S3Bounds::protocol_maximum(),
        )
        .unwrap();
        assert_eq!(
            signed.url,
            "https://synthetic.r2.cloudflarestorage.com/example-bucket/object?uploads="
        );
        assert_eq!(signed.headers, vec![("x-amz-content-sha256".to_owned(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned()),
("x-amz-date".to_owned(), "20231114T221320Z".to_owned()),
("authorization".to_owned(), "AWS4-HMAC-SHA256 Credential=EXAMPLE/20231114/auto/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=36e3ccfa0d20cc1df50a9f95d5c15477fe4a23584f6ee911e1f39fae552704ee".to_owned())]);
        let signed = sign_s3_operation(
            &creds,
            "object",
            &S3Operation::CreateMultipartUpload {
                conditional_create: ConditionalCreate::RequireIfNoneMatch,
            },
            1_700_000_000_000,
            S3Bounds::protocol_maximum(),
        )
        .unwrap();
        assert_eq!(
            signed.url,
            "https://synthetic.r2.cloudflarestorage.com/example-bucket/object?uploads="
        );
        assert_eq!(signed.headers, vec![("if-none-match".to_owned(), "*".to_owned()),
("x-amz-content-sha256".to_owned(), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".to_owned()),
("x-amz-date".to_owned(), "20231114T221320Z".to_owned()),
("authorization".to_owned(), "AWS4-HMAC-SHA256 Credential=EXAMPLE/20231114/auto/s3/aws4_request, SignedHeaders=host;if-none-match;x-amz-content-sha256;x-amz-date, Signature=7095b09e6ffe895c50a0dc97115bf6a15fd9967a9d38f7b23c26e376d9ccbc2b".to_owned())]);
        let signed = sign_s3_operation(
            &creds,
            "object",
            &S3Operation::CompleteMultipartUpload {
                upload_id: "upload+/=id".into(),
                body_sha256: Some(full),
            },
            1_700_000_000_000,
            S3Bounds::protocol_maximum(),
        )
        .unwrap();
        assert_eq!(
            signed.url,
            "https://synthetic.r2.cloudflarestorage.com/example-bucket/object?uploadId=upload%2B%2F%3Did"
        );
        assert_eq!(signed.headers, vec![("content-type".to_owned(), "application/xml".to_owned()),
("if-none-match".to_owned(), "*".to_owned()),
("x-amz-content-sha256".to_owned(), "5d38f6b2fc1ed7cf1a84b8347ca05dbbc1740cceb4667dbb2b18e110b0245530".to_owned()),
("x-amz-date".to_owned(), "20231114T221320Z".to_owned()),
("authorization".to_owned(), "AWS4-HMAC-SHA256 Credential=EXAMPLE/20231114/auto/s3/aws4_request, SignedHeaders=content-type;host;if-none-match;x-amz-content-sha256;x-amz-date, Signature=9a3cb0bac8ba3a4778283ec66e4eea4112df4fb9162fa9871c453b4a01a361ab".to_owned())]);
        let error = "<Error><Code>InternalError</Code></Error>";
        assert!(parse_complete_multipart_etag(error.as_bytes()).is_err());
    }

    #[test]
    fn exact_key_multipart_inventory_uses_bucket_root_and_signed_prefix() {
        let creds = R2S3Credentials::new(
            S3Endpoint::new("https://synthetic.r2.cloudflarestorage.com", "auto", false).unwrap(),
            "carrack-v2-staging-example",
            "TEST",
            "SYNTHETIC",
        )
        .unwrap();
        let req = sign_s3_operation(
            &creds,
            "",
            &S3Operation::ListMultipartUploads {
                prefix: "v2/datasets/canary-v2-google-001/ingest/hawk/1/attempts/a/pack.carrpk"
                    .into(),
                key_marker: None,
                upload_id_marker: None,
                max_uploads: 1000,
            },
            1_800_000_000_000,
            S3Bounds::protocol_maximum(),
        )
        .unwrap();
        assert!(
            req.url
                .contains("/carrack-v2-staging-example?max-uploads=1000&prefix=v2%2Fdatasets%2F")
        );
        assert!(req.url.ends_with("&uploads="));
    }

    #[test]
    fn sigv4_complete_multipart_binds_if_none_match_and_parses_xml() {
        let creds = R2S3Credentials::new(
            S3Endpoint::new("https://acct.r2.cloudflarestorage.com", "auto", false).unwrap(),
            "carrack-v2-ciphertext",
            "AKIAEXAMPLE",
            "SECRETEXAMPLE",
        )
        .unwrap();
        let xml = build_completion_xml(&[
            CompletedPart {
                number: 1,
                etag: r#""etag1""#.into(),
            },
            CompletedPart {
                number: 2,
                etag: "etag2".into(),
            },
        ])
        .unwrap();
        assert!(xml.contains("<PartNumber>1</PartNumber><ETag>&quot;etag1&quot;</ETag>"));
        let sha = Sha256::digest(xml.as_bytes()).into();
        let req = sign_s3_operation(
            &creds,
            "v2/datasets/hl/packs/attempts/att-1/up-1.carrenc1",
            &S3Operation::CompleteMultipartUpload {
                upload_id: "up-xyz".into(),
                body_sha256: Some(sha),
            },
            1_700_000_000_000,
            S3Bounds::protocol_maximum(),
        )
        .expect("sign");
        assert!(req.url.ends_with("?uploadId=up-xyz"));
        assert!(
            req.headers
                .iter()
                .any(|(k, v)| k == "if-none-match" && v == "*")
        );
        assert!(
            req.headers
                .iter()
                .any(|(k, v)| k == "authorization" && v.contains("if-none-match"))
        );

        assert_eq!(
            parse_create_multipart_upload_id(b"<InitiateMultipartUploadResult><UploadId>u-42</UploadId></InitiateMultipartUploadResult>").as_deref(),
            Ok("u-42")
        );
        assert_eq!(
            parse_complete_multipart_etag(b"<CompleteMultipartUploadResult><ETag>&quot;abc-2&quot;</ETag></CompleteMultipartUploadResult>").as_deref(),
            Ok("abc-2")
        );
    }

    #[test]
    fn r2_s3_endpoint_requires_https_in_production_and_loopback_only_when_override_enabled() {
        assert_eq!(
            validate_r2_s3_endpoint("https://acct.r2.cloudflarestorage.com/", false),
            Ok("https://acct.r2.cloudflarestorage.com".to_owned())
        );
        assert_eq!(
            validate_r2_s3_endpoint("https://acct.r2.cloudflarestorage.com:8443", false),
            Ok("https://acct.r2.cloudflarestorage.com:8443".to_owned())
        );
        // Plain HTTP is ALWAYS rejected in production (even for loopback!).
        assert!(validate_r2_s3_endpoint("http://acct.r2.cloudflarestorage.com", false).is_err());
        assert!(validate_r2_s3_endpoint("http://127.0.0.1:9000", false).is_err());
        assert!(validate_r2_s3_endpoint("http://localhost:9000", false).is_err());
        // With explicit local test override, ONLY loopback HTTP is allowed; non-loopback HTTP still fails!
        assert_eq!(
            validate_r2_s3_endpoint("http://127.0.0.1:9000", true),
            Ok("http://127.0.0.1:9000".to_owned())
        );
        assert_eq!(
            validate_r2_s3_endpoint("http://localhost:9000/", true),
            Ok("http://localhost:9000".to_owned())
        );
        assert!(validate_r2_s3_endpoint("http://example.com:9000", true).is_err());
        // Reject userinfo, path, query, fragment, and non-HTTP(S) schemes.
        assert!(
            validate_r2_s3_endpoint("https://u:p@acct.r2.cloudflarestorage.com", false).is_err()
        );
        assert!(
            validate_r2_s3_endpoint("https://acct.r2.cloudflarestorage.com/extra", false).is_err()
        );
        assert!(
            validate_r2_s3_endpoint("https://acct.r2.cloudflarestorage.com?a=1", false).is_err()
        );
        assert!(validate_r2_s3_endpoint("ftp://acct.r2.cloudflarestorage.com", false).is_err());
    }
}
