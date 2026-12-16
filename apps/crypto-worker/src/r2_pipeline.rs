//! Streaming R2 `CARRPKV2` staging reader, create-only `CARRENC1` ciphertext
//! writer (`R1`, `E1`–`E3`), and bounded frame-by-frame hardware `WebCrypto`
//! restore decryptor (`D2`, `D6`).

mod streaming_io;

use std::time::Duration;

use carrack_backup_pack::{
    ArchiveMasterKey, CARRENC1_HEADER_BYTES_USIZE, CARRENC1_TAG_BYTES_USIZE, CarrencFrameDecryptor,
    CarrencHeader, FrozenPackManifest, FusedSealEncryptReceipt,
    R2_LEGACY_CIPHERTEXT_PART_BYTES_MAX, VerifiedSourceSeal, carrenc1_encoded_bytes,
    carrenc1_frame_span_for_plaintext_range,
};
use carrack_cf_data_plane::carrenc1_webcrypto::{
    CiphertextMultipartSink, StreamSealError, seal_and_encrypt_pack_stream,
};
use carrack_cf_data_plane::s3_create_only::{
    CompletedPart, ConditionalCreate, R2S3Credentials, S3Bounds, S3Operation, build_completion_xml,
    normalize_etag, parse_complete_multipart_etag_optional, parse_create_multipart_upload_id,
    sign_s3_operation,
};
use carrack_cf_data_plane::worker_stream::{ExactByobReader, hash_exact_body};
use futures_util::StreamExt as _;
use futures_util::future::{Either, select};
use sha2::{Digest as _, Sha256};
use streaming_io::{PinnedStagingSource, StreamingPart};
use worker::wasm_bindgen::JsValue;
use worker::wasm_bindgen_futures::JsFuture;
use worker::{
    AbortController, Bucket, Conditional, Delay, Fetch, Headers, Method, MultipartUpload, Range,
    Request, RequestInit, RequestRedirect, Response, ResponseBody, UploadedPart,
};

#[cfg(target_arch = "wasm32")]
use carrack_backup_pack::{CarrencFrameEncryptSpec, VerifiedSealFrame};
#[cfg(not(target_arch = "wasm32"))]
use carrack_cf_data_plane::carrenc1_webcrypto::NativeCarrencCipher;
#[cfg(target_arch = "wasm32")]
use carrack_cf_data_plane::carrenc1_webcrypto::{
    CarrencFrameCipher, WebCryptoCarrencCipher, WebCryptoCarrencDecryptor,
};

/// Default part size for legacy seal grants without signed geometry.
pub const DEFAULT_CIPHERTEXT_PART_BYTES: usize = 8 * 1024 * 1024;
/// Largest signed streaming multipart part supported by the Worker.
pub const MAX_CIPHERTEXT_PART_BYTES: u64 =
    carrack_backup_pack::R2_STREAMING_CIPHERTEXT_PART_BYTES_MAX;

/// Maximum plaintext bytes returned in a single synchronous `/decrypt-stream`
/// response (`16 MiB`), keeping peak isolate memory well under 128 MiB because
/// ciphertext frames are read and authenticated one `1 MiB` frame at a time.
pub const MAX_SYNCHRONOUS_DECRYPT_BYTES: u64 = 16 * 1024 * 1024;

/// Maximum buffered R2 S3 XML/error response body (`64 KiB`) so an oversized
/// upstream error cannot exhaust Worker RAM.
const MAX_S3_RESPONSE_BODY_BYTES: usize = 64 * 1024;

/// Short independent timeout (`5s`) for best-effort multipart abort cleanup after
/// an error or grant expiry (`R9-M6`) so a stalled R2 abort never hangs the Worker
/// response; any unresolved upload remains eligible for later lifecycle/GC cleanup.
const MULTIPART_ABORT_CLEANUP_TIMEOUT_MS: u64 = 5_000;

#[must_use]
const fn multipart_abort_cleanup_deadline_ms(now_ms: u64) -> u64 {
    now_ms.saturating_add(MULTIPART_ABORT_CLEANUP_TIMEOUT_MS)
}

fn seal_encrypt_error(err: StreamSealError) -> (&'static str, String, u16) {
    let code = if err.0.starts_with("ciphertext_commit_ambiguous") {
        "ciphertext_commit_ambiguous"
    } else if err.0.contains("attempt_grant_expired") {
        "attempt_grant_expired"
    } else if err.0.contains("already exists") {
        "ciphertext_key_exists"
    } else {
        "seal_encrypt_failed"
    };
    (code, err.0, 409)
}
fn multipart_completion_etag(status: u16, body: &str) -> Result<Option<String>, StreamSealError> {
    if status == 200
        && let Ok(etag) = parse_complete_multipart_etag_optional(body.as_bytes())
    {
        return Ok(etag);
    }
    Err(StreamSealError(format!(
        "ciphertext_commit_ambiguous: R2 CompleteMultipartUpload returned HTTP {status}"
    )))
}

fn check_seal_grant_deadline(
    now_ms: u64,
    grant_expires_at_ms: u64,
    phase: &str,
) -> Result<(), StreamSealError> {
    if now_ms >= grant_expires_at_ms {
        return Err(StreamSealError(format!(
            "attempt_grant_expired: Control seal grant expired {phase}"
        )));
    }
    Ok(())
}

fn check_decrypt_grant_deadline(
    now_ms: u64,
    grant_expires_at_ms: u64,
    phase: &str,
) -> std::result::Result<(), (&'static str, String, u16)> {
    if now_ms >= grant_expires_at_ms {
        return Err((
            "attempt_grant_expired",
            format!("Control decrypt grant expired {phase}"),
            409,
        ));
    }
    Ok(())
}

/// Races an arbitrary async R2 binding operation against the remaining Control
/// attempt grant lifetime so stalled prerequisite `HEAD`/`GET` or local binding
/// calls can never outlive the signed grant (`R8-H4`, `R8-M1`).
async fn await_within_grant_deadline<F, T>(
    grant_expires_at_ms: u64,
    phase: &str,
    fut: F,
) -> std::result::Result<T, String>
where
    F: std::future::Future<Output = T>,
{
    let now_ms = worker::Date::now().as_millis();
    if now_ms >= grant_expires_at_ms {
        return Err(format!(
            "attempt_grant_expired: Control grant expired before {phase}"
        ));
    }
    let remaining_ms = grant_expires_at_ms.saturating_sub(now_ms).max(1);
    let mut pinned = Box::pin(fut);
    let timeout = Box::pin(Delay::from(Duration::from_millis(remaining_ms)));
    match select(pinned.as_mut(), timeout).await {
        Either::Left((value, _)) => {
            if worker::Date::now().as_millis() >= grant_expires_at_ms {
                return Err(format!(
                    "attempt_grant_expired: Control grant expired immediately after {phase}"
                ));
            }
            Ok(value)
        }
        Either::Right(((), _)) => Err(format!(
            "attempt_grant_expired: Control grant expired while awaiting {phase}"
        )),
    }
}

fn verify_carrenc_header_binding(
    master_key: &ArchiveMasterKey,
    header: &CarrencHeader,
    expected_plaintext_sha256_hex: &str,
    expected_plaintext_total_bytes: u64,
) -> std::result::Result<CarrencFrameDecryptor, (&'static str, String, u16)> {
    let decryptor = CarrencFrameDecryptor::new(master_key, header.clone())
        .map_err(|err| ("key_header_mismatch", err.to_string(), 409))?;
    decryptor
        .verify_header_for(
            master_key,
            expected_plaintext_sha256_hex,
            expected_plaintext_total_bytes,
        )
        .map_err(|err| ("header_binding_mismatch", err.to_string(), 409))?;
    Ok(decryptor)
}

enum ActiveMultipart {
    /// Storage-enforced create-only S3 `SigV4` multipart (`CompleteMultipartUpload`
    /// with `If-None-Match: *`).
    S3 {
        creds: R2S3Credentials,
        upload_id: String,
        parts: Vec<CompletedPart>,
    },
    /// Worker binding multipart (local Miniflare fallback when S3 credentials are absent;
    /// retains `MultipartUpload` handle across `complete()` so failure always aborts).
    Binding {
        upload: MultipartUpload,
        parts: Vec<UploadedPart>,
    },
}

/// Create-only R2 ciphertext sink (`R1`, `E1`, `E3`).
pub struct R2CiphertextSink<'a> {
    bucket: &'a Bucket,
    s3_creds: Option<R2S3Credentials>,
    allow_local_binding_fallback: bool,
    grant_expires_at_ms: u64,
    key: String,
    expected_encoded_bytes: u64,
    part_size_bytes: usize,
    multipart: Option<ActiveMultipart>,
    single_put_buf: Option<Vec<u8>>,
    active_part: Option<(u16, StreamingPart)>,
    committed_etag: Option<String>,
}

impl<'a> R2CiphertextSink<'a> {
    /// Creates a create-only ciphertext sink targeting `key`.
    #[must_use]
    pub fn new(
        bucket: &'a Bucket,
        s3_creds: Option<R2S3Credentials>,
        allow_local_binding_fallback: bool,
        grant_expires_at_ms: u64,
        key: String,
        expected_encoded_bytes: u64,
        part_size_bytes: usize,
    ) -> Self {
        Self {
            bucket,
            s3_creds,
            allow_local_binding_fallback,
            grant_expires_at_ms,
            key,
            expected_encoded_bytes,
            part_size_bytes,
            multipart: None,
            single_put_buf: None,
            active_part: None,
            committed_etag: None,
        }
    }

    fn check_grant_not_expired(&self, phase: &str) -> Result<(), StreamSealError> {
        check_seal_grant_deadline(
            worker::Date::now().as_millis(),
            self.grant_expires_at_ms,
            phase,
        )
    }

    /// Returns the committed R2 `ETag` observed after create-only publication.
    #[must_use]
    pub fn committed_etag(&self) -> Option<&str> {
        self.committed_etag.as_deref()
    }

    fn is_single_part(&self) -> bool {
        self.expected_encoded_bytes <= R2_LEGACY_CIPHERTEXT_PART_BYTES_MAX
            && self.expected_encoded_bytes <= self.part_size_bytes as u64
    }

    // UploadPart authenticates the signed target and length. A native full
    // readback binds the committed multipart bytes to the SHA-256 in the receipt.
    #[expect(
        clippy::too_many_lines,
        reason = "both signed S3 and binding readback enforce exact length, ETag, digest and deadline"
    )]
    async fn verify_completed_multipart(
        &self,
        etag: &str,
        expected_sha256: &str,
    ) -> Result<(), StreamSealError> {
        // The independently bounded single PUT computes and signs the whole
        // object checksum before R2 accepts it. Every multipart path, including
        // the local R2 binding fallback, requires independent pinned read-back.
        if self.is_single_part() {
            return Ok(());
        }
        let Some(creds) = self.s3_creds.as_ref() else {
            let object = await_within_grant_deadline(
                self.grant_expires_at_ms,
                "opening binding ciphertext read-back",
                self.bucket
                    .get(&self.key)
                    .only_if(Conditional {
                        etag_matches: Some(etag.to_owned()),
                        ..Default::default()
                    })
                    .execute(),
            )
            .await
            .map_err(StreamSealError)?
            .map_err(|_| StreamSealError("binding ciphertext read-back failed".into()))?
            .ok_or_else(|| StreamSealError("binding ciphertext read-back missing".into()))?;
            if object.size() != self.expected_encoded_bytes
                || normalize_r2_etag(&object.etag()).as_deref() != Some(etag)
            {
                return Err(StreamSealError(
                    "binding ciphertext read-back identity changed".into(),
                ));
            }
            let body = object.body().ok_or_else(|| {
                StreamSealError("binding ciphertext read-back missing body".into())
            })?;
            let ResponseBody::Stream(body) = body.response_body().map_err(|_| {
                StreamSealError("binding ciphertext read-back stream unavailable".into())
            })?
            else {
                return Err(StreamSealError(
                    "binding ciphertext read-back not a stream".into(),
                ));
            };
            if hash_exact_body(
                &body,
                self.expected_encoded_bytes,
                self.grant_expires_at_ms,
                10_000,
            )
            .await?
                != expected_sha256
            {
                return Err(StreamSealError(
                    "R2 committed ciphertext SHA-256 disagreed with the seal".into(),
                ));
            }
            return Ok(());
        };
        let request = build_s3_request(
            creds,
            &self.key,
            &S3Operation::GetObjectIfMatch {
                etag: etag.to_owned(),
                range: None,
            },
            None,
        )?;
        let controller = AbortController::default();
        let signal = controller.signal();
        let verify = async {
            let response = Fetch::Request(request)
                .send_with_signal(&signal)
                .await
                .map_err(|error| {
                    StreamSealError(format!("R2 committed-object readback failed: {error}"))
                })?;
            let returned_etag = response
                .headers()
                .get("etag")
                .ok()
                .flatten()
                .and_then(|value| normalize_r2_etag(&value));
            let length = response
                .headers()
                .get("content-length")
                .ok()
                .flatten()
                .and_then(|value| value.parse::<u64>().ok());
            if response.status_code() != 200
                || returned_etag.as_deref() != Some(etag)
                || length != Some(self.expected_encoded_bytes)
            {
                return Err(StreamSealError(
                    "R2 readback status, ETag or encoded length disagreed with completed object"
                        .to_owned(),
                ));
            }
            let ResponseBody::Stream(body) = response.body() else {
                return Err(StreamSealError(
                    "R2 readback omitted ciphertext body stream".to_owned(),
                ));
            };
            if hash_exact_body(
                body,
                self.expected_encoded_bytes,
                self.grant_expires_at_ms,
                10_000,
            )
            .await?
                != expected_sha256
            {
                return Err(StreamSealError(
                    "R2 committed ciphertext SHA-256 disagreed with the seal".to_owned(),
                ));
            }
            Ok(())
        };
        let result = await_within_grant_deadline(
            self.grant_expires_at_ms,
            "R2 committed-object readback",
            verify,
        )
        .await
        .map_err(StreamSealError)
        .and_then(std::convert::identity);
        if result.is_err() {
            controller.abort();
        }
        result
    }

    async fn send_s3_request(
        creds: &R2S3Credentials,
        key: &str,
        operation: &S3Operation,
        body: Option<Vec<u8>>,
        grant_expires_at_ms: Option<u64>,
    ) -> Result<(u16, String, Headers), StreamSealError> {
        let now_ms = worker::Date::now().as_millis();
        if let Some(deadline) = grant_expires_at_ms {
            check_seal_grant_deadline(now_ms, deadline, "before R2 S3 mutation request")?;
        }
        let body = body.map(|bytes| worker::js_sys::Uint8Array::from(bytes.as_slice()).into());
        let req = build_s3_request(creds, key, operation, body)?;

        let (mut resp, mut abort_ctrl) = if let Some(deadline) = grant_expires_at_ms {
            let pre_send_now = worker::Date::now().as_millis();
            check_seal_grant_deadline(pre_send_now, deadline, "immediately before R2 S3 fetch")?;
            let remaining_ms = deadline.saturating_sub(pre_send_now).max(1);
            let ctrl = AbortController::default();
            let signal = ctrl.signal();
            let fetch_req = Fetch::Request(req);
            let mut send_fut = Box::pin(fetch_req.send_with_signal(&signal));
            let timeout_fut = Box::pin(Delay::from(Duration::from_millis(remaining_ms)));
            match select(send_fut.as_mut(), timeout_fut).await {
                Either::Left((res, _)) => {
                    let r =
                        res.map_err(|err| StreamSealError(format!("R2 S3 fetch error: {err}")))?;
                    (r, Some(ctrl))
                }
                Either::Right(((), _)) => {
                    ctrl.abort();
                    return Err(StreamSealError(
                        "attempt_grant_expired: Control seal grant expired during R2 S3 request"
                            .to_owned(),
                    ));
                }
            }
        } else {
            let r = Fetch::Request(req)
                .send()
                .await
                .map_err(|err| StreamSealError(format!("R2 S3 fetch error: {err}")))?;
            (r, None)
        };

        let status = resp.status_code();
        let resp_headers = resp.headers().clone();
        let mut out = Vec::new();
        if let Ok(mut stream) = resp.stream() {
            loop {
                let next_item = if let Some(deadline) = grant_expires_at_ms {
                    let read_now = worker::Date::now().as_millis();
                    if read_now >= deadline {
                        if let Some(ctrl) = abort_ctrl.take() {
                            ctrl.abort();
                        }
                        return Err(StreamSealError(
                            "attempt_grant_expired: Control seal grant expired while reading R2 S3 response"
                                .to_owned(),
                        ));
                    }
                    let remaining_ms = deadline.saturating_sub(read_now).max(1);
                    let next_fut = stream.next();
                    let timeout_fut = Box::pin(Delay::from(Duration::from_millis(remaining_ms)));
                    match select(next_fut, timeout_fut).await {
                        Either::Left((item, _)) => item,
                        Either::Right(((), _)) => {
                            if let Some(ctrl) = abort_ctrl.take() {
                                ctrl.abort();
                            }
                            return Err(StreamSealError(
                                "attempt_grant_expired: Control seal grant expired while reading R2 S3 response"
                                    .to_owned(),
                            ));
                        }
                    }
                } else {
                    stream.next().await
                };
                match next_item {
                    None => break,
                    Some(Ok(chunk)) => {
                        if out.len().saturating_add(chunk.len()) > MAX_S3_RESPONSE_BODY_BYTES {
                            if let Some(ctrl) = abort_ctrl.take() {
                                ctrl.abort();
                            }
                            return Err(StreamSealError(format!(
                                "R2 S3 response body exceeded {MAX_S3_RESPONSE_BODY_BYTES} byte cap"
                            )));
                        }
                        out.extend_from_slice(&chunk);
                    }
                    Some(Err(err)) => {
                        return Err(StreamSealError(format!(
                            "R2 S3 response stream read error: {err}"
                        )));
                    }
                }
            }
        }
        let text = String::from_utf8_lossy(&out).into_owned();
        Ok((status, text, resp_headers))
    }
}

fn build_s3_request(
    creds: &R2S3Credentials,
    key: &str,
    operation: &S3Operation,
    body: Option<JsValue>,
) -> Result<Request, StreamSealError> {
    let signed = sign_s3_operation(
        creds,
        key,
        operation,
        worker::Date::now().as_millis(),
        S3Bounds::protocol_maximum(),
    )
    .map_err(|msg| StreamSealError(format!("R2 S3 SigV4 sign failed: {msg}")))?;
    let method = Method::from(operation.method().to_owned());
    let headers = Headers::new();
    for (name, value) in &signed.headers {
        headers
            .set(name, value)
            .map_err(|err| StreamSealError(format!("R2 S3 header error: {err}")))?;
    }
    let mut init = RequestInit::new();
    init.with_method(method)
        .with_headers(headers)
        .with_redirect(RequestRedirect::Manual)
        .with_body(body);
    Request::new_with_init(&signed.url, &init)
        .map_err(|err| StreamSealError(format!("R2 S3 request build error: {err}")))
}

impl R2CiphertextSink<'_> {
    async fn ensure_started(&mut self) -> Result<(), StreamSealError> {
        self.check_grant_not_expired("before R2 sink start")?;
        if self.is_single_part() {
            if self.single_put_buf.is_none() {
                let cap = usize::try_from(self.expected_encoded_bytes)
                    .map_err(|_| StreamSealError("single-part size exceeds usize".to_owned()))?;
                self.single_put_buf = Some(Vec::with_capacity(cap));
            }
            return Ok(());
        }
        if self.multipart.is_some() {
            return Ok(());
        }

        // Fail fast if an object already exists at this attempt-unique key (E1/R1).
        // R8-M1: Bound the prerequisite HEAD against the remaining grant lifetime and
        // prefer abortable S3 SigV4 HEAD whenever S3 credentials are configured.
        if let Some(creds) = self.s3_creds.clone() {
            let (head_status, head_body, _) = Self::send_s3_request(
                &creds,
                &self.key,
                &S3Operation::HeadObject,
                None,
                Some(self.grant_expires_at_ms),
            )
            .await?;
            if head_status == 200 {
                return Err(StreamSealError(
                    "ciphertext object already exists (create-only precondition failed)".to_owned(),
                ));
            }
            if head_status != 404 {
                return Err(StreamSealError(format!(
                    "R2 S3 prerequisite HEAD returned HTTP {head_status}: {head_body}"
                )));
            }
            // R7-H6: Re-check grant deadline AFTER awaiting R2 HEAD and immediately BEFORE
            // starting a new multipart upload mutation!
            self.check_grant_not_expired("after R2 S3 head before multipart start")?;
            let (status, body, _) = Self::send_s3_request(
                &creds,
                &self.key,
                &S3Operation::CreateMultipartUpload {
                    conditional_create: ConditionalCreate::DeferredToComplete,
                },
                None,
                Some(self.grant_expires_at_ms),
            )
            .await?;
            if !(200..300).contains(&status) {
                return Err(StreamSealError(format!(
                    "R2 S3 CreateMultipartUpload returned HTTP {status}: {body}"
                )));
            }
            let upload_id = parse_create_multipart_upload_id(body.as_bytes()).map_err(|_| {
                StreamSealError("R2 S3 CreateMultipartUpload response missing UploadId".to_owned())
            })?;
            self.multipart = Some(ActiveMultipart::S3 {
                creds,
                upload_id,
                parts: Vec::new(),
            });
            return Ok(());
        }

        if !self.allow_local_binding_fallback {
            return Err(StreamSealError(
                "s3_create_only_credentials_required: create-only R2 sealing requires S3 SigV4 credentials"
                    .to_owned(),
            ));
        }
        if await_within_grant_deadline(
            self.grant_expires_at_ms,
            "R2 ciphertext prerequisite HEAD",
            self.bucket.head(&self.key),
        )
        .await
        .map_err(StreamSealError)?
        .map_err(|err| StreamSealError(format!("R2 ciphertext head failed: {err}")))?
        .is_some()
        {
            return Err(StreamSealError(
                "ciphertext object already exists (create-only precondition failed)".to_owned(),
            ));
        }
        // R7-H6: Re-check grant deadline AFTER awaiting R2 HEAD and immediately BEFORE
        // starting a new multipart upload mutation!
        self.check_grant_not_expired("before R2 binding create_multipart_upload")?;
        let mp = await_within_grant_deadline(
            self.grant_expires_at_ms,
            "R2 binding create_multipart_upload",
            self.bucket.create_multipart_upload(&self.key).execute(),
        )
        .await
        .map_err(StreamSealError)?
        .map_err(|err| StreamSealError(format!("R2 create_multipart_upload failed: {err}")))?;
        self.multipart = Some(ActiveMultipart::Binding {
            upload: mp,
            parts: Vec::new(),
        });
        Ok(())
    }
}

impl CiphertextMultipartSink for R2CiphertextSink<'_> {
    async fn begin_part(&mut self, part_number: u16, length: usize) -> Result<(), StreamSealError> {
        self.check_grant_not_expired("before opening R2 part")?;
        self.ensure_started().await?;
        self.check_grant_not_expired("after R2 upload start")?;
        if self.is_single_part() {
            return Ok(());
        }
        let verify_part_md5 = self.part_size_bytes as u64 <= R2_LEGACY_CIPHERTEXT_PART_BYTES_MAX;
        let part = match self.multipart.as_ref() {
            Some(ActiveMultipart::S3 {
                creds, upload_id, ..
            }) => StreamingPart::new(
                length,
                self.grant_expires_at_ms,
                verify_part_md5,
                |body, signal| {
                    let request = build_s3_request(
                        creds,
                        &self.key,
                        &S3Operation::UploadPart {
                            upload_id: upload_id.clone(),
                            part_number,
                            content_length: length as u64,
                            checksum_sha256: None,
                            content_md5: None,
                        },
                        Some(body.into()),
                    )?;
                    Ok(Box::pin(async move {
                        let response = Fetch::Request(request)
                            .send_with_signal(&signal)
                            .await
                            .map_err(|error| {
                                StreamSealError(format!("R2 UploadPart request failed: {error}"))
                            })?;
                        let status = response.status_code();
                        if status != 200 {
                            return Err(StreamSealError(format!(
                                "R2 UploadPart returned HTTP {status}"
                            )));
                        }
                        response
                            .headers()
                            .get("etag")
                            .ok()
                            .flatten()
                            .ok_or_else(|| {
                                StreamSealError("R2 UploadPart response missing ETag".to_owned())
                            })
                    }))
                },
            )?,
            Some(ActiveMultipart::Binding { upload, .. }) => {
                let uploader = self
                    .bucket
                    .resume_multipart_upload(&self.key, upload.upload_id().await)
                    .map_err(|error| {
                        StreamSealError(format!("R2 binding resume failed: {error}"))
                    })?;
                StreamingPart::new(
                    length,
                    self.grant_expires_at_ms,
                    verify_part_md5,
                    |body, _| {
                        Ok(Box::pin(async move {
                            uploader
                                .upload_part(part_number, body)
                                .await
                                .map(|part| part.etag())
                                .map_err(|error| {
                                    StreamSealError(format!(
                                        "R2 binding UploadPart failed: {error}"
                                    ))
                                })
                        }))
                    },
                )?
            }
            None => return Err(StreamSealError("multipart upload not started".to_owned())),
        };
        self.active_part = Some((part_number, part));
        Ok(())
    }

    async fn write_part_chunk(&mut self, bytes: &[u8]) -> Result<(), StreamSealError> {
        self.check_grant_not_expired("before writing R2 part data")?;
        if let Some(buf) = self.single_put_buf.as_mut() {
            if (buf.len() + bytes.len()) as u64 > self.expected_encoded_bytes {
                return Err(StreamSealError(
                    "single-part ciphertext byte count exceeds limit".to_owned(),
                ));
            }
            buf.extend_from_slice(bytes);
            return Ok(());
        }
        let (_, part) = self
            .active_part
            .as_mut()
            .ok_or_else(|| StreamSealError("R2 part is not open".to_owned()))?;
        part.write(bytes).await
    }

    #[cfg(target_arch = "wasm32")]
    async fn write_native_part_chunk(
        &mut self,
        bytes: &[u8],
        native: worker::js_sys::Uint8Array,
    ) -> Result<(), StreamSealError> {
        self.check_grant_not_expired("before writing native R2 part data")?;
        if self.single_put_buf.is_some() {
            // Retain the independently bounded single PUT checksum path.
            return self.write_part_chunk(bytes).await;
        }
        if native.length() as usize != bytes.len() {
            return Err(StreamSealError(
                "native ciphertext view length disagreed with seal".into(),
            ));
        }
        let (_, part) = self
            .active_part
            .as_mut()
            .ok_or_else(|| StreamSealError("no active R2 part".into()))?;
        part.write_js(native).await
    }

    async fn finish_part(&mut self) -> Result<(), StreamSealError> {
        if self.is_single_part() {
            return Ok(());
        }
        let (number, part) = self
            .active_part
            .as_mut()
            .ok_or_else(|| StreamSealError("R2 part is not open".to_owned()))?;
        let etag = part.finish().await?;
        let number = *number;
        self.active_part = None;
        match self.multipart.as_mut() {
            Some(ActiveMultipart::S3 { parts, .. }) => parts.push(CompletedPart { number, etag }),
            Some(ActiveMultipart::Binding { parts, .. }) => {
                parts.push(UploadedPart::new(number, etag));
            }
            None => return Err(StreamSealError("multipart upload not started".to_owned())),
        }
        Ok(())
    }

    #[expect(
        clippy::too_many_lines,
        reason = "handles abortable create-only S3 single-PUT, S3 If-None-Match multipart, and deadline-bounded local binding fallback with resume-abort"
    )]
    async fn complete(&mut self) -> Result<(), StreamSealError> {
        self.check_grant_not_expired("before R2 complete")?;
        if self.is_single_part() {
            let bytes = self
                .single_put_buf
                .take()
                .ok_or_else(|| StreamSealError("single-part buffer missing".to_owned()))?;
            if u64::try_from(bytes.len()).unwrap_or(u64::MAX) != self.expected_encoded_bytes {
                return Err(StreamSealError(
                    "single-part ciphertext byte count mismatch".to_owned(),
                ));
            }
            let sha_bytes: [u8; 32] = Sha256::digest(&bytes).into();
            self.check_grant_not_expired("before R2 single-part put")?;
            // R8-H4: Use a deadline-bound, AbortController-abortable conditional S3 PUT
            // preserving BOTH create-only `If-None-Match: *` and `x-amz-checksum-sha256`
            // whenever S3 credentials are configured; timeout fails closed as an ambiguous
            // write for the existing late-write sweep.
            if let Some(creds) = self.s3_creds.clone() {
                let (status, body, headers) = Self::send_s3_request(
                    &creds,
                    &self.key,
                    &S3Operation::PutObjectCreateOnly {content_length:bytes.len() as u64,checksum_sha256:Some(sha_bytes),content_md5:None},
                    Some(bytes),
                    Some(self.grant_expires_at_ms),
                )
                .await
                .map_err(|err| {
                    if err.0.contains("attempt_grant_expired") {
                        StreamSealError(format!(
                            "{} (ambiguous single-part ciphertext PUT; eligible for late-write sweep)",
                            err.0
                        ))
                    } else {
                        err
                    }
                })?;
                if status == 412 {
                    return Err(StreamSealError(
                        "ciphertext object already exists (S3 PutObject If-None-Match 412)"
                            .to_owned(),
                    ));
                }
                if !(200..300).contains(&status) {
                    return Err(StreamSealError(format!(
                        "R2 S3 single-part PutObject returned HTTP {status}: {body}"
                    )));
                }
                let raw_etag = headers.get("etag").ok().flatten().ok_or_else(|| {
                    StreamSealError("R2 S3 single-part PutObject response missing ETag".to_owned())
                })?;
                // R11-M7: Normalize S3 quoted HTTP ETag (`"hex"`) to bare R2 binding
                // representation (`hex`) before signing receipts or returning to Control/movers!
                let etag = normalize_r2_etag(&raw_etag).ok_or_else(|| {
                    StreamSealError(
                        "R2 S3 single-part PutObject response had empty ETag".to_owned(),
                    )
                })?;
                self.check_grant_not_expired("after R2 S3 single-part put")?;
                self.committed_etag = Some(etag);
                return Ok(());
            }

            if !self.allow_local_binding_fallback {
                return Err(StreamSealError(
                    "s3_create_only_credentials_required: abortable create-only single-part R2 sealing requires S3 SigV4 credentials"
                        .to_owned(),
                ));
            }
            let cond = Conditional {
                etag_matches: None,
                etag_does_not_match: Some("*".to_owned()),
                uploaded_before: None,
                uploaded_after: None,
            };
            let result = await_within_grant_deadline(
                self.grant_expires_at_ms,
                "R2 binding single-part PUT (ambiguous write; eligible for late-write sweep)",
                self.bucket
                    .put(&self.key, bytes)
                    .only_if(cond)
                    .sha256(sha_bytes.to_vec())
                    .execute(),
            )
            .await
            .map_err(StreamSealError)?
            .map_err(|err| StreamSealError(format!("R2 create-only put failed: {err}")))?;
            let Some(obj) = result else {
                return Err(StreamSealError(
                    "ciphertext object already exists (create-only precondition failed)".to_owned(),
                ));
            };
            self.check_grant_not_expired("after R2 binding single-part put")?;
            self.committed_etag = Some(obj.etag());
            return Ok(());
        }

        // For S3 multipart, borrow self.multipart without taking so abort() keeps upload_id
        // if CompleteMultipartUpload returns 412 or an I/O error!
        if let Some(ActiveMultipart::S3 {
            creds,
            upload_id,
            parts,
        }) = self.multipart.as_ref()
        {
            let xml = build_completion_xml(parts)
                .map_err(|_| StreamSealError("invalid R2 completion manifest".into()))?;
            let body_sha256 = Sha256::digest(xml.as_bytes()).into();
            let (status, body, headers) = Self::send_s3_request(
                creds,
                &self.key,
                &S3Operation::CompleteMultipartUpload {
                    upload_id: upload_id.clone(),
                    body_sha256: Some(body_sha256),
                },
                Some(xml.into_bytes()),
                Some(self.grant_expires_at_ms),
            )
            .await
            .map_err(|error| {
                StreamSealError(format!("ciphertext_commit_ambiguous: {}", error.0))
            })?;
            if status == 412 {
                return Err(StreamSealError(
                    "ciphertext object already exists (S3 CompleteMultipartUpload If-None-Match 412)"
                        .to_owned(),
                ));
            }
            let raw_etag = multipart_completion_etag(status,&body)?
                .or_else(|| headers.get("etag").ok().flatten())
                .ok_or_else(|| {
                    StreamSealError(
                        "ciphertext_commit_ambiguous: R2 CompleteMultipartUpload response missing ETag".to_owned(),
                    )
                })?;
            let etag = normalize_r2_etag(&raw_etag).ok_or_else(|| {
                StreamSealError("ciphertext_commit_ambiguous: R2 CompleteMultipartUpload response had empty ETag".to_owned())
            })?;
            self.committed_etag = Some(etag);
            self.multipart = None;
            return Ok(());
        }

        // Local Miniflare Worker binding fallback: check absence before completing, and
        // capture upload_id so a failed complete() can still resume and abort cleanly!
        if await_within_grant_deadline(
            self.grant_expires_at_ms,
            "R2 pre-complete HEAD",
            self.bucket.head(&self.key),
        )
        .await
        .map_err(StreamSealError)?
        .map_err(|err| StreamSealError(format!("R2 pre-complete head failed: {err}")))?
        .is_some()
        {
            return Err(StreamSealError(
                "ciphertext object already exists (create-only precondition failed)".to_owned(),
            ));
        }
        // R7-H6: Re-check grant deadline AFTER awaiting pre-complete HEAD and immediately
        // BEFORE taking the handle and dispatching binding `complete()`!
        self.check_grant_not_expired("after pre-complete head before R2 multipart complete")?;
        let Some(ActiveMultipart::Binding { upload, parts }) = self.multipart.take() else {
            return Err(StreamSealError("multipart handle missing".to_owned()));
        };
        let upload_id = upload.upload_id().await;
        match await_within_grant_deadline(
            self.grant_expires_at_ms,
            "R2 binding multipart complete",
            upload.complete(parts),
        )
        .await
        {
            Ok(Ok(obj)) => {
                self.committed_etag = Some(obj.etag());
                Ok(())
            }
            Ok(Err(err)) => {
                if let Ok(resumed) = self.bucket.resume_multipart_upload(&self.key, upload_id) {
                    let abort_deadline_ms =
                        multipart_abort_cleanup_deadline_ms(worker::Date::now().as_millis());
                    let _ = await_within_grant_deadline(
                        abort_deadline_ms,
                        "R2 binding multipart resume abort cleanup",
                        resumed.abort(),
                    )
                    .await;
                }
                Err(StreamSealError(format!(
                    "R2 complete_multipart_upload failed: {err}"
                )))
            }
            Err(expired_msg) => {
                if let Ok(resumed) = self.bucket.resume_multipart_upload(&self.key, upload_id) {
                    let abort_deadline_ms =
                        multipart_abort_cleanup_deadline_ms(worker::Date::now().as_millis());
                    let _ = await_within_grant_deadline(
                        abort_deadline_ms,
                        "R2 binding multipart resume abort cleanup",
                        resumed.abort(),
                    )
                    .await;
                }
                Err(StreamSealError(expired_msg))
            }
        }
    }

    async fn abort(&mut self) {
        self.active_part = None;
        self.single_put_buf = None;
        if let Some(active) = self.multipart.take() {
            // R9-M6: Bound best-effort multipart cleanup to a short independent deadline
            // so a stalled R2 abort never indefinitely delays the grant-timeout response;
            // unresolved uploads remain eligible for later lifecycle/GC cleanup.
            let abort_deadline_ms =
                multipart_abort_cleanup_deadline_ms(worker::Date::now().as_millis());
            match active {
                ActiveMultipart::S3 {
                    creds, upload_id, ..
                } => {
                    let _ = Self::send_s3_request(
                        &creds,
                        &self.key,
                        &S3Operation::AbortMultipartUpload { upload_id },
                        None,
                        Some(abort_deadline_ms),
                    )
                    .await;
                }
                ActiveMultipart::Binding { upload, .. } => {
                    let _ = await_within_grant_deadline(
                        abort_deadline_ms,
                        "R2 binding multipart abort cleanup",
                        upload.abort(),
                    )
                    .await;
                }
            }
        }
    }
}

/// Output of a completed create-only fused `CARRENC1` seal-encrypt run.
pub struct SealedR2Output {
    /// Fused stream receipt containing verified `CARRPKV2` seal and `CARRENC1` digest.
    pub receipt: FusedSealEncryptReceipt,
    /// Exact committed R2 `ETag` observed after create-only completion.
    pub committed_etag: String,
}

#[cfg(target_arch = "wasm32")]
struct DeadlineSealCipher {
    cipher: WebCryptoCarrencCipher,
    grant_expires_at_ms: u64,
}

#[cfg(target_arch = "wasm32")]
impl CarrencFrameCipher for DeadlineSealCipher {
    async fn encrypt_frame(
        &self,
        spec: &CarrencFrameEncryptSpec,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, StreamSealError> {
        streaming_io::within_stream_progress(
            self.grant_expires_at_ms,
            "encrypting a CARRENC1 frame",
            self.cipher.encrypt_frame(spec, plaintext),
        )
        .await?
    }

    async fn encrypt_verified_frame(
        &self,
        frame: &VerifiedSealFrame,
    ) -> Result<Vec<u8>, StreamSealError> {
        streaming_io::within_stream_progress(
            self.grant_expires_at_ms,
            "encrypting a CARRENC1 frame",
            self.cipher.encrypt_verified_frame(frame),
        )
        .await?
    }

    async fn encrypt_verified_frame_for_sink(
        &self,
        frame: &VerifiedSealFrame,
    ) -> Result<carrack_cf_data_plane::carrenc1_webcrypto::EncryptedFrameBytes, StreamSealError>
    {
        streaming_io::within_stream_progress(
            self.grant_expires_at_ms,
            "encrypting a CARRENC1 frame",
            self.cipher.encrypt_verified_frame_for_sink(frame),
        )
        .await?
    }
}

/// Executes the fused single-pass `CARRPKV2` seal + `CARRENC1` hardware `WebCrypto`
/// encryption directly from `V2_STAGING_R2` (pinned by `staging_etag`) into
/// `V2_CIPHERTEXT_R2` (create-only).
///
/// # Errors
///
/// Returns `(error_code, message, http_status)` on staging `ETag` mismatch,
/// create-only collision, manifest/frame mismatch, or R2 I/O error.
#[expect(
    clippy::too_many_arguments,
    clippy::too_many_lines,
    reason = "binds staging source, create-only ciphertext destination, S3 creds, expiry checks, master key, frozen manifest, verified seal, and bounded limits"
)]
pub async fn run_r2_fused_seal_encrypt(
    staging_bucket: &Bucket,
    staging_key: &str,
    staging_etag: &str,
    ciphertext_bucket: &Bucket,
    ciphertext_s3_creds: Option<R2S3Credentials>,
    allow_local_binding_fallback: bool,
    grant_expires_at_ms: u64,
    ciphertext_key: &str,
    master_key: &ArchiveMasterKey,
    object_kind: &str,
    manifest: FrozenPackManifest,
    source_seal: VerifiedSourceSeal,
    max_pack_bytes: u64,
    max_footer_bytes: u64,
    part_size_bytes: usize,
) -> std::result::Result<SealedR2Output, (&'static str, String, u16)> {
    let expected_encoded_bytes = carrenc1_encoded_bytes(manifest.expected_pack_bytes)
        .map_err(|err| ("invalid_pack_size", err.to_string(), 400))?;
    if worker::Date::now().as_millis() >= grant_expires_at_ms {
        return Err((
            "attempt_grant_expired",
            "Control seal grant expired before starting R2 seal-encrypt".to_owned(),
            403,
        ));
    }
    if ciphertext_s3_creds.is_none() && !allow_local_binding_fallback {
        return Err((
            "s3_create_only_credentials_required",
            "Abortable create-only R2 sealing requires configured S3 SigV4 credentials".to_owned(),
            503,
        ));
    }

    let cond = Conditional {
        etag_matches: Some(staging_etag.to_owned()),
        etag_does_not_match: None,
        uploaded_before: None,
        uploaded_after: None,
    };
    let staging_obj = await_within_grant_deadline(
        grant_expires_at_ms,
        "R2 staging GET",
        staging_bucket.get(staging_key).only_if(cond).execute(),
    )
    .await
    .map_err(|msg| ("attempt_grant_expired", msg, 409))?
    .map_err(|err| ("staging_read_failed", err.to_string(), 502))?
    .ok_or_else(|| {
        (
            "staging_object_missing_or_drifted",
            "Staging object missing or ETag no longer matches pinned staging_etag".to_owned(),
            409,
        )
    })?;
    if staging_obj.size() != manifest.expected_pack_bytes {
        return Err((
            "staging_size_mismatch",
            format!(
                "Staging object size {} disagrees with frozen manifest expected_pack_bytes {}",
                staging_obj.size(),
                manifest.expected_pack_bytes
            ),
            409,
        ));
    }
    let body = staging_obj.body().ok_or_else(|| {
        (
            "staging_etag_precondition_failed",
            "Staging object body omitted (ETag precondition failed)".to_owned(),
            409,
        )
    })?;
    let stream = body
        .response_body()
        .map_err(|err| ("staging_stream_failed", err.to_string(), 502))?;
    let ResponseBody::Stream(stream) = stream else {
        return Err((
            "staging_stream_failed",
            "R2 staging response omitted its stream".to_owned(),
            502,
        ));
    };
    let mut source =
        PinnedStagingSource::new(&stream, grant_expires_at_ms, manifest.expected_pack_bytes)
            .map_err(|error| {
                if error.0.contains("attempt_grant_expired") {
                    seal_encrypt_error(error)
                } else {
                    ("staging_stream_failed", error.0, 502)
                }
            })?;
    let mut sink = R2CiphertextSink::new(
        ciphertext_bucket,
        ciphertext_s3_creds,
        allow_local_binding_fallback,
        grant_expires_at_ms,
        ciphertext_key.to_owned(),
        expected_encoded_bytes,
        part_size_bytes,
    );

    #[cfg(target_arch = "wasm32")]
    let receipt = seal_and_encrypt_pack_stream(
        master_key,
        object_kind,
        manifest,
        source_seal,
        max_pack_bytes,
        max_footer_bytes,
        part_size_bytes,
        &mut source,
        &mut sink,
        async |session| {
            let cipher = streaming_io::within_stream_progress(
                grant_expires_at_ms,
                "importing the CARRENC1 key",
                WebCryptoCarrencCipher::import_from_session(session),
            )
            .await??;
            Ok(DeadlineSealCipher {
                cipher,
                grant_expires_at_ms,
            })
        },
    )
    .await;

    #[cfg(not(target_arch = "wasm32"))]
    let receipt = seal_and_encrypt_pack_stream(
        master_key,
        object_kind,
        manifest,
        source_seal,
        max_pack_bytes,
        max_footer_bytes,
        part_size_bytes,
        &mut source,
        &mut sink,
        async |session| Ok(NativeCarrencCipher::from_session(session)),
    )
    .await;

    let receipt = receipt.map_err(seal_encrypt_error)?;
    let committed_etag = sink.committed_etag().map(str::to_owned).ok_or_else(|| {
        (
            "ciphertext_etag_missing",
            "Ciphertext sink completed without returning committed ETag".to_owned(),
            500,
        )
    })?;
    sink.verify_completed_multipart(&committed_etag, &receipt.cipher_sha256)
        .await
        .map_err(|error| ("ciphertext_commit_ambiguous", error.0, 409))?;
    Ok(SealedR2Output {
        receipt,
        committed_etag,
    })
}

/// Source backend for routine restore decryption (`D6`).
pub enum CiphertextRestoreSource<'a> {
    /// Committed R2 ciphertext object pinned strictly by `ciphertext_etag`.
    R2 {
        /// Bound `V2_CIPHERTEXT_R2` bucket.
        bucket: &'a Bucket,
        /// Exact ciphertext R2 object key.
        key: &'a str,
        /// Exact committed R2 `ETag` applied via `only_if` on every range read.
        committed_etag: &'a str,
    },
    /// Authorized signed cloud-drive ciphertext URL (used after R2 temporary copy retires).
    SignedHttpUrl {
        /// Pre-validated signed provider download URL (`redirect: Manual`, `206` Range GET).
        url: &'a str,
    },
}

type DecryptError = (&'static str, String, u16);

fn read_error(msg: impl Into<String>) -> DecryptError {
    ("ciphertext_read_failed", msg.into(), 502)
}

// The HTTP controller remains owned for the whole lazy body. Dropping the
// reader on a failed frame, grant expiry or disconnected client cancels it.
struct CiphertextSpanReader {
    reader: ExactByobReader,
    controller: Option<AbortController>,
}

impl Drop for CiphertextSpanReader {
    fn drop(&mut self) {
        if let Some(controller) = self.controller.take() {
            controller.abort();
        }
    }
}

fn exact_content_range(raw: Option<&str>, offset: u64, length: u64, total: u64) -> bool {
    length > 0
        && offset.checked_add(length).is_some_and(|end| {
            end <= total
                && raw.is_some_and(|value| {
                    value.trim() == format!("bytes {offset}-{}/{total}", end - 1)
                })
        })
}

#[expect(
    clippy::too_many_lines,
    reason = "one contiguous exact R2 or HTTP span with explicit range, body and abort validation"
)]
async fn open_ciphertext_span(
    source: &CiphertextRestoreSource<'_>,
    offset: u64,
    length: u64,
    expected_encoded: u64,
    deadline: u64,
) -> std::result::Result<CiphertextSpanReader, DecryptError> {
    if length == 0
        || offset
            .checked_add(length)
            .is_none_or(|end| end > expected_encoded)
        || expected_encoded > 9_007_199_254_740_991
    {
        return Err((
            "invalid_range",
            "Invalid ciphertext span geometry".into(),
            400,
        ));
    }
    check_decrypt_grant_deadline(
        worker::Date::now().as_millis(),
        deadline,
        "before opening ciphertext span",
    )?;
    let (stream, controller) = match source {
        CiphertextRestoreSource::R2 {
            bucket,
            key,
            committed_etag,
        } => {
            let object = await_within_grant_deadline(
                deadline,
                "opening R2 ciphertext span",
                bucket
                    .get(*key)
                    .only_if(Conditional {
                        etag_matches: Some((*committed_etag).to_owned()),
                        ..Default::default()
                    })
                    .range(Range::OffsetWithLength { offset, length })
                    .execute(),
            )
            .await
            .map_err(|msg| ("attempt_grant_expired", msg, 409))?
            .map_err(|_| read_error("R2 ciphertext GET failed"))?
            .ok_or_else(|| {
                (
                    "ciphertext_not_found_or_drifted",
                    "Ciphertext missing or ETag changed".into(),
                    409,
                )
            })?;
            if object.size() != expected_encoded
                || normalize_r2_etag(&object.etag()) != normalize_r2_etag(committed_etag)
            {
                return Err((
                    "corrupt_ciphertext",
                    "R2 ciphertext size or ETag changed".into(),
                    409,
                ));
            }
            // The R2 binding's requested offset and length are authoritative;
            // check exact total, ETag, byte count, then authenticate each frame
            // at its expected index. worker 0.8.5 Object::range() incorrectly
            // downcasts workerd's plain range object and can panic.
            let body = object.body().ok_or_else(|| {
                (
                    "ciphertext_etag_mismatch",
                    "R2 span has no body".into(),
                    409,
                )
            })?;
            let ResponseBody::Stream(stream) = body
                .response_body()
                .map_err(|_| read_error("R2 body unavailable"))?
            else {
                return Err(read_error("R2 span is not a stream"));
            };
            (stream, None)
        }
        CiphertextRestoreSource::SignedHttpUrl { url } => {
            let headers = Headers::new();
            headers
                .set("range", &format!("bytes={offset}-{}", offset + length - 1))
                .map_err(|_| read_error("Cannot set range header"))?;
            headers
                .set("accept-encoding", "identity")
                .map_err(|_| read_error("Cannot set response encoding"))?;
            let mut init = RequestInit::new();
            init.with_method(Method::Get)
                .with_headers(headers)
                .with_redirect(RequestRedirect::Manual);
            let request = Request::new_with_init(url, &init)
                .map_err(|_| read_error("Invalid ciphertext span request"))?;
            let controller = AbortController::default();
            let result = async {
                let signal = controller.signal();
                let response = await_within_grant_deadline(deadline, "opening external ciphertext span",
                    Fetch::Request(request).send_with_signal(&signal))
                    .await.map_err(|msg| ("attempt_grant_expired", msg, 409))?
                    .map_err(|_| read_error("External ciphertext GET failed"))?;
                let range = response.headers().get("content-range").map_err(|_| read_error("Invalid Content-Range"))?;
                let length_header = response.headers().get("content-length").map_err(|_| read_error("Invalid Content-Length"))?;
                let encoding = response.headers().get("content-encoding").map_err(|_| read_error("Invalid Content-Encoding"))?;
                if response.status_code() != 206
                    || !exact_content_range(range.as_deref(), offset, length, expected_encoded)
                    || length_header.as_deref().is_some_and(|value| value.parse::<u64>().ok() != Some(length))
                    || encoding.as_deref().is_some_and(|value| !value.eq_ignore_ascii_case("identity"))
                {
                    return Err(("ciphertext_range_rejected", "External ciphertext status, range, length or encoding disagreed with the pinned object".into(), 502));
                }
                let ResponseBody::Stream(stream) = response.body() else {
                    return Err(read_error("External ciphertext span omitted body"));
                };
                Ok(stream.clone())
            }.await;
            match result {
                Ok(stream) => (stream, Some(controller)),
                Err(err) => {
                    controller.abort();
                    return Err(err);
                }
            }
        }
    };
    let frame_buffer = carrack_backup_pack::CARRENC1_FRAME_PLAINTEXT_BYTES + 16;
    let reader = match ExactByobReader::new(&stream, frame_buffer, deadline, 30_000) {
        Ok(reader) => reader,
        Err(error) => {
            if let Some(controller) = controller {
                controller.abort();
            }
            return Err(read_error(error.0));
        }
    };
    Ok(CiphertextSpanReader { reader, controller })
}

async fn read_ciphertext_range(
    source: &CiphertextRestoreSource<'_>,
    offset: u64,
    length: u64,
    expected_encoded: u64,
    deadline: u64,
) -> std::result::Result<Vec<u8>, DecryptError> {
    let mut span = open_ciphertext_span(source, offset, length, expected_encoded, deadline).await?;

    let count = u32::try_from(length).map_err(|_| {
        (
            "decrypt_range_too_large",
            "Range exceeds one frame".into(),
            413,
        )
    })?;
    let body = span
        .reader
        .read_exact(count)
        .await
        .map_err(|e| read_error(e.0))?;
    span.reader.finish().await.map_err(|e| read_error(e.0))?;
    Ok(body)
}

/// Decrypted plaintext output plus authenticated header metadata.
pub struct DecryptedStreamOutput {
    /// Authenticated plaintext bytes (full object or exact requested plaintext slice).
    pub plaintext: Vec<u8>,
    /// Total plaintext byte length recorded in the verified `CARRENC1` header.
    pub plaintext_total_bytes: u64,
    /// Canonical 16-hex `key_id` bound into the `CARRENC1` header.
    pub key_id: String,
}

/// Decrypts an entire `CARRENC1` object or an exact plaintext byte range
/// `[range_start, range_end)` frame-by-frame (`<= 1 MiB` ciphertext RAM per frame)
/// using hardware `WebCrypto` AES-256-GCM on `wasm32` (`D1`, `D2`, `D6`).
///
/// - Pins EVERY R2 range read to `committed_etag`.
/// - Always authenticates `expected_plaintext_sha256_hex` and `expected_plaintext_total_bytes`.
/// - Authenticates frame 0 even for empty (`0`-byte plaintext) `CARRENC1` objects!
///
/// # Errors
///
/// Returns `(error_code, message, http_status)` on missing/drifted object, header/key
/// mismatch, range out-of-bounds, grant expiry, or AES-GCM frame authentication failure.
#[expect(
    clippy::too_many_lines,
    reason = "verifies header + incarnation, authenticates empty frame 0 or streams frame-by-frame within bounded Worker memory and grant deadline"
)]
pub async fn decrypt_ciphertext_range(
    source: &CiphertextRestoreSource<'_>,
    master_key: &ArchiveMasterKey,
    expected_plaintext_sha256_hex: &str,
    expected_plaintext_total_bytes: u64,
    range_start: Option<u64>,
    range_end: Option<u64>,
    grant_expires_at_ms: u64,
) -> std::result::Result<DecryptedStreamOutput, (&'static str, String, u16)> {
    let header_len_u64 = u64::try_from(CARRENC1_HEADER_BYTES_USIZE).unwrap_or(64);
    let grant_encoded = carrenc1_encoded_bytes(expected_plaintext_total_bytes)
        .map_err(|e| ("invalid_range", e.to_string(), 400))?;
    let header_vec = read_ciphertext_range(
        source,
        0,
        header_len_u64,
        grant_encoded,
        grant_expires_at_ms,
    )
    .await?;
    let header_arr: [u8; CARRENC1_HEADER_BYTES_USIZE] = header_vec.try_into().map_err(|_| {
        (
            "corrupt_ciphertext",
            "Short read on CARRENC1 header".to_owned(),
            409,
        )
    })?;
    let header = CarrencHeader::decode(&header_arr)
        .map_err(|err| ("corrupt_ciphertext", err.to_string(), 409))?;
    let expected_encoded = header
        .encoded_bytes()
        .map_err(|err| ("corrupt_ciphertext", err.to_string(), 409))?;

    let decryptor = verify_carrenc_header_binding(
        master_key,
        &header,
        expected_plaintext_sha256_hex,
        expected_plaintext_total_bytes,
    )?;

    let total_plain = header.plaintext_total_bytes;
    let start = range_start.unwrap_or(0);
    let end = range_end.unwrap_or(total_plain);
    if start > end || end > total_plain {
        return Err((
            "invalid_range",
            "Requested plaintext byte range is out of bounds".to_owned(),
            400,
        ));
    }
    let out_len = end - start;
    if out_len > MAX_SYNCHRONOUS_DECRYPT_BYTES {
        return Err((
            "decrypt_range_too_large",
            format!(
                "Requested decrypt length {out_len} exceeds synchronous ceiling {MAX_SYNCHRONOUS_DECRYPT_BYTES}"
            ),
            413,
        ));
    }

    #[cfg(target_arch = "wasm32")]
    let web_dec = WebCryptoCarrencDecryptor::from_decryptor(&decryptor)
        .await
        .map_err(|err| ("webcrypto_init_failed", err.0, 500))?;

    // Empty CARRENC1 objects still have one authenticated 16-byte frame 0 tag!
    // ALWAYS authenticate frame 0 before returning success for a 0-byte object.
    if total_plain == 0 {
        let tag_len = u64::try_from(CARRENC1_TAG_BYTES_USIZE).unwrap_or(16);
        let frame0_ct = read_ciphertext_range(
            source,
            header_len_u64,
            tag_len,
            expected_encoded,
            grant_expires_at_ms,
        )
        .await?;
        #[cfg(target_arch = "wasm32")]
        let frame0_plain = web_dec
            .decrypt_frame(0, &frame0_ct)
            .await
            .map_err(|err| ("frame_auth_failed", err.0, 409))?;
        #[cfg(not(target_arch = "wasm32"))]
        let frame0_plain = decryptor
            .decrypt_frame(0, &frame0_ct)
            .map_err(|err| ("frame_auth_failed", err.to_string(), 409))?;
        if !frame0_plain.is_empty() {
            return Err((
                "corrupt_ciphertext",
                "Empty CARRENC1 object frame 0 decrypted to non-empty bytes".to_owned(),
                409,
            ));
        }
        check_decrypt_grant_deadline(
            worker::Date::now().as_millis(),
            grant_expires_at_ms,
            "before returning empty decrypted object",
        )?;
        return Ok(DecryptedStreamOutput {
            plaintext: Vec::new(),
            plaintext_total_bytes: 0,
            key_id: header.key_id_hex(),
        });
    }
    if out_len == 0 {
        check_decrypt_grant_deadline(
            worker::Date::now().as_millis(),
            grant_expires_at_ms,
            "before returning zero-length range",
        )?;
        return Ok(DecryptedStreamOutput {
            plaintext: Vec::new(),
            plaintext_total_bytes: total_plain,
            key_id: header.key_id_hex(),
        });
    }

    let span = carrenc1_frame_span_for_plaintext_range(start, end, total_plain)
        .map_err(|err| ("invalid_range", err.to_string(), 400))?;

    // Read and authenticate ONE 1 MiB frame at a time so peak ciphertext RAM is ~1 MiB!
    let mut out = Vec::with_capacity(usize::try_from(out_len).unwrap_or(0));
    let mut reader = open_ciphertext_span(
        source,
        span.ciphertext_offset,
        span.ciphertext_length,
        expected_encoded,
        grant_expires_at_ms,
    )
    .await?;
    for frame_index in span.first_frame..=span.last_frame_inclusive {
        check_decrypt_grant_deadline(
            worker::Date::now().as_millis(),
            grant_expires_at_ms,
            "before decrypting ciphertext frame",
        )?;
        let plain_frame_len = header
            .expected_frame_plaintext_bytes(frame_index)
            .map_err(|err| ("corrupt_ciphertext", err.to_string(), 409))?;
        let cipher_frame_len = plain_frame_len + CARRENC1_TAG_BYTES_USIZE;
        let frame_ct = reader
            .reader
            .read_exact(u32::try_from(cipher_frame_len).unwrap_or(u32::MAX))
            .await
            .map_err(|e| read_error(e.0))?;

        #[cfg(target_arch = "wasm32")]
        let frame_plain = web_dec
            .decrypt_frame(frame_index, &frame_ct)
            .await
            .map_err(|err| ("frame_auth_failed", err.0, 409))?;

        #[cfg(not(target_arch = "wasm32"))]
        let frame_plain = decryptor
            .decrypt_frame(frame_index, &frame_ct)
            .map_err(|err| ("frame_auth_failed", err.to_string(), 409))?;

        let frame_start_byte =
            frame_index * u64::from(carrack_backup_pack::CARRENC1_FRAME_PLAINTEXT_BYTES);
        let slice_start = usize::try_from(start.saturating_sub(frame_start_byte)).unwrap_or(0);
        let slice_end = usize::try_from(
            (end - frame_start_byte).min(u64::try_from(frame_plain.len()).unwrap_or(0)),
        )
        .unwrap_or(frame_plain.len());
        out.extend_from_slice(&frame_plain[slice_start..slice_end]);
    }

    reader.reader.finish().await.map_err(|e| read_error(e.0))?;
    if start == 0 && end == total_plain {
        let actual_sha = hex::encode(Sha256::digest(&out));
        if !actual_sha.eq_ignore_ascii_case(expected_plaintext_sha256_hex) {
            return Err((
                "plaintext_checksum_mismatch",
                "Decrypted plaintext SHA-256 disagrees with grant expected_plaintext_sha256_hex"
                    .to_owned(),
                409,
            ));
        }
    }

    check_decrypt_grant_deadline(
        worker::Date::now().as_millis(),
        grant_expires_at_ms,
        "before returning decrypted plaintext",
    )?;
    Ok(DecryptedStreamOutput {
        plaintext: out,
        plaintext_total_bytes: total_plain,
        key_id: header.key_id_hex(),
    })
}

/// Owned ciphertext source enabling `'static` frame-by-frame streaming restore responses (`M10`).
pub enum OwnedCiphertextRestoreSource {
    /// ETag-pinned R2 ciphertext object.
    R2 {
        /// Owned Cloudflare R2 bucket handle.
        bucket: Bucket,
        /// Ciphertext R2 object key.
        key: String,
        /// Committed incarnation `ETag`.
        etag: String,
    },
    /// Post-R2-retirement signed external HTTPS URL (`206 Partial Content`, `redirect: Manual`).
    SignedHttpUrl {
        /// Pre-validated HTTPS (or local test) URL.
        url: String,
    },
}

impl OwnedCiphertextRestoreSource {
    fn borrowed(&self) -> CiphertextRestoreSource<'_> {
        match self {
            Self::R2 { bucket, key, etag } => CiphertextRestoreSource::R2 {
                bucket,
                key,
                committed_etag: etag,
            },
            Self::SignedHttpUrl { url } => CiphertextRestoreSource::SignedHttpUrl { url },
        }
    }
}

struct RangeDecryptStreamState {
    span: CiphertextSpanReader,
    header: CarrencHeader,
    #[cfg(target_arch = "wasm32")]
    web_dec: WebCryptoCarrencDecryptor,
    #[cfg(not(target_arch = "wasm32"))]
    decryptor: CarrencFrameDecryptor,
    next_frame: u64,
    last_frame_inclusive: u64,
    range_start: u64,
    range_end: u64,
    grant_expires_at_ms: u64,
    full_plaintext_hash: Option<Sha256>,
    expected_plaintext_sha256_hex: String,
}

/// Streams a bounded partial plaintext slice `[range_start, range_end)` frame-by-frame
/// via a fixed-length native response over a single ciphertext span, without
/// buffering the requested plaintext slice in Worker RAM (`M10`).
///
/// - Verifies `CARRENC1` header binding against `expected_plaintext_sha256_hex` and
///   `expected_plaintext_total_bytes` (plus pinned R2 range/ETag/size) before streaming (`R7-H2`).
/// - Enforces `grant_expires_at_ms` on every lazy frame read and immediately before yielding
///   each decrypted plaintext chunk (`R7-H1`).
///
/// # Errors
///
/// Returns `(error_code, message, http_status)` before streaming starts if header
/// validation, key/object binding, grant expiry, or range bounds fail.
#[expect(
    clippy::too_many_lines,
    reason = "validates header/object binding + range bounds and constructs deadline-enforced zero-accumulation frame-by-frame Response::from_stream"
)]
pub async fn stream_decrypted_ciphertext_range(
    source: OwnedCiphertextRestoreSource,
    master_key: ArchiveMasterKey,
    expected_plaintext_sha256_hex: &str,
    expected_plaintext_total_bytes: u64,
    range_start: u64,
    range_end: u64,
    grant_expires_at_ms: u64,
) -> std::result::Result<(Response, u64, String), (&'static str, String, u16)> {
    let header_len_u64 = u64::try_from(CARRENC1_HEADER_BYTES_USIZE).unwrap_or(64);
    let grant_encoded = carrenc1_encoded_bytes(expected_plaintext_total_bytes)
        .map_err(|e| ("invalid_range", e.to_string(), 400))?;
    let header_bytes = read_ciphertext_range(
        &source.borrowed(),
        0,
        header_len_u64,
        grant_encoded,
        grant_expires_at_ms,
    )
    .await?;
    let header_arr: [u8; CARRENC1_HEADER_BYTES_USIZE] = header_bytes.try_into().map_err(|_| {
        (
            "corrupt_ciphertext",
            "CARRENC1 header truncated".to_owned(),
            409,
        )
    })?;
    let header = CarrencHeader::decode(&header_arr)
        .map_err(|err| ("corrupt_ciphertext", err.to_string(), 409))?;
    let expected_encoded = header
        .encoded_bytes()
        .map_err(|err| ("corrupt_ciphertext", err.to_string(), 409))?;

    // R7-H2: Authenticate the CARRENC1 header's bound `plaintext_sha256` AND
    // `plaintext_total_bytes` against the Control grant before streaming any partial bytes.
    let decryptor = verify_carrenc_header_binding(
        &master_key,
        &header,
        expected_plaintext_sha256_hex,
        expected_plaintext_total_bytes,
    )?;

    let total_plain = header.plaintext_total_bytes;
    if range_start > range_end || range_end > total_plain {
        return Err((
            "invalid_range",
            "Requested plaintext range exceeds object bounds".to_owned(),
            400,
        ));
    }
    let out_len = range_end - range_start;
    let fixed_len = u32::try_from(out_len).map_err(|_| {
        (
            "range_too_large",
            "Requested decrypt range exceeds the runtime fixed-length response limit".to_owned(),
            413,
        )
    })?;
    let key_id_hex = header.key_id_hex();

    #[cfg(target_arch = "wasm32")]
    let web_dec = WebCryptoCarrencDecryptor::from_decryptor(&decryptor)
        .await
        .map_err(|err| ("webcrypto_init_failed", err.0, 500))?;

    if total_plain == 0 {
        let tag_len = u64::try_from(CARRENC1_TAG_BYTES_USIZE).unwrap_or(16);
        let frame0_ct = read_ciphertext_range(
            &source.borrowed(),
            header_len_u64,
            tag_len,
            expected_encoded,
            grant_expires_at_ms,
        )
        .await?;
        #[cfg(target_arch = "wasm32")]
        let frame0_plain = web_dec
            .decrypt_frame(0, &frame0_ct)
            .await
            .map_err(|err| ("frame_auth_failed", err.0, 409))?;
        #[cfg(not(target_arch = "wasm32"))]
        let frame0_plain = decryptor
            .decrypt_frame(0, &frame0_ct)
            .map_err(|err| ("frame_auth_failed", err.to_string(), 409))?;
        if !frame0_plain.is_empty() {
            return Err((
                "corrupt_ciphertext",
                "Empty CARRENC1 object frame 0 decrypted to non-empty bytes".to_owned(),
                409,
            ));
        }
        check_decrypt_grant_deadline(
            worker::Date::now().as_millis(),
            grant_expires_at_ms,
            "before returning empty partial stream",
        )?;
        let resp = Response::from_bytes(Vec::new())
            .map_err(|err| ("response_error", err.to_string(), 500))?;
        return Ok((resp, 0, key_id_hex));
    }

    if out_len == 0 {
        check_decrypt_grant_deadline(
            worker::Date::now().as_millis(),
            grant_expires_at_ms,
            "before returning zero-length partial stream",
        )?;
        let resp = Response::from_bytes(Vec::new())
            .map_err(|err| ("response_error", err.to_string(), 500))?;
        return Ok((resp, total_plain, key_id_hex));
    }

    let span = carrenc1_frame_span_for_plaintext_range(range_start, range_end, total_plain)
        .map_err(|err| ("invalid_range", err.to_string(), 400))?;

    let reader = open_ciphertext_span(
        &source.borrowed(),
        span.ciphertext_offset,
        span.ciphertext_length,
        expected_encoded,
        grant_expires_at_ms,
    )
    .await?;
    let initial = RangeDecryptStreamState {
        span: reader,
        header,
        #[cfg(target_arch = "wasm32")]
        web_dec,
        #[cfg(not(target_arch = "wasm32"))]
        decryptor,
        next_frame: span.first_frame,
        last_frame_inclusive: span.last_frame_inclusive,
        range_start,
        range_end,
        grant_expires_at_ms,
        full_plaintext_hash: (range_start == 0 && range_end == total_plain).then(Sha256::new),
        expected_plaintext_sha256_hex: expected_plaintext_sha256_hex.to_owned(),
    };

    let body_stream = futures_util::stream::unfold(initial, |mut st| async move {
        if st.next_frame > st.last_frame_inclusive {
            return None;
        }
        // R7-H1: Re-check Control grant deadline BEFORE reading each lazy stream frame.
        if let Err((_, msg, _)) = check_decrypt_grant_deadline(
            worker::Date::now().as_millis(),
            st.grant_expires_at_ms,
            "before reading partial stream frame",
        ) {
            st.next_frame = st.last_frame_inclusive.saturating_add(1);
            return Some((Err(worker::Error::RustError(msg)), st));
        }
        let frame_index = st.next_frame;
        st.next_frame = st.next_frame.saturating_add(1);
        let plain_frame_len = match st.header.expected_frame_plaintext_bytes(frame_index) {
            Ok(n) => n,
            Err(err) => {
                st.next_frame = st.last_frame_inclusive.saturating_add(1);
                return Some((Err(worker::Error::RustError(err.to_string())), st));
            }
        };
        let cipher_frame_len = plain_frame_len + CARRENC1_TAG_BYTES_USIZE;
        let frame_ct = match st
            .span
            .reader
            .read_exact(u32::try_from(cipher_frame_len).unwrap_or(u32::MAX))
            .await
        {
            Ok(bytes) => bytes,
            Err(err) => {
                st.next_frame = st.last_frame_inclusive.saturating_add(1);
                return Some((Err(worker::Error::RustError(err.0)), st));
            }
        };
        // Check EOF before yielding the very last frame. A truncated or
        // oversized span terminates the fixed-length response, never a
        // seemingly successful short plaintext body.
        if frame_index == st.last_frame_inclusive
            && let Err(err) = st.span.reader.finish().await
        {
            return Some((Err(worker::Error::RustError(err.0)), st));
        }

        #[cfg(target_arch = "wasm32")]
        let frame_plain = match st.web_dec.decrypt_frame(frame_index, &frame_ct).await {
            Ok(b) => b,
            Err(err) => {
                st.next_frame = st.last_frame_inclusive.saturating_add(1);
                return Some((Err(worker::Error::RustError(err.0)), st));
            }
        };
        #[cfg(not(target_arch = "wasm32"))]
        let frame_plain = match st.decryptor.decrypt_frame(frame_index, &frame_ct) {
            Ok(b) => b,
            Err(err) => {
                st.next_frame = st.last_frame_inclusive.saturating_add(1);
                return Some((Err(worker::Error::RustError(err.to_string())), st));
            }
        };

        // Full explicit streaming ranges have the same whole-plaintext
        // integrity requirement as the synchronous route. Withhold the
        // final frame until the accumulated digest matches the grant.
        if let Some(hasher) = st.full_plaintext_hash.as_mut() {
            hasher.update(&frame_plain);
        }
        if frame_index == st.last_frame_inclusive
            && let Some(hasher) = st.full_plaintext_hash.take()
            && !hex::encode(hasher.finalize())
                .eq_ignore_ascii_case(&st.expected_plaintext_sha256_hex)
        {
            return Some((
                Err(worker::Error::RustError(
                    "full restore plaintext SHA-256 mismatch".into(),
                )),
                st,
            ));
        }

        // R7-H1: Re-check Control grant deadline IMMEDIATELY BEFORE yielding decrypted
        // plaintext so no newly decrypted bytes are released after grant expiry!
        if let Err((_, msg, _)) = check_decrypt_grant_deadline(
            worker::Date::now().as_millis(),
            st.grant_expires_at_ms,
            "before releasing partial stream plaintext",
        ) {
            st.next_frame = st.last_frame_inclusive.saturating_add(1);
            return Some((Err(worker::Error::RustError(msg)), st));
        }

        let frame_start_byte =
            frame_index * u64::from(carrack_backup_pack::CARRENC1_FRAME_PLAINTEXT_BYTES);
        let slice_start =
            usize::try_from(st.range_start.saturating_sub(frame_start_byte)).unwrap_or(0);
        let slice_end = usize::try_from(
            (st.range_end - frame_start_byte).min(u64::try_from(frame_plain.len()).unwrap_or(0)),
        )
        .unwrap_or(frame_plain.len());
        Some((Ok(frame_plain[slice_start..slice_end].to_vec()), st))
    });

    let resp = Response::from_stream(body_stream)
        .map_err(|err| ("stream_response_failed", err.to_string(), 500))?;
    let ResponseBody::Stream(body) = resp.body() else {
        return Err((
            "stream_response_failed",
            "Restore response is not a stream".into(),
            500,
        ));
    };
    let fixed = worker::worker_sys::FixedLengthStream::new(fixed_len).map_err(|_| {
        (
            "stream_response_failed",
            "Fixed-length response unavailable".into(),
            500,
        )
    })?;
    // Pipe completion/error propagation and backpressure are native. The
    // response consumes the fixed stream concurrently; awaiting the pipe here
    // would deadlock on its first write. Observe any rejection.
    drop(JsFuture::from(body.pipe_to(&fixed.writable())));
    let response = Response::from_body(ResponseBody::Stream(fixed.readable()))
        .map_err(|err| ("stream_response_failed", err.to_string(), 500))?;
    Ok((response, total_plain, key_id_hex))
}

/// Normalizes an S3/HTTP `ETag` header or XML tag (`"abc"`) to the bare R2 binding
/// representation (`abc`) expected by downstream R2 conditional range reads (`R11-M7`).
pub(crate) fn normalize_r2_etag(raw: &str) -> Option<String> {
    normalize_etag(raw).ok()
}

/// Separate, bounded metadata-only encryption. The authenticated plaintext
/// is already frozen by the committed-marker plan; no pack parser is used.
pub(crate) async fn run_marker_seal(
    staging: &Bucket,
    ciphertext: &Bucket,
    creds: Option<R2S3Credentials>,
    allow_local: bool,
    master: &ArchiveMasterKey,
    signed: &carrack_cf_data_plane::attempt_grant::SignedAttemptGrant,
) -> Result<(String, String, u64), StreamSealError> {
    use carrack_cf_data_plane::attempt_grant::{AttemptGrantPayload, shadow::Work};
    use carrack_cf_data_plane::carrenc1_webcrypto::PlaintextChunkSource;
    let AttemptGrantPayload::Shadow { grant } = &signed.payload else {
        return Err(StreamSealError("marker grant required".into()));
    };
    let Work::MarkerSeal { source, target } = &grant.work else {
        return Err(StreamSealError("marker seal operation required".into()));
    };
    let deadline = signed.expires_at_ms;
    grant
        .validate(signed.issued_at_ms, deadline)
        .map_err(|e| StreamSealError(e.into()))?;
    check_seal_grant_deadline(
        worker::Date::now().as_millis(),
        deadline,
        "before metadata seal",
    )?;
    if creds.is_none() && !allow_local {
        return Err(StreamSealError(
            "s3_create_only_credentials_required".into(),
        ));
    }
    let obj = await_within_grant_deadline(
        deadline,
        "opening metadata marker",
        staging
            .get(&source.target.key)
            .only_if(Conditional {
                etag_matches: Some(source.etag.clone()),
                ..Default::default()
            })
            .execute(),
    )
    .await
    .map_err(StreamSealError)?
    .map_err(|_| StreamSealError("marker staging read failed".into()))?
    .ok_or_else(|| StreamSealError("marker staging missing".into()))?;
    if obj.size() != grant.plan.plaintext_bytes
        || normalize_r2_etag(&obj.etag()).as_deref() != Some(&source.etag)
    {
        return Err(StreamSealError("marker staging identity mismatch".into()));
    }
    let body = obj
        .body()
        .ok_or_else(|| StreamSealError("marker staging body missing".into()))?;
    let ResponseBody::Stream(stream) = body
        .response_body()
        .map_err(|_| StreamSealError("marker staging stream unavailable".into()))?
    else {
        return Err(StreamSealError("marker staging stream required".into()));
    };
    let mut reader = PinnedStagingSource::new(&stream, deadline, grant.plan.plaintext_bytes)?;
    let mut plain =
        Vec::with_capacity(usize::try_from(grant.plan.plaintext_bytes).expect("bounded metadata"));
    while let Some(chunk) = reader.next_chunk().await? {
        plain.extend_from_slice(&chunk);
    }
    if hex::encode(Sha256::digest(&plain)) != grant.plan.plaintext_sha256_hex {
        return Err(StreamSealError("metadata digest mismatch".into()));
    }
    let (_, encoded) = carrack_backup_pack::encrypt_carrenc1_bytes(master, &plain)
        .map_err(|_| StreamSealError("metadata encryption failed".into()))?;
    let encoded_len = u64::try_from(encoded.len()).expect("bounded metadata");
    if encoded_len != grant.plan.ciphertext_bytes {
        return Err(StreamSealError("metadata encoded geometry mismatch".into()));
    }
    let digest = hex::encode(Sha256::digest(&encoded));
    let mut sink = R2CiphertextSink::new(
        ciphertext,
        creds,
        allow_local,
        deadline,
        target.key.clone(),
        encoded_len,
        DEFAULT_CIPHERTEXT_PART_BYTES,
    );
    sink.begin_part(1, encoded.len()).await?;
    sink.write_part_chunk(&encoded).await?;
    sink.finish_part().await?;
    sink.complete().await?;
    let etag = sink
        .committed_etag()
        .ok_or_else(|| StreamSealError("marker completion missing ETag".into()))?
        .to_owned();
    Ok((etag, digest, encoded_len))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn golden_seal_encrypt_error_codes() {
        use carrack_cf_data_plane::worker_stream::{DeadlinePhase, StreamError};
        let grant = check_seal_grant_deadline(1_000, 1_000, "before R2 sink start").unwrap_err();
        assert_eq!(
            seal_encrypt_error(grant),
            (
                "attempt_grant_expired",
                "attempt_grant_expired: Control seal grant expired before R2 sink start".to_owned(),
                409
            )
        );
        for (phase, timing) in [
            (DeadlinePhase::Before, "before"),
            (DeadlinePhase::AfterCompletion, "immediately after"),
            (DeadlinePhase::WhileAwaiting, "while awaiting"),
        ] {
            assert_eq!(
                seal_encrypt_error(streaming_io::staging_read_error(
                    StreamError::Deadline,
                    Some(phase)
                )),
                (
                    "attempt_grant_expired",
                    format!(
                        "attempt_grant_expired: Control grant expired {timing} reading staging"
                    ),
                    409
                )
            );
        }
        assert_eq!(
            seal_encrypt_error(streaming_io::staging_read_error(StreamError::Stall, None)),
            (
                "seal_encrypt_failed",
                "R2 seal stream stalled while reading staging".into(),
                409
            )
        );
        for phase in ["reading staging", "waiting for R2 part acknowledgement"] {
            let timeout =
                format!("attempt_grant_expired: Control grant expired while awaiting {phase}");
            assert_eq!(
                seal_encrypt_error(streaming_io::progress_timeout_error(
                    2_000,
                    2_000,
                    phase,
                    timeout.clone()
                )),
                ("attempt_grant_expired", timeout.clone(), 409)
            );
            assert_eq!(
                seal_encrypt_error(streaming_io::progress_timeout_error(
                    1_999, 2_000, phase, timeout
                )),
                (
                    "seal_encrypt_failed",
                    format!("R2 seal stream stalled while {phase}"),
                    409
                )
            );
        }
        assert!(
            multipart_completion_etag(200, "<Error><Code>InternalError</Code></Error>").is_err()
        );
        assert_eq!(multipart_completion_etag(200,"<CompleteMultipartUploadResult><ETag>&quot;abc-2&quot;</ETag></CompleteMultipartUploadResult>").unwrap().as_deref(),Some("abc-2"));
    }

    #[test]
    fn external_span_range_requires_exact_total_and_interval() {
        assert!(exact_content_range(Some("bytes 5-9/20"), 5, 5, 20));
        for bad in [
            None,
            Some("bytes 5-9/21"),
            Some("bytes 5-8/20"),
            Some("bytes 4-8/20"),
            Some("bytes 5-9/*"),
        ] {
            assert!(!exact_content_range(bad, 5, 5, 20));
        }
        assert!(!exact_content_range(Some("bytes 5-9/20"), 5, 0, 20));
    }

    #[test]
    fn seal_and_decrypt_deadlines_fail_closed_at_expiry() {
        assert!(check_seal_grant_deadline(999, 1_000, "test").is_ok());
        assert!(
            check_seal_grant_deadline(1_000, 1_000, "test")
                .unwrap_err()
                .0
                .contains("attempt_grant_expired")
        );
        assert!(check_decrypt_grant_deadline(999, 1_000, "test").is_ok());
        assert_eq!(
            check_decrypt_grant_deadline(1_000, 1_000, "test")
                .unwrap_err()
                .0,
            "attempt_grant_expired"
        );
    }

    #[test]
    fn header_binding_rejects_same_length_wrong_object_for_partial_and_full_decrypt() {
        let master = ArchiveMasterKey::from_bytes([0x42_u8; 32]);
        let sha_a = hex::encode(Sha256::digest(b"object-alpha-payload-1234"));
        let sha_b = hex::encode(Sha256::digest(b"object-bravo-payload-1234"));
        let len = 25_u64;
        let header_a = master.build_header(&sha_a, len).expect("carrenc header A");

        // Exact object binding succeeds.
        assert!(verify_carrenc_header_binding(&master, &header_a, &sha_a, len).is_ok());
        // R7-H2: Same length, same ArchiveMasterKey, different plaintext_sha256 MUST fail!
        let Err((code, _, status)) = verify_carrenc_header_binding(&master, &header_a, &sha_b, len)
        else {
            panic!("same-length different object MUST fail verify_header_for");
        };
        assert_eq!(code, "header_binding_mismatch");
        assert_eq!(status, 409);
    }

    #[test]
    fn single_part_s3_put_headers_preserve_create_only_and_sha256_checksum() {
        let payload = b"ciphertext-single-part-bytes";
        let sha_bytes: [u8; 32] = Sha256::digest(payload).into();
        let creds = R2S3Credentials::new(
            carrack_cf_data_plane::s3_create_only::S3Endpoint::r2(
                "https://abababababababababababababababab.r2.cloudflarestorage.com",
                false,
            )
            .unwrap(),
            "carrack-v2-ciphertext",
            "AKIAEXAMPLE012345678",
            "secret-key-example-0123456789abcdef",
        )
        .unwrap();
        let signed = sign_s3_operation(
            &creds,
            "v2/datasets/hl/attempts/att-1/up-1.carrenc1",
            &S3Operation::PutObjectCreateOnly {
                content_length: payload.len() as u64,
                checksum_sha256: Some(sha_bytes),
                content_md5: None,
            },
            1_700_000_000_000,
            S3Bounds::protocol_maximum(),
        )
        .expect("sign single-part PUT");
        let checksum =
            carrack_cf_data_plane::s3_create_only::encode_s3_checksum_sha256_b64(&sha_bytes);
        assert_eq!(checksum.len(), 44);
        assert!(
            signed
                .headers
                .iter()
                .any(|(k, v)| k == "if-none-match" && v == "*")
        );
        assert!(
            signed
                .headers
                .iter()
                .any(|(k, v)| k == "x-amz-checksum-sha256" && v == &checksum)
        );
        assert!(signed.headers.iter().any(|(k, v)| {
            k == "authorization"
                && v.contains("if-none-match")
                && v.contains("x-amz-checksum-sha256")
        }));

        // R9-M6: Multipart cleanup uses a short independent 5s deadline even after grant expiry.
        assert_eq!(
            multipart_abort_cleanup_deadline_ms(1_700_000_000_000),
            1_700_000_005_000
        );
        assert_eq!(multipart_abort_cleanup_deadline_ms(u64::MAX - 10), u64::MAX);

        // R11-M7: S3 quoted HTTP ETags normalize to bare R2 binding ETag representation.
        assert_eq!(
            normalize_r2_etag("\"0123456789abcdef0123456789abcdef\""),
            Some("0123456789abcdef0123456789abcdef".to_owned())
        );
        assert_eq!(
            normalize_r2_etag("  \"deadbeef-2\"  "),
            Some("deadbeef-2".to_owned())
        );
        assert_eq!(normalize_r2_etag("bareetag"), Some("bareetag".to_owned()));
        assert_eq!(normalize_r2_etag("\"\""), None);
        assert_eq!(normalize_r2_etag("   "), None);
    }
}
