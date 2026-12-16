//! Fixed-length R2 part bodies and bounded native stream hashing.

use std::future::Future;

use carrack_backup_pack::CARRENC1_FRAME_PLAINTEXT_BYTES;
use carrack_cf_data_plane::carrenc1_webcrypto::{PlaintextChunkSource, StreamSealError};
use carrack_cf_data_plane::worker_stream::{DeadlinePhase, StreamError, seal_stream_error};
use futures_util::future::{Either, LocalBoxFuture, select};
use web_sys::{ReadableStream, WritableStream, WritableStreamDefaultWriter};
use worker::js_sys::{Array, Function, Promise, Reflect, Uint8Array};
use worker::wasm_bindgen::{JsCast, JsValue};
use worker::wasm_bindgen_futures::JsFuture;
use worker::{AbortController, AbortSignal};

use super::{await_within_grant_deadline, normalize_r2_etag};

// Allow R2 tail latency on large 256 MiB parts while still failing closed well
// before the overall grant deadline (`grant_expires_at_ms` always caps both).
const STREAM_STALL_MS: u64 = 30_000;
const PART_ACK_TIMEOUT_MS: u64 = 60_000;

async fn within_progress_limit<F: Future>(
    grant_expires_at_ms: u64,
    limit_ms: u64,
    phase: &str,
    future: F,
) -> Result<F::Output, StreamSealError> {
    let progress_deadline = worker::Date::now().as_millis().saturating_add(limit_ms);
    await_within_grant_deadline(grant_expires_at_ms.min(progress_deadline), phase, future)
        .await
        .map_err(|error| {
            progress_timeout_error(progress_deadline, grant_expires_at_ms, phase, error)
        })
}

pub(super) fn progress_timeout_error(
    progress_deadline: u64,
    grant_expires_at_ms: u64,
    phase: &str,
    error: String,
) -> StreamSealError {
    if progress_deadline < grant_expires_at_ms {
        StreamSealError(format!("R2 seal stream stalled while {phase}"))
    } else {
        StreamSealError(error)
    }
}

pub(super) async fn within_stream_progress<F: Future>(
    grant_expires_at_ms: u64,
    phase: &str,
    future: F,
) -> Result<F::Output, StreamSealError> {
    within_progress_limit(grant_expires_at_ms, STREAM_STALL_MS, phase, future).await
}

fn stream_error(phase: &str, error: &JsValue) -> StreamSealError {
    StreamSealError(format!("{phase}: {error:?}"))
}

fn stream_writer(
    stream: &WritableStream,
    phase: &str,
) -> Result<WritableStreamDefaultWriter, StreamSealError> {
    stream
        .get_writer()
        .map_err(|error| stream_error(phase, &error))
}

/// Plaintext source for the manifest-pinned staging body. The shared BYOB
/// reader performs the native full-frame readAtLeast and the mandatory EOF probe.
pub(super) struct PinnedStagingSource {
    reader: carrack_cf_data_plane::worker_stream::ExactByobReader,
    remaining: u64,
}

impl PinnedStagingSource {
    pub(super) fn new(
        stream: &ReadableStream,
        grant_expires_at_ms: u64,
        expected_bytes: u64,
    ) -> Result<Self, StreamSealError> {
        Ok(Self {
            reader: carrack_cf_data_plane::worker_stream::ExactByobReader::new_typed(
                stream,
                CARRENC1_FRAME_PLAINTEXT_BYTES,
                grant_expires_at_ms,
                STREAM_STALL_MS,
            )
            .map_err(|error| staging_read_error(error, Some(DeadlinePhase::Before)))?,
            remaining: expected_bytes,
        })
    }
}

pub(super) fn staging_read_error(
    error: StreamError,
    phase: Option<DeadlinePhase>,
) -> StreamSealError {
    match error {
        StreamError::Deadline => {
            let timing = match phase.unwrap_or(DeadlinePhase::WhileAwaiting) {
                DeadlinePhase::Before => "before",
                DeadlinePhase::WhileAwaiting => "while awaiting",
                DeadlinePhase::AfterCompletion => "immediately after",
            };
            StreamSealError(format!(
                "attempt_grant_expired: Control grant expired {timing} reading staging"
            ))
        }
        StreamError::Stall => {
            StreamSealError("R2 seal stream stalled while reading staging".into())
        }
        StreamError::WorkerIo("body has no BYOB reader") => {
            StreamSealError("R2 staging body has no BYOB reader".into())
        }
        StreamError::WorkerIo("native BYOB read failed") => {
            StreamSealError("R2 staging read failed".into())
        }
        StreamError::WorkerIo("BYOB read omitted EOF indicator") => {
            StreamSealError("R2 staging read returned no EOF indicator".into())
        }
        StreamError::WorkerIo("BYOB read omitted buffer") => {
            StreamSealError("R2 staging read returned no buffer".into())
        }
        StreamError::WorkerIo("BYOB read returned invalid view") => {
            StreamSealError("R2 staging read returned an invalid BYOB buffer".into())
        }
        _ => seal_stream_error(error),
    }
}

impl PlaintextChunkSource for PinnedStagingSource {
    async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>, StreamSealError> {
        if self.remaining == 0 {
            self.reader
                .finish_typed()
                .await
                .map_err(|e| staging_read_error(e, self.reader.deadline_phase()))?;
            return Ok(None);
        }
        let count = u32::try_from(
            self.remaining
                .min(u64::from(CARRENC1_FRAME_PLAINTEXT_BYTES)),
        )
        .map_err(|_| StreamSealError("R2 staging read returned an invalid chunk length".into()))?;
        let bytes = self
            .reader
            .read_exact_typed(count)
            .await
            .map_err(|e| staging_read_error(e, self.reader.deadline_phase()))?;
        self.remaining -= u64::from(count);
        Ok(Some(bytes))
    }
}

/// Uses the runtime's native incremental hash. No buffer grows with the
/// number of bytes written. Awaiting the writer keeps its queue bounded.
pub(super) fn native_digest_stream(
    algorithm: &str,
) -> Result<(WritableStream, JsFuture), StreamSealError> {
    let stream = (|| -> Result<_, JsValue> {
        let crypto = Reflect::get(&worker::js_sys::global(), &JsValue::from_str("crypto"))?;
        let constructor =
            Reflect::get(&crypto, &JsValue::from_str("DigestStream"))?.dyn_into::<Function>()?;
        let args = Array::of1(&JsValue::from_str(algorithm));
        let stream = Reflect::construct(&constructor, &args)?.dyn_into::<WritableStream>()?;
        let digest =
            Reflect::get(stream.as_ref(), &JsValue::from_str("digest"))?.dyn_into::<Promise>()?;
        Ok((stream, JsFuture::from(digest)))
    })();
    stream.map_err(|error| stream_error("native stream digest unavailable", &error))
}

type UploadResult = Result<String, StreamSealError>;

pub(super) struct StreamingPart {
    body: WritableStreamDefaultWriter,
    md5: Option<(WritableStreamDefaultWriter, JsFuture)>,
    upload: Option<LocalBoxFuture<'static, UploadResult>>,
    etag: Option<String>,
    abort_controller: Option<AbortController>,
    grant_expires_at_ms: u64,
    remaining: usize,
}

impl StreamingPart {
    pub(super) fn new(
        length: usize,
        grant_expires_at_ms: u64,
        verify_part_md5: bool,
        request: impl FnOnce(
            ReadableStream,
            AbortSignal,
        ) -> Result<LocalBoxFuture<'static, UploadResult>, StreamSealError>,
    ) -> Result<Self, StreamSealError> {
        let length32 = u32::try_from(length).map_err(|_| {
            StreamSealError("R2 part length exceeds FixedLengthStream limit".to_owned())
        })?;
        let pipe = worker::worker_sys::FixedLengthStream::new(length32)
            .map_err(|error| stream_error("R2 fixed-length body unavailable", &error))?;
        let body = stream_writer(&pipe.writable(), "R2 part writer unavailable")?;
        let md5 = if verify_part_md5 {
            let (checksum, hash) = native_digest_stream("MD5")?;
            Some((
                stream_writer(&checksum, "R2 transport checksum writer unavailable")?,
                hash,
            ))
        } else {
            None
        };
        let abort_controller = AbortController::default();
        let upload = request(pipe.readable(), abort_controller.signal())?;
        Ok(Self {
            body,
            md5,
            upload: Some(upload),
            etag: None,
            abort_controller: Some(abort_controller),
            grant_expires_at_ms,
            remaining: length,
        })
    }

    async fn drive_step(
        &mut self,
        step: JsFuture,
        last_bytes_sent: bool,
    ) -> Result<(), StreamSealError> {
        let active = async {
            let step = Box::pin(step);
            let result = if let Some(mut upload) = self.upload.take() {
                match select(step, upload.as_mut()).await {
                    Either::Left((done, _)) => {
                        self.upload = Some(upload);
                        done
                    }
                    Either::Right((reply, pending_step)) => {
                        let etag = reply?;
                        if !last_bytes_sent {
                            return Err(StreamSealError(
                                "R2 acknowledged an incomplete part".to_owned(),
                            ));
                        }
                        self.etag = Some(etag);
                        pending_step.await
                    }
                }
            } else {
                step.await
            };
            result
                .map(|_| ())
                .map_err(|error| stream_error("R2 part body stream failed", &error))
        };
        within_stream_progress(self.grant_expires_at_ms, "writing an R2 part", active).await?
    }

    pub(super) async fn write(&mut self, bytes: &[u8]) -> Result<(), StreamSealError> {
        self.write_js(Uint8Array::from(bytes)).await
    }

    // JS owns the AES-GCM output buffer. Use its subview directly after the
    // coordinator recorded its identical Rust copy, and await backpressure
    // before the next frame can release it.
    pub(super) async fn write_js(&mut self, chunk: Uint8Array) -> Result<(), StreamSealError> {
        let remaining = self
            .remaining
            .checked_sub(chunk.length() as usize)
            .ok_or_else(|| StreamSealError("R2 part exceeded signed length".to_owned()))?;
        // Legacy parts retain their early transport checksum. The elevated
        // profile instead relies on provider part acknowledgement/conditional
        // Complete followed by mandatory whole-object pinned SHA-256 read-back.
        if let Some((writer, _)) = self.md5.as_ref() {
            let step = JsFuture::from(writer.write_with_chunk(chunk.as_ref()));
            self.drive_step(step, false).await?;
        }
        self.drive_step(
            JsFuture::from(self.body.write_with_chunk(chunk.as_ref())),
            remaining == 0,
        )
        .await?;
        self.remaining = remaining;
        Ok(())
    }

    pub(super) async fn finish(&mut self) -> UploadResult {
        if self.remaining != 0 {
            return Err(StreamSealError(
                "R2 part ended before its signed length".to_owned(),
            ));
        }
        self.drive_step(JsFuture::from(self.body.close()), true)
            .await?;
        let expected = if let Some((writer, _)) = self.md5.as_ref() {
            let step = JsFuture::from(writer.close());
            self.drive_step(step, true).await?;
            let (_, digest) = self.md5.as_mut().expect("legacy part checksum exists");
            let bytes = within_stream_progress(
                self.grant_expires_at_ms,
                "checking the R2 part digest",
                digest,
            )
            .await?
            .map_err(|error| stream_error("R2 transport checksum failed", &error))?;
            Some(hex::encode(Uint8Array::new(&bytes).to_vec()))
        } else {
            None
        };
        let response_etag = match self.upload.take() {
            Some(upload) => {
                within_progress_limit(
                    self.grant_expires_at_ms,
                    PART_ACK_TIMEOUT_MS,
                    "waiting for R2 part acknowledgement",
                    upload,
                )
                .await??
            }
            None => self
                .etag
                .take()
                .ok_or_else(|| StreamSealError("R2 part ETag missing".to_owned()))?,
        };
        let actual = normalize_r2_etag(&response_etag)
            .filter(|etag| {
                etag.len() == 32
                    && etag
                        .bytes()
                        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
                    && expected.as_ref().is_none_or(|digest| digest == etag)
            })
            .ok_or_else(|| {
                StreamSealError("R2 part ETag invalid or disagreed with bytes sent".to_owned())
            })?;
        self.abort_controller = None;
        Ok(actual)
    }
}

impl Drop for StreamingPart {
    fn drop(&mut self) {
        if let Some(controller) = self.abort_controller.take() {
            controller.abort();
            drop(JsFuture::from(self.body.abort()));
            if let Some((writer, _)) = self.md5.as_ref() {
                drop(JsFuture::from(writer.abort()));
            }
        }
    }
}
