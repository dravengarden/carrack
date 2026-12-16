//! workerd native BYOB/`DigestStream` I/O, without a Worker runtime dependency.

use futures_util::future::{Either, select};
use js_sys::{Array, ArrayBuffer, Function, Promise, Reflect, Uint8Array};
use std::future::Future;
use wasm_bindgen::{JsCast, JsValue, prelude::wasm_bindgen};
use wasm_bindgen_futures::JsFuture;
use web_sys::{
    ReadableStream, ReadableStreamByobReader, ReadableStreamGetReaderOptions,
    ReadableStreamReaderMode, WritableStream, WritableStreamDefaultWriter,
};

use super::{
    BYOB_HASH_CHUNK_BYTES, ByobReadMode, DeadlineAtMs, DeadlinePhase, StallMs, StreamError,
};

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(catch, js_namespace = globalThis, js_name = setTimeout)]
    fn set_timeout(resolve: &Function, millis: i32) -> Result<JsValue, JsValue>;

    #[wasm_bindgen(catch, js_namespace = globalThis, js_name = clearTimeout)]
    fn clear_timeout(id: &JsValue) -> Result<(), JsValue>;
}

#[expect(
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "Date.now is an integral Unix millisecond value in the supported runtime"
)]
fn now_ms() -> u64 {
    js_sys::Date::now() as u64
}

// The Promise executor runs synchronously. JS owns its resolver, so there is
// no Rust callback to forget or leak. Dropping a winning or cancelled race
// always clears its losing timer.
struct Timer {
    id: JsValue,
    resolve: Function,
}

impl Timer {
    fn new(millis: i32) -> Result<(Self, JsFuture), StreamError> {
        let mut timer = None;
        let promise = Promise::new(&mut |resolve, _reject| {
            timer = set_timeout(&resolve, millis)
                .ok()
                .map(|id| Self { id, resolve });
        });
        Ok((
            timer.ok_or(StreamError::WorkerIo("body timer unavailable"))?,
            JsFuture::from(promise),
        ))
    }
}

impl Drop for Timer {
    fn drop(&mut self) {
        let _ = clear_timeout(&self.id);
        // JsFuture owns callbacks until its Promise settles. Clearing a timer
        // alone would strand those callbacks and their Rust state forever.
        // The resolver is idempotent if the timer already won.
        let _ = self.resolve.call0(&JsValue::UNDEFINED);
    }
}

/// Race one progress operation against an immutable absolute deadline and a
/// bounded stall interval. Check the wall clock after completion too, since a
/// ready Promise and an expired timer can race in the same event-loop turn.
///
/// # Errors
/// Returns `Deadline` on grant expiry, `Stall` on no timely progress, or an
/// error if bounds or native timer setup are invalid.
pub async fn within_body_deadline<F: Future>(
    deadline: DeadlineAtMs,
    stall: StallMs,
    operation: F,
) -> Result<F::Output, StreamError> {
    race_body_deadline(deadline, stall, operation, &mut None).await
}

async fn race_body_deadline<F: Future>(
    deadline: DeadlineAtMs,
    stall: StallMs,
    operation: F,
    phase: &mut Option<DeadlinePhase>,
) -> Result<F::Output, StreamError> {
    *phase = None;
    let now = now_ms();
    if now >= deadline.0 {
        *phase = Some(DeadlinePhase::Before);
        return Err(StreamError::Deadline);
    }
    validate_stall(stall)?;
    let cutoff = deadline.0.min(now.saturating_add(stall.0));
    let millis = i32::try_from(cutoff - now).map_err(|_| StreamError::InvalidBounds)?;
    let (_timer, timeout) = Timer::new(millis)?;
    match select(std::pin::pin!(operation), std::pin::pin!(timeout)).await {
        Either::Left((output, _)) => {
            let now = now_ms();
            if now >= deadline.0 {
                *phase = Some(DeadlinePhase::AfterCompletion);
                Err(StreamError::Deadline)
            } else if now >= cutoff {
                Err(StreamError::Stall)
            } else {
                Ok(output)
            }
        }
        Either::Right(_) if cutoff == deadline.0 || now_ms() >= deadline.0 => {
            *phase = Some(DeadlinePhase::WhileAwaiting);
            Err(StreamError::Deadline)
        }
        Either::Right(_) => Err(StreamError::Stall),
    }
}

fn validate_stall(stall: StallMs) -> Result<(), StreamError> {
    if !(1..=i32::MAX as u64).contains(&stall.0) {
        return Err(StreamError::InvalidBounds);
    }
    Ok(())
}

fn method(object: &JsValue, name: &str) -> Result<Function, JsValue> {
    Reflect::get(object, &JsValue::from_str(name))?.dyn_into()
}

fn release(object: &JsValue, cancel_method: Option<&str>) {
    if let Some(name) = cancel_method
        && let Ok(promise) = method(object, name)
            .and_then(|f| f.call0(object))
            .and_then(JsCast::dyn_into::<Promise>)
    {
        // Attach a rejection observer even if the request/future is ending.
        drop(JsFuture::from(promise));
    }
    let _ = method(object, "releaseLock").and_then(|f| f.call0(object));
}

/// Locked native byte-stream reader. Owns one reusable bounded BYOB buffer;
/// cancellations and errors release the reader and cancel unfinished input.
pub struct ExactByobReader {
    reader: ReadableStreamByobReader,
    read: Function,
    mode: ByobReadMode,
    buffer: Option<Uint8Array>,
    buffer_bytes: u32,
    deadline: DeadlineAtMs,
    stall: StallMs,
    eof: bool,
    deadline_phase: Option<DeadlinePhase>,
}

impl ExactByobReader {
    /// Lock a real BYOB stream. A non-byte stream fails closed (JS exceptions
    /// from getReader are caught rather than trapping).
    ///
    /// # Errors
    /// Rejects invalid buffer/quantum/time bounds and unavailable BYOB APIs.
    pub fn new(
        stream: &ReadableStream,
        buffer_bytes: u32,
        mode: ByobReadMode,
        deadline: DeadlineAtMs,
        stall: StallMs,
    ) -> Result<Self, StreamError> {
        validate_stall(stall)?;
        if !(1..=BYOB_HASH_CHUNK_BYTES).contains(&buffer_bytes)
            || matches!(mode, ByobReadMode::AtLeast(n) if n == 0 || n > buffer_bytes)
        {
            return Err(StreamError::InvalidBounds);
        }
        if now_ms() >= deadline.0 {
            return Err(StreamError::Deadline);
        }
        let options = ReadableStreamGetReaderOptions::new();
        options.set_mode(ReadableStreamReaderMode::Byob);
        let reader = method(stream.as_ref(), "getReader")
            .and_then(|get| get.call1(stream.as_ref(), options.as_ref()))
            .and_then(JsCast::dyn_into::<ReadableStreamByobReader>)
            .map_err(|_| StreamError::WorkerIo("body has no BYOB reader"))?;
        let name = match mode {
            ByobReadMode::AtLeast(_) => "readAtLeast",
            ByobReadMode::AnyProgress => "read",
        };
        let Ok(read) = method(reader.as_ref(), name) else {
            release(reader.as_ref(), Some("cancel"));
            return Err(StreamError::WorkerIo("native readAtLeast unavailable"));
        };
        Ok(Self {
            reader,
            read,
            mode,
            buffer: None,
            buffer_bytes,
            deadline,
            stall,
            eof: false,
            deadline_phase: None,
        })
    }

    /// The stage of the last deadline failure, for consumer error mapping.
    #[must_use]
    pub const fn deadline_phase(&self) -> Option<DeadlinePhase> {
        self.deadline_phase
    }

    async fn read_view(&mut self, count: u32) -> Result<Option<Uint8Array>, StreamError> {
        self.deadline_phase = None;
        if count == 0 || count > self.buffer_bytes {
            return Err(StreamError::InvalidReadLength);
        }
        if now_ms() >= self.deadline.0 {
            self.deadline_phase = Some(DeadlinePhase::Before);
            return Err(StreamError::Deadline);
        }
        if self.eof {
            return Ok(None);
        }
        let buffer = self
            .buffer
            .take()
            .unwrap_or_else(|| Uint8Array::new_with_length(self.buffer_bytes));
        let view = buffer.subarray(0, count);
        let quantum = match self.mode {
            ByobReadMode::AtLeast(n) => n.min(count),
            ByobReadMode::AnyProgress => 1,
        };
        let read = &self.read;
        let reader = &self.reader;
        let mode = self.mode;
        let operation = async {
            let promise = match mode {
                ByobReadMode::AtLeast(_) => {
                    read.call2(reader.as_ref(), &JsValue::from(quantum), view.as_ref())
                }
                ByobReadMode::AnyProgress => read.call1(reader.as_ref(), view.as_ref()),
            }?
            .dyn_into::<Promise>()?;
            JsFuture::from(promise).await
        };
        let result = race_body_deadline(
            self.deadline,
            self.stall,
            operation,
            &mut self.deadline_phase,
        )
        .await?
        .map_err(|_| StreamError::WorkerIo("native BYOB read failed"))?;
        self.eof = Reflect::get(&result, &JsValue::from_str("done"))
            .ok()
            .and_then(|v| v.as_bool())
            .ok_or(StreamError::WorkerIo("BYOB read omitted EOF indicator"))?;
        let returned = Reflect::get(&result, &JsValue::from_str("value"))
            .map_err(|_| StreamError::WorkerIo("BYOB read omitted buffer"))?;
        if self.eof && returned.is_undefined() {
            return Ok(None);
        }
        let view = returned
            .dyn_into::<Uint8Array>()
            .map_err(|_| StreamError::WorkerIo("BYOB read returned invalid view"))?;
        let len = view.length();
        if len == 0 && self.eof {
            return Ok(None);
        }
        if len > count {
            return Err(StreamError::LongBody);
        }
        if len == 0 || (len < quantum && !self.eof) {
            return Err(StreamError::WorkerIo(
                "body length disagreed with pinned range",
            ));
        }
        Ok(Some(view))
    }

    fn recycle(&mut self, view: &Uint8Array) {
        if !self.eof && view.buffer().byte_length() == self.buffer_bytes {
            self.buffer = Some(Uint8Array::new(&view.buffer()));
        }
    }

    /// Read exactly a bounded count, in one full-quantum BYOB call or several
    /// smaller progress calls. Rust copies are only made for this frame API.
    ///
    /// # Errors
    /// Rejects invalid counts, missing bytes, deadline and native I/O failures.
    pub async fn read_exact(&mut self, count: u32) -> Result<Vec<u8>, StreamError> {
        let first = self.read_view(count).await?.ok_or(StreamError::ShortBody)?;
        let mut bytes = first.to_vec();
        let mut remaining = count - first.length();
        self.recycle(&first);
        while remaining != 0 {
            let next = self
                .read_view(remaining)
                .await?
                .ok_or(StreamError::PartialBody)?;
            bytes.extend(next.to_vec());
            remaining -= next.length();
            self.recycle(&next);
        }
        Ok(bytes)
    }

    /// Probe actual EOF rather than trusting the advertised content length.
    ///
    /// # Errors
    /// Rejects trailing bytes, expiry or I/O failure.
    pub async fn finish(&mut self) -> Result<(), StreamError> {
        if self.read_view(1).await?.is_some() {
            return Err(StreamError::LongBody);
        }
        Ok(())
    }
}

impl Drop for ExactByobReader {
    fn drop(&mut self) {
        release(self.reader.as_ref(), (!self.eof).then_some("cancel"));
    }
}

struct DigestWriter {
    writer: WritableStreamDefaultWriter,
    closed: bool,
}

impl Drop for DigestWriter {
    fn drop(&mut self) {
        release(self.writer.as_ref(), (!self.closed).then_some("abort"));
    }
}

fn native_sha256() -> Result<(DigestWriter, JsFuture), StreamError> {
    let stream = (|| -> Result<_, JsValue> {
        let crypto = Reflect::get(&js_sys::global(), &JsValue::from_str("crypto"))?;
        let constructor = method(&crypto, "DigestStream")?;
        let stream = Reflect::construct(&constructor, &Array::of1(&JsValue::from_str("SHA-256")))?
            .dyn_into::<WritableStream>()?;
        let digest =
            Reflect::get(stream.as_ref(), &JsValue::from_str("digest"))?.dyn_into::<Promise>()?;
        Ok((stream, JsFuture::from(digest)))
    })()
    .map_err(|_| StreamError::WorkerIo("native SHA-256 DigestStream unavailable"))?;
    let (stream, digest) = stream;
    let writer = stream
        .get_writer()
        .map_err(|_| StreamError::WorkerIo("native SHA-256 writer unavailable"))?;
    Ok((
        DigestWriter {
            writer,
            closed: false,
        },
        digest,
    ))
}

/// Hash exact bytes using native `DigestStream` with bounded reusable buffers.
/// No payload is copied to Wasm; only the final 32-byte digest is copied.
/// The chosen `mode` controls latency/CPU trade-offs.
///
/// # Errors
/// Returns a length, deadline or runtime failure; unfinished streams are cancelled.
pub async fn hash_exact_body(
    stream: &ReadableStream,
    expected_bytes: u64,
    mode: ByobReadMode,
    deadline: DeadlineAtMs,
    stall: StallMs,
) -> Result<[u8; 32], StreamError> {
    let mut reader = ExactByobReader::new(stream, BYOB_HASH_CHUNK_BYTES, mode, deadline, stall)?;
    let (mut writer, digest) = native_sha256()?;
    let mut remaining = expected_bytes;
    while remaining != 0 {
        let count = u32::try_from(remaining.min(u64::from(BYOB_HASH_CHUNK_BYTES)))
            .map_err(|_| StreamError::InvalidBounds)?;
        let view = reader
            .read_view(count)
            .await?
            .ok_or(StreamError::ShortBody)?;
        if reader.eof && view.length() < count {
            return Err(StreamError::PartialBody);
        }
        within_body_deadline(deadline, stall, async {
            JsFuture::from(writer.writer.write_with_chunk(view.as_ref())).await
        })
        .await?
        .map_err(|_| StreamError::WorkerIo("native SHA-256 update failed"))?;
        reader.recycle(&view);
        remaining -= u64::from(view.length());
    }
    reader.finish().await?;
    within_body_deadline(deadline, stall, JsFuture::from(writer.writer.close()))
        .await?
        .map_err(|_| StreamError::WorkerIo("native SHA-256 close failed"))?;
    writer.closed = true;
    let digest = within_body_deadline(deadline, stall, digest)
        .await?
        .map_err(|_| StreamError::WorkerIo("native SHA-256 failed"))?
        .dyn_into::<ArrayBuffer>()
        .map_err(|_| StreamError::WorkerIo("native SHA-256 result width mismatch"))?;
    if digest.byte_length() != 32 {
        return Err(StreamError::WorkerIo(
            "native SHA-256 result width mismatch",
        ));
    }
    let mut bytes = [0; 32];
    Uint8Array::new(digest.as_ref()).copy_to(&mut bytes);
    Ok(bytes)
}

/// Require exact EOF and the pinned SHA-256, returning the verified digest.
///
/// # Errors
/// Returns any exact hash failure or `DigestMismatch`.
pub async fn verify_exact_body(
    stream: &ReadableStream,
    expected_bytes: u64,
    expected_sha256: &[u8; 32],
    mode: ByobReadMode,
    deadline: DeadlineAtMs,
    stall: StallMs,
) -> Result<[u8; 32], StreamError> {
    let digest = hash_exact_body(stream, expected_bytes, mode, deadline, stall).await?;
    if &digest != expected_sha256 {
        return Err(StreamError::DigestMismatch);
    }
    Ok(digest)
}
