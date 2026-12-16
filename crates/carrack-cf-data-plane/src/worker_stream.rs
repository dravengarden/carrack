//! Carrack compatibility adapters for the runtime-independent exact-stream leaf.
//! Preserve the existing native workerd full-chunk profile and error strings.

pub use carrack_exact_stream::{DeadlinePhase, StreamError};
use std::future::Future;
use web_sys::ReadableStream;

use crate::carrenc1_webcrypto::StreamSealError;

#[cfg(target_arch = "wasm32")]
use carrack_exact_stream::{ByobReadMode, DeadlineAtMs, StallMs};

/// Fixed native buffer for whole-object read-back and hashing.
pub const NATIVE_HASH_CHUNK_BYTES: u32 = carrack_exact_stream::BYOB_HASH_CHUNK_BYTES;

/// Map the leaf's typed failures to Carrack's existing seal messages.
#[must_use]
pub fn seal_stream_error(error: StreamError) -> StreamSealError {
    StreamSealError(error.to_string())
}

/// Race against the immutable grant expiry and bounded body progress.
///
/// # Errors
/// Returns a grant-expiry, stall or runtime error.
pub async fn within_body_deadline<F: Future>(
    expires_at_ms: u64,
    stall_ms: u64,
    operation: F,
) -> Result<F::Output, StreamSealError> {
    #[cfg(target_arch = "wasm32")]
    {
        carrack_exact_stream::within_body_deadline(
            DeadlineAtMs(expires_at_ms),
            StallMs(stall_ms),
            operation,
        )
        .await
        .map_err(seal_stream_error)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (expires_at_ms, stall_ms, operation);
        std::future::ready(Err(StreamSealError(
            "native Worker stream unavailable".into(),
        )))
        .await
    }
}

/// Exact-length reader with Carrack's full-frame `readAtLeast` progress quantum.
pub struct ExactByobReader {
    #[cfg(target_arch = "wasm32")]
    inner: carrack_exact_stream::ExactByobReader,
}

impl ExactByobReader {
    /// Lock a real byte stream with a full-chunk BYOB buffer.
    ///
    /// # Errors
    /// Invalid bounds, grant expiry or unavailable BYOB runtime.
    pub fn new(
        stream: &ReadableStream,
        chunk_bytes: u32,
        expires_at_ms: u64,
        stall_ms: u64,
    ) -> Result<Self, StreamSealError> {
        Self::new_typed(stream, chunk_bytes, expires_at_ms, stall_ms).map_err(seal_stream_error)
    }

    /// Construct the full-quantum reader with typed errors for seal adapters.
    ///
    /// # Errors
    /// Invalid bounds, grant expiry or unavailable BYOB runtime.
    pub fn new_typed(
        stream: &ReadableStream,
        chunk_bytes: u32,
        expires_at_ms: u64,
        stall_ms: u64,
    ) -> Result<Self, StreamError> {
        #[cfg(target_arch = "wasm32")]
        {
            Ok(Self {
                inner: carrack_exact_stream::ExactByobReader::new(
                    stream,
                    chunk_bytes,
                    ByobReadMode::AtLeast(chunk_bytes),
                    DeadlineAtMs(expires_at_ms),
                    StallMs(stall_ms),
                )?,
            })
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = (stream, chunk_bytes, expires_at_ms, stall_ms);
            Err(StreamError::WorkerIo("native Worker stream unavailable"))
        }
    }

    /// Read an exact bounded chunk into Rust for frame authentication.
    ///
    /// # Errors
    /// Returns a length, deadline, or I/O error.
    pub async fn read_exact(&mut self, count: u32) -> Result<Vec<u8>, StreamSealError> {
        self.read_exact_typed(count)
            .await
            .map_err(seal_stream_error)
    }

    /// Read an exact chunk while retaining the typed leaf error.
    ///
    /// # Errors
    /// Invalid count, short body, grant expiry, stall or native I/O failure.
    pub async fn read_exact_typed(&mut self, count: u32) -> Result<Vec<u8>, StreamError> {
        #[cfg(target_arch = "wasm32")]
        {
            self.inner.read_exact(count).await
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            let _ = count;
            std::future::ready(Err(StreamError::WorkerIo(
                "native Worker stream unavailable",
            )))
            .await
        }
    }

    /// Require actual EOF after the pinned length.
    ///
    /// # Errors
    /// Returns an error for trailing bytes or failed/deadline-bound I/O.
    pub async fn finish(&mut self) -> Result<(), StreamSealError> {
        self.finish_typed().await.map_err(seal_stream_error)
    }

    /// Require EOF while retaining the typed leaf error.
    ///
    /// # Errors
    /// Extra bytes, grant expiry, stall or native I/O failure.
    pub async fn finish_typed(&mut self) -> Result<(), StreamError> {
        #[cfg(target_arch = "wasm32")]
        {
            self.inner.finish().await
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            std::future::ready(Err(StreamError::WorkerIo(
                "native Worker stream unavailable",
            )))
            .await
        }
    }
    /// Deadline phase of the last read, if it expired.
    #[must_use]
    pub const fn deadline_phase(&self) -> Option<DeadlinePhase> {
        #[cfg(target_arch = "wasm32")]
        {
            self.inner.deadline_phase()
        }
        #[cfg(not(target_arch = "wasm32"))]
        {
            None
        }
    }
}

/// Native SHA-256 with 4 MiB reusable buffers, returned as lowercase hex.
///
/// # Errors
/// Rejects short/long bodies, expired grants, stalls and native I/O failures.
pub async fn hash_exact_body(
    stream: &ReadableStream,
    expected_bytes: u64,
    expires_at_ms: u64,
    stall_ms: u64,
) -> Result<String, StreamSealError> {
    #[cfg(target_arch = "wasm32")]
    {
        carrack_exact_stream::hash_exact_body(
            stream,
            expected_bytes,
            ByobReadMode::AtLeast(NATIVE_HASH_CHUNK_BYTES),
            DeadlineAtMs(expires_at_ms),
            StallMs(stall_ms),
        )
        .await
        .map(hex::encode)
        .map_err(seal_stream_error)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (stream, expected_bytes, expires_at_ms, stall_ms);
        std::future::ready(Err(StreamSealError(
            "native Worker stream unavailable".into(),
        )))
        .await
    }
}

/// Verify exact bytes and return the pinned digest as lowercase hex.
///
/// # Errors
/// Rejects invalid digest, short/long body, mismatch, expiry or native I/O failure.
pub async fn verify_exact_body(
    stream: &ReadableStream,
    expected_bytes: u64,
    expected_sha256: &[u8; 32],
    expires_at_ms: u64,
    stall_ms: u64,
) -> Result<String, StreamSealError> {
    #[cfg(target_arch = "wasm32")]
    {
        carrack_exact_stream::verify_exact_body(
            stream,
            expected_bytes,
            expected_sha256,
            ByobReadMode::AtLeast(NATIVE_HASH_CHUNK_BYTES),
            DeadlineAtMs(expires_at_ms),
            StallMs(stall_ms),
        )
        .await
        .map(hex::encode)
        .map_err(seal_stream_error)
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        let _ = (
            stream,
            expected_bytes,
            expected_sha256,
            expires_at_ms,
            stall_ms,
        );
        std::future::ready(Err(StreamSealError(
            "native Worker stream unavailable".into(),
        )))
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preserves_legacy_stream_error_strings() {
        for (error, message) in [
            (StreamError::Deadline, "body grant expired"),
            (StreamError::Stall, "body read/write deadline exceeded"),
            (StreamError::ShortBody, "short body"),
            (
                StreamError::PartialBody,
                "body length disagreed with pinned range",
            ),
            (StreamError::LongBody, "body exceeded pinned length"),
            (StreamError::InvalidBounds, "invalid BYOB bounds"),
            (StreamError::InvalidReadLength, "invalid BYOB read length"),
            (
                StreamError::WorkerIo("native SHA-256 failed"),
                "native SHA-256 failed",
            ),
        ] {
            assert_eq!(seal_stream_error(error).0, message);
        }
    }
}
