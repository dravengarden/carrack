//! Exact-length streaming SHA-256 without object-sized allocations.
//!
//! The Worker implementation is adapted from Carrack revision `fa2f1b06`,
//! `crates/carrack-cf-data-plane/src/worker_stream.rs`. Native callers use
//! bounded `std::io` reads; Worker callers opt into native `DigestStream` and
//! 4 MiB reusable BYOB buffers.

#![forbid(unsafe_code)]

use thiserror::Error;

#[cfg(feature = "native")]
use std::io::{ErrorKind, Read};

#[cfg(feature = "native")]
use sha2::{Digest as _, Sha256};

/// Maximum native read request.
pub const NATIVE_READ_BUFFER_BYTES: usize = 64 * 1024;
/// Default reusable Worker buffer size.
pub const BYOB_HASH_CHUNK_BYTES: u32 = 4 * 1024 * 1024;

/// Immutable, absolute Unix epoch deadline in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeadlineAtMs(pub u64);

/// Maximum time between completed I/O progress quanta, in milliseconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StallMs(pub u64);

/// Selects the minimum progress required of each native BYOB call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ByobReadMode {
    /// Use workerd's native `readAtLeast`, with a caller-selected quantum.
    AtLeast(u32),
    /// Accept any nonempty progress; costs a JS/Wasm transition per read.
    AnyProgress,
}

/// Phase in which an immutable deadline was observed to expire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeadlinePhase {
    /// Before starting the native body operation.
    Before,
    /// The timer won while awaiting I/O.
    WhileAwaiting,
    /// The I/O completed, but its result was already too late.
    AfterCompletion,
}

/// Exact stream failures. No provider-supplied exception text is retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum StreamError {
    /// EOF arrived before any more requested bytes.
    #[error("short body")]
    ShortBody,
    /// EOF arrived with only part of the requested view.
    #[error("body length disagreed with pinned range")]
    PartialBody,
    /// Data followed the pinned end.
    #[error("body exceeded pinned length")]
    LongBody,
    /// The computed digest differs from the pinned SHA-256.
    #[error("SHA-256 disagreed with expected digest")]
    DigestMismatch,
    /// Blocking I/O error (without transport details).
    #[cfg(feature = "native")]
    #[error("native body read failed: {0:?}")]
    Io(ErrorKind),
    /// Invalid buffer or time bounds.
    #[error("invalid BYOB bounds")]
    InvalidBounds,
    /// Invalid requested read length.
    #[error("invalid BYOB read length")]
    InvalidReadLength,
    /// Immutable grant expired.
    #[error("body grant expired")]
    Deadline,
    /// Progress interval expired.
    #[error("body read/write deadline exceeded")]
    Stall,
    /// Native runtime error at a static, secret-free phase.
    #[error("{0}")]
    WorkerIo(&'static str),
}

/// Hash exactly `expected_bytes`, including an actual EOF probe. A response
/// that advertises the pinned length but is truncated or longer is an error.
/// The caller must pass the entire source, not a `Read::take` adapter that
/// would hide any excess bytes. Apply transport timeouts outside blocking I/O.
///
/// # Errors
/// Rejects short/long bodies and I/O failures.
#[cfg(feature = "native")]
pub fn hash_exact_read(
    mut reader: impl Read,
    expected_bytes: u64,
) -> Result<[u8; 32], StreamError> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0; NATIVE_READ_BUFFER_BYTES];
    let mut remaining = expected_bytes;
    while remaining != 0 {
        let count = usize::try_from(remaining.min(NATIVE_READ_BUFFER_BYTES as u64))
            .map_err(|_| StreamError::InvalidBounds)?;
        let n = read_retry(&mut reader, &mut buffer[..count])?;
        if n == 0 {
            return Err(StreamError::ShortBody);
        }
        if n > count {
            return Err(StreamError::LongBody);
        }
        hasher.update(&buffer[..n]);
        remaining -= n as u64;
    }
    if read_retry(&mut reader, &mut buffer[..1])? != 0 {
        return Err(StreamError::LongBody);
    }
    Ok(hasher.finalize().into())
}

#[cfg(feature = "native")]
fn read_retry(reader: &mut impl Read, buffer: &mut [u8]) -> Result<usize, StreamError> {
    loop {
        match reader.read(buffer) {
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(StreamError::Io(error.kind())),
            Ok(n) => return Ok(n),
        }
    }
}

/// Require both exact EOF and the expected SHA-256.
///
/// # Errors
/// Returns a length, digest or I/O failure.
#[cfg(feature = "native")]
pub fn verify_exact_read(
    reader: impl Read,
    expected_bytes: u64,
    expected_sha256: &[u8; 32],
) -> Result<(), StreamError> {
    let digest = hash_exact_read(reader, expected_bytes)?;
    if &digest != expected_sha256 {
        return Err(StreamError::DigestMismatch);
    }
    Ok(())
}

#[cfg(all(feature = "worker", target_arch = "wasm32"))]
mod worker;

#[cfg(all(feature = "worker", target_arch = "wasm32"))]
pub use worker::{ExactByobReader, hash_exact_body, verify_exact_body, within_body_deadline};

#[cfg(all(test, feature = "native"))]
mod tests {
    use super::*;
    use std::fmt::Write as _;
    use std::io;

    fn digest_hex(digest: [u8; 32]) -> String {
        digest.iter().fold(String::new(), |mut out, b| {
            write!(out, "{b:02x}").unwrap();
            out
        })
    }

    #[test]
    fn native_hash_known_digests_and_empty_body() {
        let abc = hash_exact_read(&b"abc"[..], 3).unwrap();
        assert_eq!(
            digest_hex(abc),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        verify_exact_read(&b"abc"[..], 3, &abc).unwrap();
        assert_eq!(
            digest_hex(hash_exact_read(&b""[..], 0).unwrap()),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn native_rejects_wrong_hash_short_body_and_trailing_bytes() {
        assert_eq!(
            verify_exact_read(&b"abc"[..], 3, &[0; 32]),
            Err(StreamError::DigestMismatch)
        );
        assert_eq!(hash_exact_read(&b"abc"[..], 4), Err(StreamError::ShortBody));
        assert_eq!(hash_exact_read(&b"abc"[..], 2), Err(StreamError::LongBody));
        assert_eq!(hash_exact_read(&b"x"[..], 0), Err(StreamError::LongBody));
        assert_eq!(hash_exact_read(&b""[..], 1), Err(StreamError::ShortBody));
        // Even a matching prefix digest cannot hide trailing data.
        let expected = hash_exact_read(&b"abc"[..], 3).unwrap();
        assert_eq!(
            verify_exact_read(&b"abcd"[..], 3, &expected),
            Err(StreamError::LongBody)
        );
    }

    struct Fragmented {
        remaining: u64,
        needs_interrupt: bool,
        largest_request: usize,
    }

    impl Read for Fragmented {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            self.largest_request = self.largest_request.max(buffer.len());
            if self.needs_interrupt {
                self.needs_interrupt = false;
                return Err(ErrorKind::Interrupted.into());
            }
            // Return smaller fragments than requested; never buffer the body.
            let n = usize::try_from(self.remaining.min(buffer.len() as u64).min(7_913)).unwrap();
            buffer[..n].fill(b'a');
            self.remaining -= n as u64;
            Ok(n)
        }
    }

    #[test]
    fn native_fragmented_multibuffer_stream_is_bounded_and_retries_interrupts() {
        // Standard SHA-256 million 'a' vector.
        let mut reader = Fragmented {
            remaining: 1_000_000,
            needs_interrupt: true,
            largest_request: 0,
        };
        assert_eq!(
            digest_hex(hash_exact_read(&mut reader, 1_000_000).unwrap()),
            "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
        );
        assert_eq!(reader.remaining, 0);
        assert_eq!(reader.largest_request, NATIVE_READ_BUFFER_BYTES);
    }

    #[test]
    fn native_read_errors_and_nonconforming_reader_do_not_confirm() {
        struct Failing;
        impl Read for Failing {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                Err(ErrorKind::ConnectionReset.into())
            }
        }
        struct Overreport;
        impl Read for Overreport {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                Ok(buffer.len() + 1)
            }
        }

        // An error during the EOF probe also prevents success.
        for size in [0, 1] {
            assert_eq!(
                hash_exact_read(Failing, size),
                Err(StreamError::Io(ErrorKind::ConnectionReset))
            );
        }

        assert_eq!(hash_exact_read(Overreport, 1), Err(StreamError::LongBody));
    }
}
