use std::fmt;
use std::io::{self, Read};
use std::time::{Duration, Instant};

use thiserror::Error;

use crate::{BudgetError, ByteRange, CancelToken, ProviderKernelBounds, RunBudget};

/// Immutable identity and expected bytes of one logical download.
#[derive(Clone)]
pub struct DownloadObjectSpec {
    /// Opaque caller-owned object identifier, not a request URL.
    pub object_id: String,
    /// Exact byte length.
    pub size_bytes: u64,
    /// Expected full-object SHA-256, in binary form.
    pub expected_sha256: [u8; 32],
    /// Optional provider identity pin (e.g. for a signed If-Match header).
    pub etag: Option<String>,
}

impl fmt::Debug for DownloadObjectSpec {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DownloadObjectSpec")
            .field("object_id", &"[redacted]")
            .field("size_bytes", &self.size_bytes)
            .field("etag", &self.etag.as_ref().map(|_| "[redacted]"))
            .finish_non_exhaustive()
    }
}

/// Per-open context. Source preparation/refresh must honor the same attempt
/// deadline, stall interval and cooperative cancellation as the transport.
#[derive(Clone, Debug)]
pub struct AttemptContext {
    /// One-based open index for this logical range/object.
    pub attempt_index: u16,
    /// Number of failed attempts so far (not refreshes).
    pub failed_attempts: u8,
    /// Number of progress continuations.
    pub continuations: u8,
    /// Number of credential/URL refresh retries.
    pub refresh_retries: u8,
    /// Previous attempt was evicted or interrupted; discard its connection.
    pub force_connection_close: bool,
    /// Absolute, permit-gated attempt deadline.
    pub attempt_deadline: Instant,
    /// Maximum interval without progress.
    pub stall_timeout: Duration,
    /// Cooperative run cancellation.
    pub cancel: CancelToken,
}

/// An ephemeral provider-prepared GET. Never serialize it or log its values.
/// The transport uses the exact supplied URL, signed headers and Range.
#[derive(Clone)]
pub struct PreparedRequest {
    /// Exact (possibly presigned) URL.
    pub url: String,
    /// Raw request header occurrences, including any provider identity pins.
    pub headers: Vec<(String, String)>,
    cancel: CancelToken,
}

impl PreparedRequest {
    /// Prepare a request with a fresh token. The executor binds its run token
    /// before handing this request to the transport.
    #[must_use]
    pub fn new(url: String, headers: Vec<(String, String)>) -> Self {
        Self {
            url,
            headers,
            cancel: CancelToken::new(),
        }
    }

    /// Attach the active run token (also usable by downstream conformance tests).
    #[must_use]
    pub fn with_cancel_token(mut self, cancel: CancelToken) -> Self {
        self.cancel = cancel;
        self
    }

    /// The transport must check this token before/between blocking phases.
    #[must_use]
    pub const fn cancel_token(&self) -> &CancelToken {
        &self.cancel
    }
}

impl fmt::Debug for PreparedRequest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Redact ALL header names/values, not just a fixed list of known auth
        // schemes: provider-specific signed headers are also capabilities.
        formatter
            .debug_struct("PreparedRequest")
            .field("url", &"[redacted]")
            .field("headers", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Classified provider failure; never stores a raw URL, token or exception.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum SourceError {
    /// Request preparation/refresh failed.
    #[error("source could not prepare the download attempt")]
    Preparation,
    /// Source identity no longer matches the pinned object.
    #[error("source object identity mismatch")]
    Identity,
    /// Source rejected the request non-retryably.
    #[error("source rejected the download request")]
    Rejected,
    /// Source preparation was cancelled.
    #[error("source preparation cancelled")]
    Cancelled,
    /// Source preparation exceeded its deadline.
    #[error("source preparation deadline exceeded")]
    Deadline,
}

/// Source-owned classification of non-success HTTP responses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptDisposition {
    /// Route-scoped rate limit. Never shorten the server's Retry-After.
    RateLimit {
        /// Server-directed delay, if present. Use `Duration::MAX` for overflow
        /// rather than converting a valid but unrepresentable delay to absent.
        retry_after: Option<Duration>,
    },
    /// Retry with fresh credentials or a fresh signed URL, under a separate cap.
    CredentialOrUrlExpired,
    /// Transient failure consuming the normal retry/continuation budget.
    Retryable,
    /// Non-retryable source rejection.
    Fatal {
        /// Secret-free, typed reason.
        reason: SourceError,
    },
}

/// Provider-specific hooks for exactly one immutable logical object. The source
/// owns URL validation, authorization, signing and refresh; the kernel never
/// interprets provider credentials or persists them.
///
/// Implementations must keep `object_spec` and `kernel_bounds` stable for a run.
/// They must prepare a new GET on *every* attempt, include the requested exact
/// Range (or no Range for whole objects), any required identity pins, and use
/// identity encoding. Do not perform unbounded I/O in a source hook.
pub trait RangeObjectSource: Sync {
    /// Pinned size, digest and identity.
    fn object_spec(&self) -> &DownloadObjectSpec;
    /// Provider-local geometry and lifetime ceilings.
    fn kernel_bounds(&self) -> ProviderKernelBounds;
    /// Prepare precisely one open, including any necessary credential refresh.
    ///
    /// # Errors
    /// Returns a typed preparation failure if no valid request can be made.
    fn prepare_attempt(
        &self,
        range: Option<ByteRange>,
        attempt: AttemptContext,
    ) -> Result<PreparedRequest, SourceError>;
    /// Classify a non-success response, with bounded, explicitly framed error
    /// body state. Only a Complete body can prove a body-specific condition.
    fn classify_response(
        &self,
        status: u16,
        headers: &[(String, String)],
        body: &BoundedErrorBody,
    ) -> AttemptDisposition;
}

/// A strict, single HTTP Content-Range observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ContentRange {
    /// Inclusive HTTP bounds represented as offset/length.
    pub range: ByteRange,
    /// Complete object length (never an unknown '*').
    pub total_bytes: u64,
}

/// Framing failures; never echo remote header values.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum ProtocolError {
    /// Missing, duplicate, malformed or conflicting Content-Range.
    #[error("invalid or mismatched single Content-Range")]
    ContentRange,
    /// Unexpected status for the requested operation.
    #[error("unexpected download response status")]
    Status,
    /// Unwanted transformation by the transport/server.
    #[error("download response is not identity encoded")]
    Encoding,
    /// Contradictory or malformed Content-Length.
    #[error("download response length mismatch")]
    Length,
}

fn decimal(raw: &str) -> Option<u64> {
    if raw.is_empty()
        || (raw.len() > 1 && raw.starts_with('0'))
        || !raw.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    raw.parse().ok()
}

/// Parse exactly one raw Content-Range value: bytes start-end/total.
/// Inspect every header occurrence, including duplicates with identical values
/// and non-UTF-8 bytes. Reject wildcard totals, noncanonical numbers, lists,
/// extra whitespace, reversed/out-of-bounds ranges and integer overflow.
///
/// # Errors
/// Returns a framing error unless precisely one well-formed range exists.
pub fn parse_single_content_range<'a>(
    headers: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> Result<ContentRange, ProtocolError> {
    let mut values = headers
        .into_iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-range"));
    let (_, raw) = values.next().ok_or(ProtocolError::ContentRange)?;
    if values.next().is_some() {
        return Err(ProtocolError::ContentRange);
    }
    let parse = || {
        let value = std::str::from_utf8(raw).ok()?.strip_prefix("bytes ")?;
        let (range, total) = value.split_once('/')?;
        let (start, end) = range.split_once('-')?;
        let start = decimal(start)?;
        let end = decimal(end)?;
        let total = decimal(total)?;
        if start > end || end >= total {
            return None;
        }
        Some(ContentRange {
            range: ByteRange {
                offset: start,
                len: end - start + 1,
            },
            total_bytes: total,
        })
    };
    parse().ok_or(ProtocolError::ContentRange)
}

/// Check a 206 response's complete raw header set against the exact request.
///
/// # Errors
/// Returns an error on any invalid, duplicate or mismatched Content-Range.
pub fn validate_single_content_range<'a>(
    headers: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    expected: ByteRange,
    total_bytes: u64,
) -> Result<(), ProtocolError> {
    let actual = parse_single_content_range(headers)?;
    if actual.range != expected || actual.total_bytes != total_bytes {
        return Err(ProtocolError::ContentRange);
    }
    Ok(())
}

/// Inspect all Content-Encoding occurrences, including invalid UTF-8.
pub fn has_non_identity_content_encoding<'a>(
    headers: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> bool {
    headers.into_iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("content-encoding")
            && std::str::from_utf8(value)
                .map_or(true, |value| !value.trim().eq_ignore_ascii_case("identity"))
    })
}

/// Validate status, exact Range geometry, identity encoding and optional
/// Content-Length before reading a successful response body.
///
/// # Errors
/// Returns a framing error; a malformed success is never retried as progress.
pub fn validate_response_headers(
    status: u16,
    headers: &[(String, String)],
    requested: Option<ByteRange>,
    size_bytes: u64,
) -> Result<(), ProtocolError> {
    let raw = || {
        headers
            .iter()
            .map(|(key, value)| (key.as_str(), value.as_bytes()))
    };
    if let Some(range) = requested {
        if status != 206 {
            return Err(ProtocolError::Status);
        }
        validate_single_content_range(raw(), range, size_bytes)?;
    } else {
        if status != 200 {
            return Err(ProtocolError::Status);
        }
        if headers
            .iter()
            .any(|(key, _)| key.eq_ignore_ascii_case("content-range"))
        {
            return Err(ProtocolError::ContentRange);
        }
    }
    if has_non_identity_content_encoding(raw()) {
        return Err(ProtocolError::Encoding);
    }
    let mut lengths = headers
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("content-length"));
    if let Some((_, length)) = lengths.next()
        && (decimal(length.trim()) != Some(requested.map_or(size_bytes, |range| range.len))
            || lengths.next().is_some())
    {
        return Err(ProtocolError::Length);
    }
    Ok(())
}

/// Result of reading a bounded non-success body. Only Complete establishes a
/// clean EOF; never classify interrupted or oversized prefixes as credentials
/// or provider-specific rate limits.
#[derive(Clone, Eq, PartialEq)]
pub enum BoundedErrorBody {
    /// Full body through clean EOF.
    Complete(Vec<u8>),
    /// Transport error or attempt deadline before clean EOF.
    Interrupted,
    /// Body exceeded the configured retained byte limit.
    Oversized,
    /// Caller cancelled the run.
    Cancelled,
}

impl fmt::Debug for BoundedErrorBody {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Complete(bytes) => formatter
                .debug_struct("Complete")
                .field("len", &bytes.len())
                .finish(),
            Self::Interrupted => formatter.write_str("Interrupted"),
            Self::Oversized => formatter.write_str("Oversized"),
            Self::Cancelled => formatter.write_str("Cancelled"),
        }
    }
}

/// Sans-IO bounded body reader shared by async chunk streams and blocking Read.
pub struct ErrorBodyReader {
    body: Vec<u8>,
    limit: usize,
    oversized: bool,
}

impl ErrorBodyReader {
    /// Allocate at most the configured error body capacity.
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            body: Vec::with_capacity(limit),
            limit,
            oversized: false,
        }
    }

    /// Charge the whole received chunk, then retain it only if it fits.
    /// Returns false when the body is oversized (the caller should stop).
    ///
    /// # Errors
    /// Global byte-budget exhaustion is terminal.
    pub fn push(&mut self, chunk: &[u8], budget: &RunBudget) -> Result<bool, BudgetError> {
        budget.try_reserve_bytes(chunk.len() as u64)?;
        if self.oversized || chunk.len() > self.limit - self.body.len() {
            self.oversized = true;
            self.body.clear();
            return Ok(false);
        }
        self.body.extend_from_slice(chunk);
        Ok(true)
    }

    /// Finish after a clean EOF (not after a transport error).
    #[must_use]
    pub fn finish(self) -> BoundedErrorBody {
        if self.oversized {
            BoundedErrorBody::Oversized
        } else {
            BoundedErrorBody::Complete(self.body)
        }
    }
}

/// Blocking adapter for the same bounded error-body reader. The supplied
/// reader must itself honor the blocking transport's per-read stall/deadline
/// contract; this function cannot interrupt an arbitrary blocking Read.
///
/// # Errors
/// Returns a terminal budget error (including for the overflow probe byte).
pub fn read_bounded_error_body(
    body: &mut dyn Read,
    limit: usize,
    budget: &RunBudget,
    cancel: &CancelToken,
    attempt_deadline: Instant,
) -> Result<BoundedErrorBody, BudgetError> {
    let mut reader = ErrorBodyReader::new(limit);
    let mut buf = [0_u8; 4096];
    loop {
        if cancel.is_cancelled() {
            return Ok(BoundedErrorBody::Cancelled);
        }
        if Instant::now() >= attempt_deadline {
            return Ok(BoundedErrorBody::Interrupted);
        }
        // Include exactly one overflow probe at the cap.
        let capacity = (limit - reader.body.len()).saturating_add(1).min(buf.len());
        let read = match body.read(&mut buf[..capacity]) {
            Ok(n) => n,
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => {
                return Ok(if cancel.is_cancelled() {
                    BoundedErrorBody::Cancelled
                } else {
                    BoundedErrorBody::Interrupted
                });
            }
        };
        let fits = reader.push(&buf[..read], budget)?;
        if cancel.is_cancelled() {
            return Ok(BoundedErrorBody::Cancelled);
        }
        if Instant::now() >= attempt_deadline {
            return Ok(BoundedErrorBody::Interrupted);
        }
        if !fits {
            return Ok(BoundedErrorBody::Oversized);
        }
        if read == 0 {
            return Ok(reader.finish());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redact_prepared_request_and_response() {
        let request = PreparedRequest::new(
            "https://example.invalid/?signature=secret-url".to_owned(),
            vec![
                ("Authorization".to_owned(), "Bearer secret-token".to_owned()),
                ("x-provider-pin".to_owned(), "secret-pin".to_owned()),
            ],
        );
        let printed = format!(
            "{request:?} {:?}",
            BoundedErrorBody::Complete(b"secret-body".to_vec())
        );
        assert!(!printed.contains("secret"));
        assert!(!printed.contains("example.invalid"));
        assert!(!printed.contains("Authorization"));
        assert!(printed.contains("[redacted]"));
    }
}
