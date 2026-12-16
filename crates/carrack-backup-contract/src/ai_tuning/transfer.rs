//! AI-safe generalized V2 transfer profile configuration, compiled-in per-case
//! kernel bounds, cross-field mathematical invariants, and built-in legacy
//! reproduction + hardened presets.
//!
//! Reuses [`crate::ai_tuning::jsonc`] and [`TuningValidationIssue`] /
//! [`TuningValidationReport`] so offline clean-machine recovery and future
//! Control-managed tuning enforce the exact same compiled-in kernel contract.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha2::{Digest as _, Sha256};

use super::jsonc::{MAX_TUNING_SCOPE_JSON_BYTES, parse_strict_jsonc_value};
use super::{
    ConstraintSource, MAX_VALIDATION_ISSUES, TuningFieldDiff, TuningValidationIssue,
    TuningValidationReport, diagnostic_type_name, is_hard_sealed_field,
    redacted_hard_sealed_actual, valid_scope_id,
};

/// Schema tag for one AI-safe transfer profile JSONC file.
pub const TRANSFER_PROFILE_SCHEMA: &str = "carrack-transfer-profile/v1";
/// Schema tag for one structured Range-level transfer telemetry report.
pub const TRANSFER_TELEMETRY_SCHEMA: &str = "carrack-transfer-telemetry/v1";
/// Hard aggregate streaming memory ceiling across all active workers (64 MiB).
pub const TRANSFER_MAX_MEMORY_BYTES: u64 = 64 * MIB;
/// Fixed per-worker streaming/HTTP chunk overhead included in the memory envelope (256 KiB).
pub const TRANSFER_PER_WORKER_OVERHEAD_BYTES: u64 = 256 * KIB;
/// Minimum write buffer alignment (256 KiB).
pub const TRANSFER_WRITE_BUFFER_ALIGNMENT_BYTES: u64 = 256 * KIB;
/// Minimum range threshold / chunk alignment (1 MiB).
pub const TRANSFER_RANGE_ALIGNMENT_BYTES: u64 = MIB;
/// Hard ceiling on total HTTP opens per planned range (`attempts + continuations`).
pub const TRANSFER_MAX_OPENS_PER_RANGE: u16 = 10;
/// Maximum number of named profiles allowed in one JSONC transfer config file.
pub const TRANSFER_MAX_NAMED_PROFILES: usize = 32;

/// Reviewed discrete multipart part sizes admitted by Control for `r2_staging_upload`.
pub const R2_STAGING_REVIEWED_PART_SIZES: &[u64] = &[
    256 * MIB,
    192 * MIB,
    128 * MIB,
    96 * MIB,
    64 * MIB,
    48 * MIB,
    32 * MIB,
];

const KIB: u64 = 1_024;
const MIB: u64 = 1_048_576;
const GDRIVE_P25_FLOOR_BPS: u64 = 96 * KIB;

/// Distinguishes Control-managed fleet execution from isolated Zero-D1 recovery.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferAuthorityMode {
    /// Managed fleet execution consuming only a Control-issued immutable profile.
    ControlManaged,
    /// Zero-D1 recovery or clean-machine drill consuming built-in or validated local profiles.
    StandaloneRecovery,
}

/// Provenance recorded in transfer telemetry to prevent authority conflation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferAuthoritySource {
    /// Compiled-in named preset selected without an external file.
    Builtin,
    /// Operator or AI-authored local JSONC file validated by compiled-in kernel bounds.
    LocalUnattested,
    /// Task-bound immutable profile issued by Control in `ControlManaged` mode (Phase B).
    ControlManaged,
    /// Exported Control profile verified against a compiled-in signing key (Phase B).
    ControlVerifiedExport,
}

/// Transfer direction for a [`TransferCaseClass`].
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    /// Direct download / restore.
    Download,
    /// Host-to-staging upload.
    Upload,
}

/// Case-specific transport class pinning routing, provider capabilities, and kernel bounds.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferCaseClass {
    /// Direct Google Drive revision download (`v2-restore-fetch`, `v2-drill fetch`).
    GdriveDirectDownload,
    /// Direct R2 S3 whole-object-only materialization (mandatory `.no_proxy()`).
    R2DirectDownloadWhole,
    /// Direct R2 S3 mixed whole + Range materialization (mandatory `.no_proxy()`, `ETag` `If-Match`).
    R2DirectDownloadMixed,
    /// Direct R2 S3 large-object-only materialization (mandatory `.no_proxy()`, `ETag` `If-Match`).
    R2DirectDownloadLarge,
    /// Direct Aliyun Drive restore pinned to verified 4 MiB Range capability.
    AliyunDirectDownload,
    /// Host-to-R2 staging multipart upload geometry inputs (Phase B wiring).
    R2StagingUpload,
}

impl TransferCaseClass {
    /// All supported case classes in canonical order.
    pub const ALL: &'static [Self] = &[
        Self::GdriveDirectDownload,
        Self::R2DirectDownloadWhole,
        Self::R2DirectDownloadMixed,
        Self::R2DirectDownloadLarge,
        Self::AliyunDirectDownload,
        Self::R2StagingUpload,
    ];

    /// Canonical wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GdriveDirectDownload => "gdrive_direct_download",
            Self::R2DirectDownloadWhole => "r2_direct_download_whole",
            Self::R2DirectDownloadMixed => "r2_direct_download_mixed",
            Self::R2DirectDownloadLarge => "r2_direct_download_large",
            Self::AliyunDirectDownload => "aliyun_direct_download",
            Self::R2StagingUpload => "r2_staging_upload",
        }
    }

    /// Parses canonical case-class string.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "gdrive_direct_download" => Some(Self::GdriveDirectDownload),
            "r2_direct_download_whole" => Some(Self::R2DirectDownloadWhole),
            "r2_direct_download_mixed" => Some(Self::R2DirectDownloadMixed),
            "r2_direct_download_large" => Some(Self::R2DirectDownloadLarge),
            "aliyun_direct_download" => Some(Self::AliyunDirectDownload),
            "r2_staging_upload" => Some(Self::R2StagingUpload),
            _ => None,
        }
    }

    /// Direction of this transfer case class.
    #[must_use]
    pub const fn direction(self) -> TransferDirection {
        match self {
            Self::R2StagingUpload => TransferDirection::Upload,
            Self::GdriveDirectDownload
            | Self::R2DirectDownloadWhole
            | Self::R2DirectDownloadMixed
            | Self::R2DirectDownloadLarge
            | Self::AliyunDirectDownload => TransferDirection::Download,
        }
    }

    /// Whether this case class requires `.no_proxy()` native physical routing.
    #[must_use]
    pub const fn requires_no_proxy_native_route(self) -> bool {
        matches!(
            self,
            Self::R2DirectDownloadWhole
                | Self::R2DirectDownloadMixed
                | Self::R2DirectDownloadLarge
                | Self::AliyunDirectDownload
        )
    }

    /// Whether ranged requests are enabled for this case class.
    #[must_use]
    pub const fn supports_ranges(self) -> bool {
        matches!(
            self,
            Self::GdriveDirectDownload
                | Self::R2DirectDownloadMixed
                | Self::R2DirectDownloadLarge
                | Self::AliyunDirectDownload
        )
    }

    /// Canonical D1 `scope_id` for Phase B enrollment (`<case_class>.<profile_name>`).
    ///
    /// # Errors
    ///
    /// Returns an error if `profile_name` is invalid or makes the combined scope ID invalid.
    pub fn d1_scope_id(self, profile_name: &str) -> Result<String, &'static str> {
        if !valid_profile_name(profile_name) {
            return Err("invalid transfer profile name");
        }
        let combined = format!("{}.{profile_name}", self.as_str());
        if valid_scope_id(&combined) {
            Ok(combined)
        } else {
            Err("transfer scope ID exceeds valid_scope_id bounds")
        }
    }

    /// Compiled-in named presets available for this case class.
    #[must_use]
    pub const fn builtin_preset_names(self) -> &'static [&'static str] {
        match self {
            Self::GdriveDirectDownload => &["default", "legacy_v030"],
            Self::R2DirectDownloadWhole
            | Self::R2DirectDownloadMixed
            | Self::R2DirectDownloadLarge
            | Self::AliyunDirectDownload
            | Self::R2StagingUpload => &["default"],
        }
    }
}

/// Validates a transfer profile name (`1..=64` ASCII `[a-z0-9_-]`).
#[must_use]
pub fn valid_profile_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// HTTP protocol version selection policy.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpVersionPolicy {
    /// Pin HTTP/1.1 to avoid single-TCP HTTP/2 head-of-line blocking under throttled routes.
    Http1Only,
    /// Allow standard ALPN negotiation.
    AutoAlpn,
}

impl HttpVersionPolicy {
    /// Canonical string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Http1Only => "http1_only",
            Self::AutoAlpn => "auto_alpn",
        }
    }

    /// Parses canonical string representation.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "http1_only" => Some(Self::Http1Only),
            "auto_alpn" => Some(Self::AutoAlpn),
            _ => None,
        }
    }
}

/// Compiled-in per-case kernel bounds for download transfer profiles.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct DownloadKernelBounds {
    /// Maximum allowed `max_concurrency`.
    pub max_concurrency_max: u16,
    /// Maximum allowed `max_active_ranged_objects`.
    pub max_active_ranged_objects_max: u16,
    /// Minimum allowed `range_threshold_bytes` (`0` for whole-only).
    pub range_threshold_bytes_min: u64,
    /// Maximum allowed `range_threshold_bytes` (`0` for whole-only).
    pub range_threshold_bytes_max: u64,
    /// Minimum allowed `range_chunk_bytes` (`0` for whole-only).
    pub range_chunk_bytes_min: u64,
    /// Maximum allowed `range_chunk_bytes` (`0` for whole-only).
    pub range_chunk_bytes_max: u64,
    /// Maximum allowed `max_ranges_per_object`.
    pub max_ranges_per_object_max: u16,
    /// Maximum allowed `http_connection_pools`.
    pub http_connection_pools_max: u8,
    /// Minimum allowed `connect_timeout_ms`.
    pub connect_timeout_ms_min: u64,
    /// Maximum allowed `connect_timeout_ms`.
    pub connect_timeout_ms_max: u64,
    /// Minimum allowed `idle_read_timeout_ms`.
    pub idle_read_timeout_ms_min: u64,
    /// Maximum allowed `idle_read_timeout_ms`.
    pub idle_read_timeout_ms_max: u64,
    /// Minimum allowed `range_deadline_ms`.
    pub range_deadline_ms_min: u64,
    /// Maximum allowed `range_deadline_ms`.
    pub range_deadline_ms_max: u64,
    /// Minimum non-zero `min_progress_bytes_per_sec` (`0` always allowed to disable).
    pub min_progress_bps_min_nonzero: u64,
    /// Maximum allowed `min_progress_bytes_per_sec`.
    pub min_progress_bps_max: u64,
    /// Minimum allowed `progress_grace_ms`.
    pub progress_grace_ms_min: u64,
    /// Maximum allowed `progress_grace_ms`.
    pub progress_grace_ms_max: u64,
    /// Maximum allowed `max_continuations_per_range`.
    pub max_continuations_per_range_max: u8,
    /// Minimum allowed `max_range_attempts`.
    pub max_range_attempts_min: u8,
    /// Maximum allowed `max_range_attempts`.
    pub max_range_attempts_max: u8,
    /// Minimum allowed `retry_backoff_base_ms`.
    pub retry_backoff_base_ms_min: u64,
    /// Maximum allowed `retry_backoff_base_ms`.
    pub retry_backoff_base_ms_max: u64,
    /// Minimum allowed `retry_backoff_max_ms`.
    pub retry_backoff_max_ms_min: u64,
    /// Maximum allowed `retry_backoff_max_ms`.
    pub retry_backoff_max_ms_max: u64,
    /// Minimum allowed `rate_limit_recovery_clean_ranges`.
    pub rate_limit_recovery_clean_ranges_min: u16,
    /// Maximum allowed `rate_limit_recovery_clean_ranges`.
    pub rate_limit_recovery_clean_ranges_max: u16,
    /// Minimum allowed `rate_limit_cooldown_ms`.
    pub rate_limit_cooldown_ms_min: u64,
    /// Maximum allowed `rate_limit_cooldown_ms`.
    pub rate_limit_cooldown_ms_max: u64,
    /// Minimum allowed `write_buffer_bytes`.
    pub write_buffer_bytes_min: u64,
    /// Maximum allowed `write_buffer_bytes`.
    pub write_buffer_bytes_max: u64,
    /// Maximum allowed implied single-stream throughput `range_chunk_bytes / range_deadline_ms`.
    pub max_implied_stream_bps: u64,
}

/// Compiled-in kernel bounds for `r2_staging_upload` geometry derivation inputs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct UploadKernelBounds {
    /// Minimum `payload_time_target_secs`.
    pub payload_time_target_secs_min: u64,
    /// Maximum `payload_time_target_secs`.
    pub payload_time_target_secs_max: u64,
    /// Minimum `max_upload_bps_override`.
    pub max_upload_bps_min: u64,
    /// Maximum `max_upload_bps_override`.
    pub max_upload_bps_max: u64,
    /// Minimum `request_timeout_ms`.
    pub request_timeout_ms_min: u64,
    /// Maximum `request_timeout_ms`.
    pub request_timeout_ms_max: u64,
    /// Minimum `connect_timeout_ms`.
    pub connect_timeout_ms_min: u64,
    /// Maximum `connect_timeout_ms`.
    pub connect_timeout_ms_max: u64,
    /// Maximum `http_connection_pools`.
    pub http_connection_pools_max: u8,
}

/// Complete materialized download transfer profile governed by kernel bounds.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DownloadTransferProfile {
    /// Maximum simultaneous HTTP requests across all active objects.
    pub max_concurrency: u16,
    /// Concurrency floor under opt-in rate-limit backoff.
    pub min_concurrency: u16,
    /// Maximum simultaneously open sparse temp files for ranged objects only.
    pub max_active_ranged_objects: u16,
    /// Objects at or above this size split into `range_chunk_bytes` (`0` = disabled).
    pub range_threshold_bytes: u64,
    /// Byte length per planned Range request (`0` = disabled).
    pub range_chunk_bytes: u64,
    /// Maximum simultaneous ranges in flight for a single object.
    pub max_ranges_per_object: u16,
    /// Number of independent `reqwest::Client` pools for connection diversification.
    pub http_connection_pools: u8,
    /// HTTP version selection policy.
    pub http_version_policy: HttpVersionPolicy,
    /// TCP/TLS connect timeout in milliseconds.
    pub connect_timeout_ms: u64,
    /// Per-chunk idle read timeout in milliseconds.
    pub idle_read_timeout_ms: u64,
    /// Permit-gated absolute wall-clock deadline covering the entire HTTP attempt.
    pub range_deadline_ms: u64,
    /// Post-TTFB received-byte eviction floor (`0` disables slow-stream eviction).
    pub min_progress_bytes_per_sec: u64,
    /// Post-TTFB warm-up grace window in milliseconds before slow-stream eviction applies.
    pub progress_grace_ms: u64,
    /// Enable in-range byte-offset continuation from `persisted_cursor` on retryable body failures.
    pub continuation_enabled: bool,
    /// Maximum progress-advancing continuations permitted per range.
    pub max_continuations_per_range: u8,
    /// Maximum failed / zero-progress attempts permitted per range.
    pub max_range_attempts: u8,
    /// Exponential retry backoff base delay in milliseconds.
    pub retry_backoff_base_ms: u64,
    /// Exponential retry backoff ceiling in milliseconds.
    pub retry_backoff_max_ms: u64,
    /// Enable epoch-gated rate-limit-only downward concurrency backoff (`429`/`403` rate-limit only).
    pub rate_limit_backoff_enabled: bool,
    /// Same-epoch clean completions required to recover `+1` permit after cooldown.
    pub rate_limit_recovery_clean_ranges: u16,
    /// Minimum cooldown between backoff/recovery epoch transitions in milliseconds.
    pub rate_limit_cooldown_ms: u64,
    /// Fixed-capacity per-worker pwrite staging buffer size in bytes.
    pub write_buffer_bytes: u64,
}

impl DownloadTransferProfile {
    /// Implied minimum single-stream throughput (`bytes/sec`) needed to finish one chunk within `range_deadline_ms`.
    #[must_use]
    pub const fn implied_min_stream_bps(&self) -> u64 {
        if self.range_chunk_bytes == 0 || self.range_deadline_ms == 0 {
            return 0;
        }
        self.range_chunk_bytes.saturating_mul(1_000) / self.range_deadline_ms
    }

    /// Computes whole-object attempt deadline in milliseconds using checked arithmetic.
    #[must_use]
    pub const fn whole_object_deadline_ms(&self, object_bytes: u64) -> u64 {
        let floor_bps = if self.min_progress_bytes_per_sec > 64 * KIB {
            self.min_progress_bytes_per_sec
        } else {
            64 * KIB
        };
        let derived = object_bytes.saturating_mul(1_000).div_ceil(floor_bps);
        if derived > self.range_deadline_ms {
            derived
        } else {
            self.range_deadline_ms
        }
    }

    /// Computes bounded `pool_max_idle_per_host` for each client pool (`1..=4`).
    #[must_use]
    pub fn pool_max_idle_per_host(&self) -> usize {
        let pools = usize::from(self.http_connection_pools.max(1));
        usize::from(self.max_concurrency)
            .div_ceil(pools)
            .clamp(1, 4)
    }

    /// Sealed aggregate open budget across all planned initial HTTP requests (`ranges + whole + metadata`).
    #[must_use]
    pub const fn sealed_run_open_budget(&self, planned_initial_requests: u64) -> u64 {
        let retry_allowance = {
            let scaled = planned_initial_requests.saturating_mul(2);
            if scaled > 16 { scaled } else { 16 }
        };
        planned_initial_requests.saturating_add(retry_allowance)
    }

    /// Sealed aggregate downloaded byte ceiling (`1.5x` expected bytes, min `+32 MiB` extra).
    #[must_use]
    pub const fn sealed_run_byte_budget(&self, expected_total_bytes: u64) -> u64 {
        let half = expected_total_bytes / 2;
        let extra = if half > 32 * MIB { half } else { 32 * MIB };
        expected_total_bytes.saturating_add(extra)
    }
}

/// Complete materialized upload transfer profile for `r2_staging_upload` (Phase B).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UploadTransferProfile {
    /// Target payload seconds used by `Geometry::for_cap` (`budget = cap * payload_time_target_secs`).
    pub payload_time_target_secs: u64,
    /// Optional soft upload rate override in bytes/sec (clamped against measured p25 / 2 & local read gate).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_upload_bps_override: Option<u64>,
    /// Per-request timeout in milliseconds (validated against shared-limiter multi-lane payload + connect overhead).
    pub request_timeout_ms: u64,
    /// TCP/TLS connect timeout in milliseconds.
    pub connect_timeout_ms: u64,
    /// Number of independent HTTP client pools.
    pub http_connection_pools: u8,
}

/// Tagged materialized transfer profile across download and upload case classes.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "direction", content = "profile", rename_all = "snake_case")]
pub enum MaterializedTransferProfile {
    /// Download profile.
    Download(DownloadTransferProfile),
    /// Upload profile.
    Upload(UploadTransferProfile),
}

impl MaterializedTransferProfile {
    /// Computes canonical JSON and domain-separated SHA-256 hex digest.
    ///
    /// # Errors
    ///
    /// Returns a static error if serialization fails or exceeds the 16 KiB scope limit.
    pub fn canonical_json_and_digest(
        &self,
        case_class: TransferCaseClass,
    ) -> Result<(String, String), &'static str> {
        let wrapper = json!({
            "schema": TRANSFER_PROFILE_SCHEMA,
            "case_class": case_class.as_str(),
            "materialized": self,
        });
        let json_str =
            serde_json::to_string(&wrapper).map_err(|_| "failed to serialize transfer profile")?;
        if json_str.len() > MAX_TUNING_SCOPE_JSON_BYTES {
            return Err("serialized transfer profile exceeds 16 KiB limit");
        }
        let mut hasher = Sha256::new();
        hasher.update(TRANSFER_PROFILE_SCHEMA.as_bytes());
        hasher.update(b"\0");
        hasher.update(json_str.as_bytes());
        Ok((json_str, hex::encode(hasher.finalize())))
    }
}

/// Fully validated effective transfer profile ready for runtime execution.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ResolvedDownloadTransferProfile {
    /// Pinned transfer case class.
    pub case_class: TransferCaseClass,
    /// Resolved profile name.
    pub profile_name: String,
    /// Provenance of this profile.
    pub authority_source: TransferAuthoritySource,
    /// Materialized and validated download parameters.
    pub profile: DownloadTransferProfile,
    /// Canonical SHA-256 hex digest over the final effective profile.
    pub config_digest_hex: String,
    /// Optional requested CLI `--concurrency` override (for telemetry auditing).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_concurrency_override: Option<u16>,
}

/// Validation report for a full JSONC transfer profile bundle (`carrack tune check-transfer`).
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TransferBundleValidationResult {
    /// `true` iff every validated profile passed with zero issues.
    pub valid: bool,
    /// Parsed `case_class` when present and valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_class: Option<TransferCaseClass>,
    /// Canonical digests keyed by profile name (preserved for valid profiles even if a sibling fails).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub profile_digests: BTreeMap<String, String>,
    /// Collected validation issues.
    pub issues: Vec<TuningValidationIssue>,
    /// Count of issues omitted past [`MAX_VALIDATION_ISSUES`].
    pub truncated_issues: usize,
    /// Field-level diffs (aligned with [`TuningValidationReport`]).
    pub diffs: Vec<TuningFieldDiff>,
}

/// Returns compiled-in kernel bounds for a download case class.
///
/// Returns `None` for upload case classes.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "declarative compiled-in kernel bound table across all download case classes"
)]
pub const fn download_kernel_bounds(case_class: TransferCaseClass) -> Option<DownloadKernelBounds> {
    match case_class {
        TransferCaseClass::GdriveDirectDownload => Some(DownloadKernelBounds {
            max_concurrency_max: 8,
            max_active_ranged_objects_max: 4,
            range_threshold_bytes_min: 4 * MIB,
            range_threshold_bytes_max: 128 * MIB,
            range_chunk_bytes_min: 4 * MIB,
            range_chunk_bytes_max: 64 * MIB,
            max_ranges_per_object_max: 8,
            http_connection_pools_max: 4,
            connect_timeout_ms_min: 5_000,
            connect_timeout_ms_max: 60_000,
            idle_read_timeout_ms_min: 10_000,
            idle_read_timeout_ms_max: 120_000,
            range_deadline_ms_min: 30_000,
            range_deadline_ms_max: 300_000,
            min_progress_bps_min_nonzero: 16 * KIB,
            min_progress_bps_max: 256 * KIB,
            progress_grace_ms_min: 5_000,
            progress_grace_ms_max: 45_000,
            max_continuations_per_range_max: 6,
            max_range_attempts_min: 2,
            max_range_attempts_max: 6,
            retry_backoff_base_ms_min: 1_000,
            retry_backoff_base_ms_max: 15_000,
            retry_backoff_max_ms_min: 1_000,
            retry_backoff_max_ms_max: 60_000,
            rate_limit_recovery_clean_ranges_min: 4,
            rate_limit_recovery_clean_ranges_max: 64,
            rate_limit_cooldown_ms_min: 10_000,
            rate_limit_cooldown_ms_max: 120_000,
            write_buffer_bytes_min: 256 * KIB,
            write_buffer_bytes_max: 4 * MIB,
            max_implied_stream_bps: 256 * KIB,
        }),
        TransferCaseClass::R2DirectDownloadWhole => Some(DownloadKernelBounds {
            max_concurrency_max: 128,
            max_active_ranged_objects_max: 1,
            range_threshold_bytes_min: 0,
            range_threshold_bytes_max: 0,
            range_chunk_bytes_min: 0,
            range_chunk_bytes_max: 0,
            max_ranges_per_object_max: 1,
            http_connection_pools_max: 8,
            connect_timeout_ms_min: 5_000,
            connect_timeout_ms_max: 60_000,
            idle_read_timeout_ms_min: 10_000,
            idle_read_timeout_ms_max: 120_000,
            range_deadline_ms_min: 15_000,
            range_deadline_ms_max: 180_000,
            min_progress_bps_min_nonzero: 64 * KIB,
            min_progress_bps_max: MIB,
            progress_grace_ms_min: 5_000,
            progress_grace_ms_max: 45_000,
            max_continuations_per_range_max: 0,
            max_range_attempts_min: 2,
            max_range_attempts_max: 6,
            retry_backoff_base_ms_min: 250,
            retry_backoff_base_ms_max: 5_000,
            retry_backoff_max_ms_min: 1_000,
            retry_backoff_max_ms_max: 60_000,
            rate_limit_recovery_clean_ranges_min: 4,
            rate_limit_recovery_clean_ranges_max: 64,
            rate_limit_cooldown_ms_min: 10_000,
            rate_limit_cooldown_ms_max: 120_000,
            write_buffer_bytes_min: 256 * KIB,
            write_buffer_bytes_max: 4 * MIB,
            max_implied_stream_bps: 4 * MIB,
        }),
        TransferCaseClass::R2DirectDownloadMixed => Some(DownloadKernelBounds {
            max_concurrency_max: 128,
            max_active_ranged_objects_max: 8,
            range_threshold_bytes_min: 4 * MIB,
            range_threshold_bytes_max: 128 * MIB,
            range_chunk_bytes_min: 4 * MIB,
            range_chunk_bytes_max: 16 * MIB,
            max_ranges_per_object_max: 32,
            http_connection_pools_max: 8,
            connect_timeout_ms_min: 5_000,
            connect_timeout_ms_max: 60_000,
            idle_read_timeout_ms_min: 10_000,
            idle_read_timeout_ms_max: 120_000,
            range_deadline_ms_min: 15_000,
            range_deadline_ms_max: 180_000,
            min_progress_bps_min_nonzero: 64 * KIB,
            min_progress_bps_max: MIB,
            progress_grace_ms_min: 5_000,
            progress_grace_ms_max: 45_000,
            max_continuations_per_range_max: 6,
            max_range_attempts_min: 2,
            max_range_attempts_max: 6,
            retry_backoff_base_ms_min: 250,
            retry_backoff_base_ms_max: 5_000,
            retry_backoff_max_ms_min: 1_000,
            retry_backoff_max_ms_max: 60_000,
            rate_limit_recovery_clean_ranges_min: 4,
            rate_limit_recovery_clean_ranges_max: 64,
            rate_limit_cooldown_ms_min: 10_000,
            rate_limit_cooldown_ms_max: 120_000,
            write_buffer_bytes_min: 256 * KIB,
            write_buffer_bytes_max: 4 * MIB,
            max_implied_stream_bps: 4 * MIB,
        }),
        TransferCaseClass::R2DirectDownloadLarge => Some(DownloadKernelBounds {
            max_concurrency_max: 64,
            max_active_ranged_objects_max: 8,
            range_threshold_bytes_min: 4 * MIB,
            range_threshold_bytes_max: 128 * MIB,
            range_chunk_bytes_min: 4 * MIB,
            range_chunk_bytes_max: 16 * MIB,
            max_ranges_per_object_max: 32,
            http_connection_pools_max: 8,
            connect_timeout_ms_min: 5_000,
            connect_timeout_ms_max: 60_000,
            idle_read_timeout_ms_min: 10_000,
            idle_read_timeout_ms_max: 120_000,
            range_deadline_ms_min: 15_000,
            range_deadline_ms_max: 180_000,
            min_progress_bps_min_nonzero: 64 * KIB,
            min_progress_bps_max: MIB,
            progress_grace_ms_min: 5_000,
            progress_grace_ms_max: 45_000,
            max_continuations_per_range_max: 6,
            max_range_attempts_min: 2,
            max_range_attempts_max: 6,
            retry_backoff_base_ms_min: 250,
            retry_backoff_base_ms_max: 5_000,
            retry_backoff_max_ms_min: 1_000,
            retry_backoff_max_ms_max: 60_000,
            rate_limit_recovery_clean_ranges_min: 4,
            rate_limit_recovery_clean_ranges_max: 64,
            rate_limit_cooldown_ms_min: 10_000,
            rate_limit_cooldown_ms_max: 120_000,
            write_buffer_bytes_min: 256 * KIB,
            write_buffer_bytes_max: 4 * MIB,
            max_implied_stream_bps: 4 * MIB,
        }),
        TransferCaseClass::AliyunDirectDownload => Some(DownloadKernelBounds {
            max_concurrency_max: 16,
            max_active_ranged_objects_max: 4,
            // Pinned to verified 4 MiB provider capability ceiling across all requests.
            range_threshold_bytes_min: 4 * MIB,
            range_threshold_bytes_max: 4 * MIB,
            range_chunk_bytes_min: 4 * MIB,
            range_chunk_bytes_max: 4 * MIB,
            max_ranges_per_object_max: 16,
            http_connection_pools_max: 4,
            connect_timeout_ms_min: 5_000,
            connect_timeout_ms_max: 60_000,
            idle_read_timeout_ms_min: 10_000,
            idle_read_timeout_ms_max: 120_000,
            // Strictly under 60 s Aliyun download URL TTL with 10 s safety margin.
            range_deadline_ms_min: 15_000,
            range_deadline_ms_max: 50_000,
            min_progress_bps_min_nonzero: 16 * KIB,
            min_progress_bps_max: 256 * KIB,
            progress_grace_ms_min: 5_000,
            progress_grace_ms_max: 25_000,
            max_continuations_per_range_max: 6,
            max_range_attempts_min: 2,
            max_range_attempts_max: 6,
            retry_backoff_base_ms_min: 1_000,
            retry_backoff_base_ms_max: 15_000,
            retry_backoff_max_ms_min: 1_000,
            retry_backoff_max_ms_max: 60_000,
            rate_limit_recovery_clean_ranges_min: 4,
            rate_limit_recovery_clean_ranges_max: 64,
            rate_limit_cooldown_ms_min: 10_000,
            rate_limit_cooldown_ms_max: 120_000,
            write_buffer_bytes_min: 256 * KIB,
            write_buffer_bytes_max: 4 * MIB,
            max_implied_stream_bps: 256 * KIB,
        }),
        TransferCaseClass::R2StagingUpload => None,
    }
}

/// Returns compiled-in kernel bounds for `r2_staging_upload`.
#[must_use]
pub const fn upload_kernel_bounds() -> UploadKernelBounds {
    UploadKernelBounds {
        payload_time_target_secs_min: 30,
        payload_time_target_secs_max: 120,
        max_upload_bps_min: 360 * KIB,
        max_upload_bps_max: 1024 * MIB,
        request_timeout_ms_min: 30_000,
        request_timeout_ms_max: 120_000,
        connect_timeout_ms_min: 5_000,
        connect_timeout_ms_max: 30_000,
        http_connection_pools_max: 4,
    }
}

/// Returns a compiled-in named download preset, or `None` if unknown.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "declarative compiled-in preset table preserving exact legacy controls and V2 candidates"
)]
pub fn builtin_download_preset(
    case_class: TransferCaseClass,
    name: &str,
) -> Option<DownloadTransferProfile> {
    match (case_class, name) {
        (TransferCaseClass::GdriveDirectDownload, "default") => Some(DownloadTransferProfile {
            max_concurrency: 8,
            min_concurrency: 2,
            max_active_ranged_objects: 2,
            range_threshold_bytes: 16 * MIB,
            range_chunk_bytes: 16 * MIB,
            max_ranges_per_object: 8,
            http_connection_pools: 4,
            http_version_policy: HttpVersionPolicy::Http1Only,
            connect_timeout_ms: 30_000,
            idle_read_timeout_ms: 30_000,
            range_deadline_ms: 120_000,
            min_progress_bytes_per_sec: 64 * KIB,
            progress_grace_ms: 15_000,
            continuation_enabled: true,
            max_continuations_per_range: 4,
            max_range_attempts: 5,
            retry_backoff_base_ms: 1_000,
            retry_backoff_max_ms: 16_000,
            rate_limit_backoff_enabled: true,
            rate_limit_recovery_clean_ranges: 8,
            rate_limit_cooldown_ms: 30_000,
            write_buffer_bytes: MIB,
        }),
        (TransferCaseClass::GdriveDirectDownload, "legacy_v030") => Some(DownloadTransferProfile {
            max_concurrency: 8,
            min_concurrency: 8,
            max_active_ranged_objects: 2,
            range_threshold_bytes: 64 * MIB,
            range_chunk_bytes: 32 * MIB,
            max_ranges_per_object: 8,
            http_connection_pools: 1,
            http_version_policy: HttpVersionPolicy::Http1Only,
            connect_timeout_ms: 30_000,
            idle_read_timeout_ms: 120_000,
            range_deadline_ms: 300_000,
            min_progress_bytes_per_sec: 0,
            progress_grace_ms: 20_000,
            continuation_enabled: true,
            max_continuations_per_range: 4,
            max_range_attempts: 5,
            retry_backoff_base_ms: 1_000,
            retry_backoff_max_ms: 30_000,
            rate_limit_backoff_enabled: false,
            rate_limit_recovery_clean_ranges: 8,
            rate_limit_cooldown_ms: 30_000,
            write_buffer_bytes: MIB,
        }),
        (TransferCaseClass::R2DirectDownloadWhole, "default") => Some(DownloadTransferProfile {
            max_concurrency: 128,
            min_concurrency: 128,
            max_active_ranged_objects: 1,
            range_threshold_bytes: 0,
            range_chunk_bytes: 0,
            max_ranges_per_object: 1,
            http_connection_pools: 4,
            http_version_policy: HttpVersionPolicy::Http1Only,
            connect_timeout_ms: 15_000,
            idle_read_timeout_ms: 30_000,
            range_deadline_ms: 120_000,
            min_progress_bytes_per_sec: 0,
            progress_grace_ms: 15_000,
            continuation_enabled: false,
            max_continuations_per_range: 0,
            max_range_attempts: 3,
            retry_backoff_base_ms: 250,
            retry_backoff_max_ms: 4_000,
            rate_limit_backoff_enabled: false,
            rate_limit_recovery_clean_ranges: 16,
            rate_limit_cooldown_ms: 15_000,
            write_buffer_bytes: 256 * KIB,
        }),
        (TransferCaseClass::R2DirectDownloadMixed, "default") => Some(DownloadTransferProfile {
            max_concurrency: 128,
            min_concurrency: 128,
            max_active_ranged_objects: 4,
            range_threshold_bytes: 16 * MIB,
            range_chunk_bytes: 4 * MIB,
            max_ranges_per_object: 32,
            http_connection_pools: 4,
            http_version_policy: HttpVersionPolicy::Http1Only,
            connect_timeout_ms: 15_000,
            idle_read_timeout_ms: 20_000,
            range_deadline_ms: 45_000,
            min_progress_bytes_per_sec: 0,
            progress_grace_ms: 15_000,
            continuation_enabled: false,
            max_continuations_per_range: 0,
            max_range_attempts: 3,
            retry_backoff_base_ms: 250,
            retry_backoff_max_ms: 4_000,
            rate_limit_backoff_enabled: false,
            rate_limit_recovery_clean_ranges: 16,
            rate_limit_cooldown_ms: 15_000,
            write_buffer_bytes: 256 * KIB,
        }),
        (TransferCaseClass::R2DirectDownloadLarge, "default") => Some(DownloadTransferProfile {
            max_concurrency: 32,
            min_concurrency: 32,
            max_active_ranged_objects: 4,
            range_threshold_bytes: 64 * MIB,
            range_chunk_bytes: 4 * MIB,
            max_ranges_per_object: 32,
            http_connection_pools: 2,
            http_version_policy: HttpVersionPolicy::Http1Only,
            connect_timeout_ms: 15_000,
            idle_read_timeout_ms: 30_000,
            range_deadline_ms: 120_000,
            min_progress_bytes_per_sec: 0,
            progress_grace_ms: 15_000,
            continuation_enabled: false,
            max_continuations_per_range: 0,
            max_range_attempts: 3,
            retry_backoff_base_ms: 250,
            retry_backoff_max_ms: 4_000,
            rate_limit_backoff_enabled: false,
            rate_limit_recovery_clean_ranges: 16,
            rate_limit_cooldown_ms: 15_000,
            write_buffer_bytes: MIB,
        }),
        (TransferCaseClass::AliyunDirectDownload, "default") => Some(DownloadTransferProfile {
            max_concurrency: 16,
            min_concurrency: 2,
            max_active_ranged_objects: 2,
            range_threshold_bytes: 4 * MIB,
            range_chunk_bytes: 4 * MIB,
            max_ranges_per_object: 16,
            http_connection_pools: 4,
            http_version_policy: HttpVersionPolicy::Http1Only,
            connect_timeout_ms: 15_000,
            idle_read_timeout_ms: 20_000,
            range_deadline_ms: 45_000,
            min_progress_bytes_per_sec: 32 * KIB,
            progress_grace_ms: 15_000,
            continuation_enabled: true,
            max_continuations_per_range: 3,
            max_range_attempts: 5,
            retry_backoff_base_ms: 2_000,
            retry_backoff_max_ms: 30_000,
            rate_limit_backoff_enabled: true,
            rate_limit_recovery_clean_ranges: 8,
            rate_limit_cooldown_ms: 30_000,
            write_buffer_bytes: MIB,
        }),
        _ => None,
    }
}

/// Returns a compiled-in named upload preset for `r2_staging_upload`, or `None` if unknown.
#[must_use]
pub const fn builtin_upload_preset(name: &str) -> Option<UploadTransferProfile> {
    if name.len() == 7 && matches!(name.as_bytes(), b"default") {
        Some(UploadTransferProfile {
            payload_time_target_secs: 90,
            max_upload_bps_override: None,
            request_timeout_ms: 120_000,
            connect_timeout_ms: 10_000,
            http_connection_pools: 1,
        })
    } else {
        None
    }
}

/// Validates concurrent upload geometry against the shared-limiter timeout before session creation.
///
/// Covers both multipart uploads (`(part_size * lanes) / cap + connect_overhead <= request_timeout`)
/// and single-PUT uploads (`size / cap + connect_overhead <= request_timeout`).
///
/// # Errors
///
/// Returns a static diagnostic message if the geometry cannot fit within `request_timeout_ms`.
pub const fn validate_upload_session_timing(
    profile: &UploadTransferProfile,
    effective_cap_bps: u64,
    payload_bytes_per_lane: u64,
    lanes: u64,
) -> Result<(), &'static str> {
    if effective_cap_bps == 0 || payload_bytes_per_lane == 0 || lanes == 0 {
        return Err("upload geometry requires positive cap, payload, and lane count");
    }
    let connect_overhead_secs = profile.connect_timeout_ms.div_ceil(1_000);
    let timeout_secs = profile.request_timeout_ms / 1_000;
    if connect_overhead_secs >= timeout_secs {
        return Err("connect_timeout_ms must leave headroom inside request_timeout_ms");
    }
    let shared_payload_bytes = payload_bytes_per_lane.saturating_mul(lanes);
    let required_payload_secs = shared_payload_bytes.div_ceil(effective_cap_bps);
    if required_payload_secs.saturating_add(connect_overhead_secs) > timeout_secs {
        return Err("concurrent lane payload plus connect overhead exceeds request_timeout_ms");
    }
    Ok(())
}

/// Symmetric step-ratio check for `0`-means-disabled fields (ready for Phase B D1 enrollment).
///
/// - Disabling (`old > 0 -> new == 0`) is always permitted (safe relaxation).
/// - Enabling (`old == 0 -> new > 0`) must start within `[min_nonzero, min_nonzero * 2]`.
/// - Non-zero to non-zero enforces `<= 2x` up / `>= 0.5x` down.
#[must_use]
pub fn check_zero_sentinel_step_u64(
    scope: &str,
    field: &str,
    old: u64,
    new_val: u64,
    min_nonzero: u64,
) -> Option<TuningValidationIssue> {
    if new_val == 0 || old == new_val {
        return None;
    }
    if old == 0 {
        let max_initial = min_nonzero.saturating_mul(2);
        if new_val < min_nonzero || new_val > max_initial {
            return Some(TuningValidationIssue {
                scope: scope.to_owned(),
                field_path: field.to_owned(),
                actual: new_val.to_string(),
                allowed_min: Some(min_nonzero.to_string()),
                allowed_max: Some(max_initial.to_string()),
                constraint_source: ConstraintSource::StepLimit,
                fix_hint: format!(
                    "when enabling [{field}] from 0, start within [{min_nonzero}, {max_initial}]"
                ),
            });
        }
        return None;
    }
    if new_val > old.saturating_mul(2) || new_val.saturating_mul(2) < old {
        return Some(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: field.to_owned(),
            actual: new_val.to_string(),
            allowed_min: Some(old.div_ceil(2).to_string()),
            allowed_max: Some(old.saturating_mul(2).to_string()),
            constraint_source: ConstraintSource::StepLimit,
            fix_hint: format!(
                "change [{field}] by at most 2x up or 0.5x down per step from {old} (or 0 to disable)"
            ),
        });
    }
    None
}

/// Returns structured JSON describing compiled-in transfer bounds, `HARD_SEALED`
/// exclusions, cross-field invariants, and built-in named presets.
#[must_use]
pub fn transfer_bounds_descriptor(case_class: Option<TransferCaseClass>) -> Value {
    let classes: Vec<TransferCaseClass> = match case_class {
        Some(c) => vec![c],
        None => TransferCaseClass::ALL.to_vec(),
    };
    let mut entries = Map::new();
    for class in classes {
        let mut presets = Map::new();
        for &preset_name in class.builtin_preset_names() {
            let value = match class.direction() {
                TransferDirection::Download => builtin_download_preset(class, preset_name)
                    .map_or(Value::Null, |p| {
                        serde_json::to_value(p).unwrap_or(Value::Null)
                    }),
                TransferDirection::Upload => builtin_upload_preset(preset_name)
                    .map_or(Value::Null, |p| {
                        serde_json::to_value(p).unwrap_or(Value::Null)
                    }),
            };
            presets.insert(preset_name.to_owned(), value);
        }
        let bounds = match class.direction() {
            TransferDirection::Download => download_kernel_bounds(class).map_or(Value::Null, |b| {
                serde_json::to_value(b).unwrap_or(Value::Null)
            }),
            TransferDirection::Upload => {
                serde_json::to_value(upload_kernel_bounds()).unwrap_or(Value::Null)
            }
        };
        entries.insert(
            class.as_str().to_owned(),
            json!({
                "direction": class.direction(),
                "requires_no_proxy_native_route": class.requires_no_proxy_native_route(),
                "supports_ranges": class.supports_ranges(),
                "bounds": bounds,
                "builtin_presets": presets,
            }),
        );
    }
    json!({
        "schema": TRANSFER_PROFILE_SCHEMA,
        "telemetry_schema": TRANSFER_TELEMETRY_SCHEMA,
        "allowed_enums": {
            "http_version_policy": ["http1_only", "auto_alpn"],
        },
        "global_invariants": {
            "max_memory_bytes": TRANSFER_MAX_MEMORY_BYTES,
            "per_worker_overhead_bytes": TRANSFER_PER_WORKER_OVERHEAD_BYTES,
            "write_buffer_alignment_bytes": TRANSFER_WRITE_BUFFER_ALIGNMENT_BYTES,
            "range_alignment_bytes": TRANSFER_RANGE_ALIGNMENT_BYTES,
            "max_opens_per_range": TRANSFER_MAX_OPENS_PER_RANGE,
            "gdrive_p25_continuation_coupling_floor_bps": GDRIVE_P25_FLOOR_BPS,
            "r2_staging_reviewed_part_sizes": R2_STAGING_REVIEWED_PART_SIZES,
        },
        "cross_field_invariants": [
            "min_concurrency <= max_concurrency (and == max_concurrency when rate_limit_backoff_enabled is false)",
            "max_ranges_per_object <= max_concurrency",
            "http_connection_pools <= max_concurrency",
            "range_chunk_bytes <= range_threshold_bytes (1 MiB aligned for ranged classes)",
            "connect_timeout_ms <= range_deadline_ms and idle_read_timeout_ms <= range_deadline_ms",
            "retry_backoff_base_ms <= retry_backoff_max_ms",
            "max_range_attempts + max_continuations_per_range <= 10 (max_continuations_per_range == 0 when continuation_enabled is false)",
            "max_concurrency * (write_buffer_bytes + 256 KiB) <= 64 MiB (write_buffer_bytes 256 KiB aligned)",
            "range_chunk_bytes * 1000 / range_deadline_ms <= case_class.max_implied_stream_bps",
            "gdrive_direct_download: if implied_min_stream_bps > 96 KiB/s then continuation_enabled == true and max_continuations_per_range + 1 >= ceil(implied / 96 KiB/s)",
            "if min_progress_bytes_per_sec > 0 then progress_grace_ms <= range_deadline_ms / 2 and min_progress_bytes_per_sec <= implied_min_stream_bps",
            "r2_staging_upload: connect_timeout_ms < request_timeout_ms and (part_size * lanes) / cap + ceil(connect_timeout_ms / 1000) <= request_timeout_ms / 1000"
        ],
        "case_classes": entries,
        "hard_sealed_fields": super::HARD_SEALED_FIELD_NAMES,
    })
}

struct TransferIssueCollector {
    issues: Vec<TuningValidationIssue>,
    truncated: usize,
}

impl TransferIssueCollector {
    fn new() -> Self {
        Self {
            issues: Vec::new(),
            truncated: 0,
        }
    }

    fn push(&mut self, issue: TuningValidationIssue) {
        if self.issues.len() < MAX_VALIDATION_ISSUES {
            self.issues.push(issue);
        } else {
            self.truncated = self.truncated.saturating_add(1);
        }
    }

    fn is_empty(&self) -> bool {
        self.issues.is_empty() && self.truncated == 0
    }

    fn into_report(self) -> TuningValidationReport {
        TuningValidationReport {
            valid: self.issues.is_empty() && self.truncated == 0,
            issues: self.issues,
            truncated_issues: self.truncated,
            diffs: Vec::new(),
        }
    }
}

/// Validates a materialized [`DownloadTransferProfile`] against compiled-in
/// per-case kernel bounds and all cross-field invariants.
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "checks all per-case kernel bounds and cross-field mathematical invariants in one pass"
)]
pub fn validate_download_profile(
    case_class: TransferCaseClass,
    scope: &str,
    p: &DownloadTransferProfile,
) -> TuningValidationReport {
    let mut c = TransferIssueCollector::new();
    let Some(b) = download_kernel_bounds(case_class) else {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "case_class".to_owned(),
            actual: case_class.as_str().to_owned(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: "expected a download transfer case_class".to_owned(),
        });
        return c.into_report();
    };

    check_u64_bound(
        &mut c,
        scope,
        "max_concurrency",
        u64::from(p.max_concurrency),
        1,
        u64::from(b.max_concurrency_max),
    );
    check_u64_bound(
        &mut c,
        scope,
        "min_concurrency",
        u64::from(p.min_concurrency),
        1,
        u64::from(b.max_concurrency_max),
    );
    check_u64_bound(
        &mut c,
        scope,
        "max_active_ranged_objects",
        u64::from(p.max_active_ranged_objects),
        1,
        u64::from(b.max_active_ranged_objects_max),
    );
    check_u64_bound(
        &mut c,
        scope,
        "range_threshold_bytes",
        p.range_threshold_bytes,
        b.range_threshold_bytes_min,
        b.range_threshold_bytes_max,
    );
    check_u64_bound(
        &mut c,
        scope,
        "range_chunk_bytes",
        p.range_chunk_bytes,
        b.range_chunk_bytes_min,
        b.range_chunk_bytes_max,
    );
    if p.range_threshold_bytes > 0
        && !p
            .range_threshold_bytes
            .is_multiple_of(TRANSFER_RANGE_ALIGNMENT_BYTES)
    {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "range_threshold_bytes".to_owned(),
            actual: p.range_threshold_bytes.to_string(),
            allowed_min: Some(b.range_threshold_bytes_min.to_string()),
            allowed_max: Some(b.range_threshold_bytes_max.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "range_threshold_bytes must be aligned to 1 MiB (1048576 bytes)".to_owned(),
        });
    }
    if p.range_chunk_bytes > 0
        && !p
            .range_chunk_bytes
            .is_multiple_of(TRANSFER_RANGE_ALIGNMENT_BYTES)
    {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "range_chunk_bytes".to_owned(),
            actual: p.range_chunk_bytes.to_string(),
            allowed_min: Some(b.range_chunk_bytes_min.to_string()),
            allowed_max: Some(b.range_chunk_bytes_max.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "range_chunk_bytes must be aligned to 1 MiB (1048576 bytes)".to_owned(),
        });
    }
    check_u64_bound(
        &mut c,
        scope,
        "max_ranges_per_object",
        u64::from(p.max_ranges_per_object),
        1,
        u64::from(b.max_ranges_per_object_max),
    );
    check_u64_bound(
        &mut c,
        scope,
        "http_connection_pools",
        u64::from(p.http_connection_pools),
        1,
        u64::from(b.http_connection_pools_max),
    );
    check_u64_bound(
        &mut c,
        scope,
        "connect_timeout_ms",
        p.connect_timeout_ms,
        b.connect_timeout_ms_min,
        b.connect_timeout_ms_max,
    );
    check_u64_bound(
        &mut c,
        scope,
        "idle_read_timeout_ms",
        p.idle_read_timeout_ms,
        b.idle_read_timeout_ms_min,
        b.idle_read_timeout_ms_max,
    );
    check_u64_bound(
        &mut c,
        scope,
        "range_deadline_ms",
        p.range_deadline_ms,
        b.range_deadline_ms_min,
        b.range_deadline_ms_max,
    );
    if p.min_progress_bytes_per_sec > 0 {
        check_u64_bound(
            &mut c,
            scope,
            "min_progress_bytes_per_sec",
            p.min_progress_bytes_per_sec,
            b.min_progress_bps_min_nonzero,
            b.min_progress_bps_max,
        );
    }
    check_u64_bound(
        &mut c,
        scope,
        "progress_grace_ms",
        p.progress_grace_ms,
        b.progress_grace_ms_min,
        b.progress_grace_ms_max,
    );
    check_u64_bound(
        &mut c,
        scope,
        "max_continuations_per_range",
        u64::from(p.max_continuations_per_range),
        0,
        u64::from(b.max_continuations_per_range_max),
    );
    check_u64_bound(
        &mut c,
        scope,
        "max_range_attempts",
        u64::from(p.max_range_attempts),
        u64::from(b.max_range_attempts_min),
        u64::from(b.max_range_attempts_max),
    );
    check_u64_bound(
        &mut c,
        scope,
        "retry_backoff_base_ms",
        p.retry_backoff_base_ms,
        b.retry_backoff_base_ms_min,
        b.retry_backoff_base_ms_max,
    );
    check_u64_bound(
        &mut c,
        scope,
        "retry_backoff_max_ms",
        p.retry_backoff_max_ms,
        b.retry_backoff_max_ms_min,
        b.retry_backoff_max_ms_max,
    );
    check_u64_bound(
        &mut c,
        scope,
        "rate_limit_recovery_clean_ranges",
        u64::from(p.rate_limit_recovery_clean_ranges),
        u64::from(b.rate_limit_recovery_clean_ranges_min),
        u64::from(b.rate_limit_recovery_clean_ranges_max),
    );
    check_u64_bound(
        &mut c,
        scope,
        "rate_limit_cooldown_ms",
        p.rate_limit_cooldown_ms,
        b.rate_limit_cooldown_ms_min,
        b.rate_limit_cooldown_ms_max,
    );
    check_u64_bound(
        &mut c,
        scope,
        "write_buffer_bytes",
        p.write_buffer_bytes,
        b.write_buffer_bytes_min,
        b.write_buffer_bytes_max,
    );
    if !p
        .write_buffer_bytes
        .is_multiple_of(TRANSFER_WRITE_BUFFER_ALIGNMENT_BYTES)
    {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "write_buffer_bytes".to_owned(),
            actual: p.write_buffer_bytes.to_string(),
            allowed_min: Some(b.write_buffer_bytes_min.to_string()),
            allowed_max: Some(b.write_buffer_bytes_max.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "write_buffer_bytes must be aligned to 256 KiB (262144 bytes)".to_owned(),
        });
    }

    // Cross-field invariants
    if p.min_concurrency > p.max_concurrency {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "min_concurrency".to_owned(),
            actual: p.min_concurrency.to_string(),
            allowed_min: Some("1".to_owned()),
            allowed_max: Some(p.max_concurrency.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "min_concurrency must be <= max_concurrency".to_owned(),
        });
    }
    if !p.rate_limit_backoff_enabled && p.min_concurrency != p.max_concurrency {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "min_concurrency".to_owned(),
            actual: p.min_concurrency.to_string(),
            allowed_min: Some(p.max_concurrency.to_string()),
            allowed_max: Some(p.max_concurrency.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "when rate_limit_backoff_enabled is false, min_concurrency must equal max_concurrency".to_owned(),
        });
    }
    if p.max_ranges_per_object > p.max_concurrency {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "max_ranges_per_object".to_owned(),
            actual: p.max_ranges_per_object.to_string(),
            allowed_min: Some("1".to_owned()),
            allowed_max: Some(p.max_concurrency.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "max_ranges_per_object must be <= max_concurrency".to_owned(),
        });
    }
    if u16::from(p.http_connection_pools) > p.max_concurrency {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "http_connection_pools".to_owned(),
            actual: p.http_connection_pools.to_string(),
            allowed_min: Some("1".to_owned()),
            allowed_max: Some(p.max_concurrency.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "http_connection_pools must be <= max_concurrency".to_owned(),
        });
    }
    if case_class.supports_ranges() && p.range_chunk_bytes > p.range_threshold_bytes {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "range_chunk_bytes".to_owned(),
            actual: p.range_chunk_bytes.to_string(),
            allowed_min: Some(b.range_chunk_bytes_min.to_string()),
            allowed_max: Some(p.range_threshold_bytes.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "range_chunk_bytes must be <= range_threshold_bytes".to_owned(),
        });
    }
    if p.connect_timeout_ms > p.range_deadline_ms {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "connect_timeout_ms".to_owned(),
            actual: p.connect_timeout_ms.to_string(),
            allowed_min: Some(b.connect_timeout_ms_min.to_string()),
            allowed_max: Some(p.range_deadline_ms.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "connect_timeout_ms must be <= range_deadline_ms".to_owned(),
        });
    }
    if p.idle_read_timeout_ms > p.range_deadline_ms {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "idle_read_timeout_ms".to_owned(),
            actual: p.idle_read_timeout_ms.to_string(),
            allowed_min: Some(b.idle_read_timeout_ms_min.to_string()),
            allowed_max: Some(p.range_deadline_ms.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "idle_read_timeout_ms must be <= range_deadline_ms".to_owned(),
        });
    }
    if p.retry_backoff_base_ms > p.retry_backoff_max_ms {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "retry_backoff_base_ms".to_owned(),
            actual: p.retry_backoff_base_ms.to_string(),
            allowed_min: Some(b.retry_backoff_base_ms_min.to_string()),
            allowed_max: Some(p.retry_backoff_max_ms.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "retry_backoff_base_ms must be <= retry_backoff_max_ms".to_owned(),
        });
    }
    if !p.continuation_enabled && p.max_continuations_per_range != 0 {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "max_continuations_per_range".to_owned(),
            actual: p.max_continuations_per_range.to_string(),
            allowed_min: Some("0".to_owned()),
            allowed_max: Some("0".to_owned()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "max_continuations_per_range must be 0 when continuation_enabled is false"
                .to_owned(),
        });
    }
    if !case_class.supports_ranges() && p.continuation_enabled {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "continuation_enabled".to_owned(),
            actual: "true".to_owned(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "continuation_enabled must be false for whole-object-only case classes"
                .to_owned(),
        });
    }
    let total_opens = u16::from(p.max_range_attempts) + u16::from(p.max_continuations_per_range);
    if total_opens > TRANSFER_MAX_OPENS_PER_RANGE {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "max_continuations_per_range".to_owned(),
            actual: total_opens.to_string(),
            allowed_min: Some("2".to_owned()),
            allowed_max: Some(TRANSFER_MAX_OPENS_PER_RANGE.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: format!(
                "max_range_attempts + max_continuations_per_range must be <= {TRANSFER_MAX_OPENS_PER_RANGE}"
            ),
        });
    }

    // Complete fixed-capacity streaming memory envelope:
    // max_concurrency * (write_buffer_bytes + 256 KiB) <= 64 MiB
    let total_mem = u64::from(p.max_concurrency).saturating_mul(
        p.write_buffer_bytes
            .saturating_add(TRANSFER_PER_WORKER_OVERHEAD_BYTES),
    );
    if total_mem > TRANSFER_MAX_MEMORY_BYTES {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "write_buffer_bytes".to_owned(),
            actual: total_mem.to_string(),
            allowed_min: Some(b.write_buffer_bytes_min.to_string()),
            allowed_max: Some(TRANSFER_MAX_MEMORY_BYTES.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: format!(
                "max_concurrency * (write_buffer_bytes + 256 KiB) = {total_mem} exceeds 64 MiB ({TRANSFER_MAX_MEMORY_BYTES}) memory envelope"
            ),
        });
    }

    // Deadline feasibility & continuation coupling
    if case_class.supports_ranges() && p.range_deadline_ms > 0 {
        let implied_bps = p.implied_min_stream_bps();
        if implied_bps > b.max_implied_stream_bps {
            c.push(TuningValidationIssue {
                scope: scope.to_owned(),
                field_path: "range_deadline_ms".to_owned(),
                actual: format!("{implied_bps} B/s"),
                allowed_min: None,
                allowed_max: Some(format!("{} B/s", b.max_implied_stream_bps)),
                constraint_source: ConstraintSource::CrossField,
                fix_hint: format!(
                    "range_chunk_bytes / range_deadline_ms implies {implied_bps} B/s which exceeds safe ceiling {} B/s; shrink range_chunk_bytes or raise range_deadline_ms",
                    b.max_implied_stream_bps
                ),
            });
        }
        if case_class == TransferCaseClass::GdriveDirectDownload
            && implied_bps > GDRIVE_P25_FLOOR_BPS
        {
            let required_continuations =
                implied_bps.div_ceil(GDRIVE_P25_FLOOR_BPS).saturating_sub(1);
            if !p.continuation_enabled
                || u64::from(p.max_continuations_per_range) < required_continuations
            {
                c.push(TuningValidationIssue {
                    scope: scope.to_owned(),
                    field_path: "continuation_enabled".to_owned(),
                    actual: format!(
                        "continuation_enabled={}, max_continuations_per_range={}",
                        p.continuation_enabled, p.max_continuations_per_range
                    ),
                    allowed_min: Some(required_continuations.to_string()),
                    allowed_max: Some(b.max_continuations_per_range_max.to_string()),
                    constraint_source: ConstraintSource::CrossField,
                    fix_hint: format!(
                        "gdrive implied rate ({implied_bps} B/s) exceeds 96 KiB/s floor; enable continuation_enabled with max_continuations_per_range >= {required_continuations}"
                    ),
                });
            }
        }
        if p.min_progress_bytes_per_sec > 0 {
            if p.progress_grace_ms > p.range_deadline_ms / 2 {
                c.push(TuningValidationIssue {
                    scope: scope.to_owned(),
                    field_path: "progress_grace_ms".to_owned(),
                    actual: p.progress_grace_ms.to_string(),
                    allowed_min: Some(b.progress_grace_ms_min.to_string()),
                    allowed_max: Some((p.range_deadline_ms / 2).to_string()),
                    constraint_source: ConstraintSource::CrossField,
                    fix_hint: "progress_grace_ms must be <= range_deadline_ms / 2".to_owned(),
                });
            }
            if p.min_progress_bytes_per_sec > implied_bps {
                c.push(TuningValidationIssue {
                    scope: scope.to_owned(),
                    field_path: "min_progress_bytes_per_sec".to_owned(),
                    actual: p.min_progress_bytes_per_sec.to_string(),
                    allowed_min: Some(b.min_progress_bps_min_nonzero.to_string()),
                    allowed_max: Some(implied_bps.to_string()),
                    constraint_source: ConstraintSource::CrossField,
                    fix_hint: format!(
                        "min_progress_bytes_per_sec must be <= implied range deadline rate ({implied_bps} B/s)"
                    ),
                });
            }
        }
    } else if p.min_progress_bytes_per_sec > 0 && p.progress_grace_ms > p.range_deadline_ms / 2 {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "progress_grace_ms".to_owned(),
            actual: p.progress_grace_ms.to_string(),
            allowed_min: Some(b.progress_grace_ms_min.to_string()),
            allowed_max: Some((p.range_deadline_ms / 2).to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "progress_grace_ms must be <= range_deadline_ms / 2".to_owned(),
        });
    }

    c.into_report()
}

/// Validates a materialized [`UploadTransferProfile`] against compiled-in bounds.
#[must_use]
pub fn validate_upload_profile(scope: &str, p: &UploadTransferProfile) -> TuningValidationReport {
    let mut c = TransferIssueCollector::new();
    let b = upload_kernel_bounds();
    check_u64_bound(
        &mut c,
        scope,
        "payload_time_target_secs",
        p.payload_time_target_secs,
        b.payload_time_target_secs_min,
        b.payload_time_target_secs_max,
    );
    if let Some(cap) = p.max_upload_bps_override {
        check_u64_bound(
            &mut c,
            scope,
            "max_upload_bps_override",
            cap,
            b.max_upload_bps_min,
            b.max_upload_bps_max,
        );
    }
    check_u64_bound(
        &mut c,
        scope,
        "request_timeout_ms",
        p.request_timeout_ms,
        b.request_timeout_ms_min,
        b.request_timeout_ms_max,
    );
    check_u64_bound(
        &mut c,
        scope,
        "connect_timeout_ms",
        p.connect_timeout_ms,
        b.connect_timeout_ms_min,
        b.connect_timeout_ms_max,
    );
    check_u64_bound(
        &mut c,
        scope,
        "http_connection_pools",
        u64::from(p.http_connection_pools),
        1,
        u64::from(b.http_connection_pools_max),
    );
    if p.connect_timeout_ms >= p.request_timeout_ms {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "connect_timeout_ms".to_owned(),
            actual: p.connect_timeout_ms.to_string(),
            allowed_min: Some(b.connect_timeout_ms_min.to_string()),
            allowed_max: Some(p.request_timeout_ms.saturating_sub(1).to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: "connect_timeout_ms must be strictly < request_timeout_ms".to_owned(),
        });
    }
    // Sanity check: even a single minimum-size part at the configured cap (or 4 MiB/s default)
    // must fit within request_timeout_ms including connect overhead.
    let probe_cap = p.max_upload_bps_override.unwrap_or(4 * MIB);
    if let Err(msg) = validate_upload_session_timing(p, probe_cap, 32 * MIB, 1) {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: "request_timeout_ms".to_owned(),
            actual: p.request_timeout_ms.to_string(),
            allowed_min: None,
            allowed_max: Some(b.request_timeout_ms_max.to_string()),
            constraint_source: ConstraintSource::CrossField,
            fix_hint: msg.to_owned(),
        });
    }
    c.into_report()
}

fn check_u64_bound(
    c: &mut TransferIssueCollector,
    scope: &str,
    field: &str,
    actual: u64,
    min: u64,
    max: u64,
) {
    if actual < min || actual > max {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: field.to_owned(),
            actual: actual.to_string(),
            allowed_min: Some(min.to_string()),
            allowed_max: Some(max.to_string()),
            constraint_source: ConstraintSource::KernelHard,
            fix_hint: format!("set [{field}] within [{min}, {max}]"),
        });
    }
}

/// Validates a complete JSONC transfer profile file (`carrack tune check-transfer`).
#[must_use]
#[expect(
    clippy::too_many_lines,
    reason = "single-pass JSONC bundle parser collecting all schema, hard-sealed, and cross-field issues"
)]
pub fn validate_transfer_profile_bundle_jsonc(
    raw: &str,
    filter_profile: Option<&str>,
) -> TransferBundleValidationResult {
    let mut c = TransferIssueCollector::new();
    let root = match parse_strict_jsonc_value(raw, MAX_TUNING_SCOPE_JSON_BYTES) {
        Ok(v) => v,
        Err(err) => {
            c.push(TuningValidationIssue {
                scope: "bundle".to_owned(),
                field_path: "$".to_owned(),
                actual: "invalid_jsonc".to_owned(),
                allowed_min: None,
                allowed_max: None,
                constraint_source: ConstraintSource::Schema,
                fix_hint: err.to_string(),
            });
            let report = c.into_report();
            return TransferBundleValidationResult {
                valid: false,
                case_class: None,
                profile_digests: BTreeMap::new(),
                issues: report.issues,
                truncated_issues: report.truncated_issues,
                diffs: Vec::new(),
            };
        }
    };

    let Some(root_obj) = root.as_object() else {
        c.push(TuningValidationIssue {
            scope: "bundle".to_owned(),
            field_path: "$".to_owned(),
            actual: "non-object".to_owned(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: "transfer profile file must be a JSON object".to_owned(),
        });
        let report = c.into_report();
        return TransferBundleValidationResult {
            valid: false,
            case_class: None,
            profile_digests: BTreeMap::new(),
            issues: report.issues,
            truncated_issues: report.truncated_issues,
            diffs: Vec::new(),
        };
    };

    for (k, v) in root_obj {
        if !matches!(k.as_str(), "schema" | "case_class" | "profiles") {
            push_unknown_or_sealed(&mut c, "bundle", k, v);
        }
    }

    match root_obj.get("schema").and_then(Value::as_str) {
        Some(TRANSFER_PROFILE_SCHEMA) => {}
        other => c.push(TuningValidationIssue {
            scope: "bundle".to_owned(),
            field_path: "schema".to_owned(),
            actual: other.unwrap_or("<missing>").to_owned(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: format!("set schema to \"{TRANSFER_PROFILE_SCHEMA}\""),
        }),
    }

    let case_class = if let Some(raw_cc) = root_obj.get("case_class").and_then(Value::as_str) {
        if let Some(cc) = TransferCaseClass::parse(raw_cc) {
            Some(cc)
        } else {
            c.push(TuningValidationIssue {
                scope: "bundle".to_owned(),
                field_path: "case_class".to_owned(),
                actual: raw_cc.to_owned(),
                allowed_min: None,
                allowed_max: None,
                constraint_source: ConstraintSource::Schema,
                fix_hint: "set case_class to a supported TransferCaseClass".to_owned(),
            });
            None
        }
    } else {
        c.push(TuningValidationIssue {
            scope: "bundle".to_owned(),
            field_path: "case_class".to_owned(),
            actual: "<missing>".to_owned(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: "provide required string field case_class".to_owned(),
        });
        None
    };

    let Some(profiles_obj) = root_obj.get("profiles").and_then(Value::as_object) else {
        c.push(TuningValidationIssue {
            scope: "bundle".to_owned(),
            field_path: "profiles".to_owned(),
            actual: "<missing-or-non-object>".to_owned(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: "provide non-empty profiles object mapping profile names to patch objects"
                .to_owned(),
        });
        let report = c.into_report();
        return TransferBundleValidationResult {
            valid: false,
            case_class,
            profile_digests: BTreeMap::new(),
            issues: report.issues,
            truncated_issues: report.truncated_issues,
            diffs: Vec::new(),
        };
    };

    if profiles_obj.is_empty() || profiles_obj.len() > TRANSFER_MAX_NAMED_PROFILES {
        c.push(TuningValidationIssue {
            scope: "bundle".to_owned(),
            field_path: "profiles".to_owned(),
            actual: profiles_obj.len().to_string(),
            allowed_min: Some("1".to_owned()),
            allowed_max: Some(TRANSFER_MAX_NAMED_PROFILES.to_string()),
            constraint_source: ConstraintSource::Schema,
            fix_hint: format!(
                "profiles must contain between 1 and {TRANSFER_MAX_NAMED_PROFILES} named profiles"
            ),
        });
    }

    // File-wide HARD_SEALED scan across EVERY profile (even when filtered to one profile).
    scan_all_profiles_for_hard_sealed(&mut c, case_class, profiles_obj, filter_profile);

    if let Some(target) = filter_profile
        && !profiles_obj.contains_key(target)
    {
        c.push(TuningValidationIssue {
            scope: "bundle".to_owned(),
            field_path: format!("profiles.{target}"),
            actual: "<missing>".to_owned(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: format!("requested profile '{target}' not found in profiles map"),
        });
    }

    let mut digests = BTreeMap::new();
    if let Some(cc) = case_class {
        for (name, val) in profiles_obj {
            if let Some(target) = filter_profile
                && name != target
            {
                continue;
            }
            let scope = format!("{}.{name}", cc.as_str());
            if !valid_profile_name(name) {
                c.push(TuningValidationIssue {
                    scope: scope.clone(),
                    field_path: "$".to_owned(),
                    actual: name.clone(),
                    allowed_min: None,
                    allowed_max: None,
                    constraint_source: ConstraintSource::Schema,
                    fix_hint: "profile name must be 1..=64 ASCII [a-z0-9_-]".to_owned(),
                });
                continue;
            }
            let Some(patch_map) = val.as_object() else {
                c.push(TuningValidationIssue {
                    scope,
                    field_path: "$".to_owned(),
                    actual: "non-object".to_owned(),
                    allowed_min: None,
                    allowed_max: None,
                    constraint_source: ConstraintSource::Schema,
                    fix_hint: "each named profile must be a JSON object".to_owned(),
                });
                continue;
            };
            match materialize_profile_from_patch(cc, &scope, patch_map) {
                Ok((materialized, _explicit_max_conc)) => {
                    match materialized.canonical_json_and_digest(cc) {
                        Ok((_, digest)) => {
                            digests.insert(name.clone(), digest);
                        }
                        Err(err) => c.push(TuningValidationIssue {
                            scope,
                            field_path: "$".to_owned(),
                            actual: "serialization_error".to_owned(),
                            allowed_min: None,
                            allowed_max: None,
                            constraint_source: ConstraintSource::Schema,
                            fix_hint: err.to_owned(),
                        }),
                    }
                }
                Err(report) => {
                    for issue in report.issues {
                        c.push(issue);
                    }
                    c.truncated = c.truncated.saturating_add(report.truncated_issues);
                }
            }
        }
    }

    let report = c.into_report();
    TransferBundleValidationResult {
        valid: report.valid,
        case_class,
        profile_digests: digests,
        issues: report.issues,
        truncated_issues: report.truncated_issues,
        diffs: Vec::new(),
    }
}

/// Resolves and validates a [`DownloadTransferProfile`] for standalone/recovery
/// execution, applying optional JSONC file + named profile + explicit CLI `--concurrency`.
///
/// # Errors
///
/// Returns [`TuningValidationReport`] if any schema, `HARD_SEALED`, case-class,
/// CLI-conflict, kernel-bound, or cross-field invariant check fails.
#[expect(
    clippy::too_many_lines,
    reason = "enforces exact precedence, CLI conflict checks, sub-cap clamping, and full revalidation"
)]
pub fn resolve_download_profile(
    expected_case_class: TransferCaseClass,
    config_jsonc: Option<&str>,
    profile_name: &str,
    cli_concurrency: Option<u16>,
) -> Result<ResolvedDownloadTransferProfile, TuningValidationReport> {
    let mut c = TransferIssueCollector::new();
    if expected_case_class.direction() != TransferDirection::Download {
        c.push(TuningValidationIssue {
            scope: expected_case_class.as_str().to_owned(),
            field_path: "case_class".to_owned(),
            actual: expected_case_class.as_str().to_owned(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: "resolve_download_profile requires a download TransferCaseClass".to_owned(),
        });
        return Err(c.into_report());
    }
    if !valid_profile_name(profile_name) {
        c.push(TuningValidationIssue {
            scope: expected_case_class.as_str().to_owned(),
            field_path: "profile_name".to_owned(),
            actual: profile_name.to_owned(),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: "profile name must be 1..=64 ASCII [a-z0-9_-]".to_owned(),
        });
        return Err(c.into_report());
    }

    let scope = format!("{}.{profile_name}", expected_case_class.as_str());
    let (mut profile, authority_source, explicit_max_conc_in_jsonc) = match config_jsonc {
        None => {
            let Some(preset) = builtin_download_preset(expected_case_class, profile_name) else {
                c.push(TuningValidationIssue {
                    scope,
                    field_path: "transfer_profile".to_owned(),
                    actual: profile_name.to_owned(),
                    allowed_min: None,
                    allowed_max: None,
                    constraint_source: ConstraintSource::Schema,
                    fix_hint: format!(
                        "unknown built-in preset '{profile_name}' for {}; available: {:?}",
                        expected_case_class.as_str(),
                        expected_case_class.builtin_preset_names()
                    ),
                });
                return Err(c.into_report());
            };
            (preset, TransferAuthoritySource::Builtin, false)
        }
        Some(raw) => {
            let root = match parse_strict_jsonc_value(raw, MAX_TUNING_SCOPE_JSON_BYTES) {
                Ok(v) => v,
                Err(err) => {
                    c.push(TuningValidationIssue {
                        scope: "bundle".to_owned(),
                        field_path: "$".to_owned(),
                        actual: "invalid_jsonc".to_owned(),
                        allowed_min: None,
                        allowed_max: None,
                        constraint_source: ConstraintSource::Schema,
                        fix_hint: err.to_string(),
                    });
                    return Err(c.into_report());
                }
            };
            let Some(root_obj) = root.as_object() else {
                c.push(TuningValidationIssue {
                    scope: "bundle".to_owned(),
                    field_path: "$".to_owned(),
                    actual: "non-object".to_owned(),
                    allowed_min: None,
                    allowed_max: None,
                    constraint_source: ConstraintSource::Schema,
                    fix_hint: "transfer config file must be a JSON object".to_owned(),
                });
                return Err(c.into_report());
            };
            for (k, v) in root_obj {
                if !matches!(k.as_str(), "schema" | "case_class" | "profiles") {
                    push_unknown_or_sealed(&mut c, "bundle", k, v);
                }
            }
            if root_obj.get("schema").and_then(Value::as_str) != Some(TRANSFER_PROFILE_SCHEMA) {
                c.push(TuningValidationIssue {
                    scope: "bundle".to_owned(),
                    field_path: "schema".to_owned(),
                    actual: root_obj
                        .get("schema")
                        .and_then(Value::as_str)
                        .unwrap_or("<missing>")
                        .to_owned(),
                    allowed_min: None,
                    allowed_max: None,
                    constraint_source: ConstraintSource::Schema,
                    fix_hint: format!("set schema to \"{TRANSFER_PROFILE_SCHEMA}\""),
                });
            }
            match root_obj
                .get("case_class")
                .and_then(Value::as_str)
                .and_then(TransferCaseClass::parse)
            {
                Some(cc) if cc == expected_case_class => {}
                other => {
                    c.push(TuningValidationIssue {
                        scope: "bundle".to_owned(),
                        field_path: "case_class".to_owned(),
                        actual: other
                            .map(|cc| cc.as_str().to_owned())
                            .or_else(|| {
                                root_obj
                                    .get("case_class")
                                    .and_then(Value::as_str)
                                    .map(str::to_owned)
                            })
                            .unwrap_or_else(|| "<missing>".to_owned()),
                        allowed_min: None,
                        allowed_max: None,
                        constraint_source: ConstraintSource::ContextBound,
                        fix_hint: format!(
                            "command requires case_class \"{}\"",
                            expected_case_class.as_str()
                        ),
                    });
                }
            }
            let Some(profiles_obj) = root_obj.get("profiles").and_then(Value::as_object) else {
                c.push(TuningValidationIssue {
                    scope: "bundle".to_owned(),
                    field_path: "profiles".to_owned(),
                    actual: "<missing-or-non-object>".to_owned(),
                    allowed_min: None,
                    allowed_max: None,
                    constraint_source: ConstraintSource::Schema,
                    fix_hint: "provide profiles object in transfer config".to_owned(),
                });
                return Err(c.into_report());
            };
            if profiles_obj.is_empty() || profiles_obj.len() > TRANSFER_MAX_NAMED_PROFILES {
                c.push(TuningValidationIssue {
                    scope: "bundle".to_owned(),
                    field_path: "profiles".to_owned(),
                    actual: profiles_obj.len().to_string(),
                    allowed_min: Some("1".to_owned()),
                    allowed_max: Some(TRANSFER_MAX_NAMED_PROFILES.to_string()),
                    constraint_source: ConstraintSource::Schema,
                    fix_hint: format!(
                        "profiles must contain between 1 and {TRANSFER_MAX_NAMED_PROFILES} named profiles"
                    ),
                });
            }
            // Enforce file-wide HARD_SEALED rejection across unselected sibling profiles too.
            scan_all_profiles_for_hard_sealed(
                &mut c,
                Some(expected_case_class),
                profiles_obj,
                Some(profile_name),
            );
            let Some(patch_map) = profiles_obj.get(profile_name).and_then(Value::as_object) else {
                c.push(TuningValidationIssue {
                    scope,
                    field_path: format!("profiles.{profile_name}"),
                    actual: "<missing>".to_owned(),
                    allowed_min: None,
                    allowed_max: None,
                    constraint_source: ConstraintSource::Schema,
                    fix_hint: format!("profile '{profile_name}' not found in transfer config"),
                });
                return Err(c.into_report());
            };
            if !c.is_empty() {
                return Err(c.into_report());
            }
            let (mat, explicit_max_conc) =
                materialize_profile_from_patch(expected_case_class, &scope, patch_map)?;
            let MaterializedTransferProfile::Download(dl) = mat else {
                c.push(TuningValidationIssue {
                    scope,
                    field_path: "case_class".to_owned(),
                    actual: expected_case_class.as_str().to_owned(),
                    allowed_min: None,
                    allowed_max: None,
                    constraint_source: ConstraintSource::Schema,
                    fix_hint: "expected download profile".to_owned(),
                });
                return Err(c.into_report());
            };
            (
                dl,
                TransferAuthoritySource::LocalUnattested,
                explicit_max_conc,
            )
        }
    };

    if let Some(cli_conc) = cli_concurrency {
        if explicit_max_conc_in_jsonc {
            c.push(TuningValidationIssue {
                scope,
                field_path: "max_concurrency".to_owned(),
                actual: cli_conc.to_string(),
                allowed_min: None,
                allowed_max: None,
                constraint_source: ConstraintSource::ContextBound,
                fix_hint: "do not pass --concurrency when the selected --transfer-config profile explicitly sets max_concurrency (omit one or set max_concurrency: null in the JSONC file)".to_owned(),
            });
            return Err(c.into_report());
        }
        profile.max_concurrency = cli_conc;
        // Deterministically clamp dependent sub-caps to <= cli_conc.
        if !profile.rate_limit_backoff_enabled || profile.min_concurrency > cli_conc {
            profile.min_concurrency = cli_conc;
        }
        if profile.max_ranges_per_object > cli_conc {
            profile.max_ranges_per_object = cli_conc;
        }
        if u16::from(profile.http_connection_pools) > cli_conc {
            profile.http_connection_pools = u8::try_from(cli_conc).unwrap_or(u8::MAX);
        }
        if profile.max_active_ranged_objects > cli_conc {
            profile.max_active_ranged_objects = cli_conc;
        }
    }

    let final_report = validate_download_profile(expected_case_class, &scope, &profile);
    if !final_report.valid {
        return Err(final_report);
    }

    let materialized = MaterializedTransferProfile::Download(profile.clone());
    let (_, config_digest_hex) = materialized
        .canonical_json_and_digest(expected_case_class)
        .map_err(|err| {
            c.push(TuningValidationIssue {
                scope,
                field_path: "$".to_owned(),
                actual: "digest_error".to_owned(),
                allowed_min: None,
                allowed_max: None,
                constraint_source: ConstraintSource::Schema,
                fix_hint: err.to_owned(),
            });
            c.into_report()
        })?;

    Ok(ResolvedDownloadTransferProfile {
        case_class: expected_case_class,
        profile_name: profile_name.to_owned(),
        authority_source,
        profile,
        config_digest_hex,
        cli_concurrency_override: cli_concurrency,
    })
}

fn scan_all_profiles_for_hard_sealed(
    c: &mut TransferIssueCollector,
    case_class: Option<TransferCaseClass>,
    profiles_obj: &Map<String, Value>,
    skip_profile_for_dedup: Option<&str>,
) {
    let prefix = case_class.map_or("bundle", TransferCaseClass::as_str);
    for (name, val) in profiles_obj {
        // When `skip_profile_for_dedup` is Some(selected), the selected profile is
        // validated in full right afterward; scan all OTHER profiles here so no
        // unselected sibling can smuggle HARD_SEALED fields.
        if skip_profile_for_dedup == Some(name.as_str()) {
            continue;
        }
        if let Some(map) = val.as_object() {
            let scope = format!("{prefix}.{name}");
            for (k, v) in map {
                if is_hard_sealed_field(k) {
                    c.push(TuningValidationIssue {
                        scope: scope.clone(),
                        field_path: k.clone(),
                        actual: redacted_hard_sealed_actual(k, v),
                        allowed_min: None,
                        allowed_max: None,
                        constraint_source: ConstraintSource::HardSealed,
                        fix_hint: format!(
                            "[{k}] is HARD_SEALED and cannot be modified via transfer profile tuning"
                        ),
                    });
                }
            }
        }
    }
}

fn push_unknown_or_sealed(c: &mut TransferIssueCollector, scope: &str, key: &str, value: &Value) {
    if is_hard_sealed_field(key) {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: key.to_owned(),
            actual: redacted_hard_sealed_actual(key, value),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::HardSealed,
            fix_hint: format!(
                "[{key}] is HARD_SEALED and cannot be modified via transfer profile tuning"
            ),
        });
    } else {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: key.to_owned(),
            actual: redacted_hard_sealed_actual(key, value),
            allowed_min: None,
            allowed_max: None,
            constraint_source: ConstraintSource::Schema,
            fix_hint: format!("unknown field [{key}] is rejected fail-closed"),
        });
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "typed JSONC patch application for both download and upload profiles with multi-error reporting"
)]
fn materialize_profile_from_patch(
    case_class: TransferCaseClass,
    scope: &str,
    patch: &Map<String, Value>,
) -> Result<(MaterializedTransferProfile, bool), TuningValidationReport> {
    let mut c = TransferIssueCollector::new();
    let extends = match patch.get("extends") {
        None | Some(Value::Null) => "default",
        Some(Value::String(s)) => s.as_str(),
        Some(other) => {
            c.push(TuningValidationIssue {
                scope: scope.to_owned(),
                field_path: "extends".to_owned(),
                actual: diagnostic_type_name(other),
                allowed_min: None,
                allowed_max: None,
                constraint_source: ConstraintSource::Schema,
                fix_hint: "extends must be a built-in preset name string or null".to_owned(),
            });
            return Err(c.into_report());
        }
    };

    match case_class.direction() {
        TransferDirection::Download => {
            let Some(mut p) = builtin_download_preset(case_class, extends) else {
                c.push(TuningValidationIssue {
                    scope: scope.to_owned(),
                    field_path: "extends".to_owned(),
                    actual: "<unknown_preset>".to_owned(),
                    allowed_min: None,
                    allowed_max: None,
                    constraint_source: ConstraintSource::Schema,
                    fix_hint: format!(
                        "unknown base preset for {}; available: {:?}",
                        case_class.as_str(),
                        case_class.builtin_preset_names()
                    ),
                });
                return Err(c.into_report());
            };
            let mut explicit_max_concurrency = false;
            let mut explicit_min_concurrency = false;
            let mut explicit_max_continuations = false;
            for (k, v) in patch {
                match k.as_str() {
                    "extends" => {}
                    "max_concurrency" => {
                        if let Some(val) = parse_opt_u16(&mut c, scope, k, v) {
                            p.max_concurrency = val;
                            explicit_max_concurrency = true;
                        }
                    }
                    "min_concurrency" => {
                        if let Some(val) = parse_opt_u16(&mut c, scope, k, v) {
                            p.min_concurrency = val;
                            explicit_min_concurrency = true;
                        }
                    }
                    "max_active_ranged_objects" => {
                        if let Some(val) = parse_opt_u16(&mut c, scope, k, v) {
                            p.max_active_ranged_objects = val;
                        }
                    }
                    "range_threshold_bytes" => {
                        if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.range_threshold_bytes = val;
                        }
                    }
                    "range_chunk_bytes" => {
                        if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.range_chunk_bytes = val;
                        }
                    }
                    "max_ranges_per_object" => {
                        if let Some(val) = parse_opt_u16(&mut c, scope, k, v) {
                            p.max_ranges_per_object = val;
                        }
                    }
                    "http_connection_pools" => {
                        if let Some(val) = parse_opt_u8(&mut c, scope, k, v) {
                            p.http_connection_pools = val;
                        }
                    }
                    "http_version_policy" => {
                        if !v.is_null() {
                            match v.as_str().and_then(HttpVersionPolicy::parse) {
                                Some(pol) => p.http_version_policy = pol,
                                None => c.push(TuningValidationIssue {
                                    scope: scope.to_owned(),
                                    field_path: k.clone(),
                                    actual: diagnostic_type_name(v),
                                    allowed_min: None,
                                    allowed_max: None,
                                    constraint_source: ConstraintSource::Schema,
                                    fix_hint:
                                        "set http_version_policy to \"http1_only\" or \"auto_alpn\""
                                            .to_owned(),
                                }),
                            }
                        }
                    }
                    "connect_timeout_ms" => {
                        if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.connect_timeout_ms = val;
                        }
                    }
                    "idle_read_timeout_ms" => {
                        if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.idle_read_timeout_ms = val;
                        }
                    }
                    "range_deadline_ms" => {
                        if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.range_deadline_ms = val;
                        }
                    }
                    "min_progress_bytes_per_sec" => {
                        if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.min_progress_bytes_per_sec = val;
                        }
                    }
                    "progress_grace_ms" => {
                        if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.progress_grace_ms = val;
                        }
                    }
                    "continuation_enabled" => {
                        if let Some(val) = parse_opt_bool(&mut c, scope, k, v) {
                            p.continuation_enabled = val;
                        }
                    }
                    "max_continuations_per_range" => {
                        if let Some(val) = parse_opt_u8(&mut c, scope, k, v) {
                            p.max_continuations_per_range = val;
                            explicit_max_continuations = true;
                        }
                    }
                    "max_range_attempts" => {
                        if let Some(val) = parse_opt_u8(&mut c, scope, k, v) {
                            p.max_range_attempts = val;
                        }
                    }
                    "retry_backoff_base_ms" => {
                        if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.retry_backoff_base_ms = val;
                        }
                    }
                    "retry_backoff_max_ms" => {
                        if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.retry_backoff_max_ms = val;
                        }
                    }
                    "rate_limit_backoff_enabled" => {
                        if let Some(val) = parse_opt_bool(&mut c, scope, k, v) {
                            p.rate_limit_backoff_enabled = val;
                        }
                    }
                    "rate_limit_recovery_clean_ranges" => {
                        if let Some(val) = parse_opt_u16(&mut c, scope, k, v) {
                            p.rate_limit_recovery_clean_ranges = val;
                        }
                    }
                    "rate_limit_cooldown_ms" => {
                        if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.rate_limit_cooldown_ms = val;
                        }
                    }
                    "write_buffer_bytes" => {
                        if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.write_buffer_bytes = val;
                        }
                    }
                    _ => push_unknown_or_sealed(&mut c, scope, k, v),
                }
            }
            // Paired-field normalization when omitted by patch:
            if !p.continuation_enabled && !explicit_max_continuations {
                p.max_continuations_per_range = 0;
            }
            if !p.rate_limit_backoff_enabled && !explicit_min_concurrency {
                p.min_concurrency = p.max_concurrency;
            }
            let report = validate_download_profile(case_class, scope, &p);
            for issue in report.issues {
                c.push(issue);
            }
            c.truncated = c.truncated.saturating_add(report.truncated_issues);
            if !c.is_empty() {
                return Err(c.into_report());
            }
            Ok((
                MaterializedTransferProfile::Download(p),
                explicit_max_concurrency,
            ))
        }
        TransferDirection::Upload => {
            let Some(mut p) = builtin_upload_preset(extends) else {
                c.push(TuningValidationIssue {
                    scope: scope.to_owned(),
                    field_path: "extends".to_owned(),
                    actual: "<unknown_preset>".to_owned(),
                    allowed_min: None,
                    allowed_max: None,
                    constraint_source: ConstraintSource::Schema,
                    fix_hint: "unknown upload base preset; available: [\"default\"]".to_owned(),
                });
                return Err(c.into_report());
            };
            for (k, v) in patch {
                match k.as_str() {
                    "extends" => {}
                    "payload_time_target_secs" => {
                        if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.payload_time_target_secs = val;
                        }
                    }
                    "max_upload_bps_override" => {
                        if v.is_null() {
                            p.max_upload_bps_override = None;
                        } else if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.max_upload_bps_override = Some(val);
                        }
                    }
                    "request_timeout_ms" => {
                        if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.request_timeout_ms = val;
                        }
                    }
                    "connect_timeout_ms" => {
                        if let Some(val) = parse_opt_u64(&mut c, scope, k, v) {
                            p.connect_timeout_ms = val;
                        }
                    }
                    "http_connection_pools" => {
                        if let Some(val) = parse_opt_u8(&mut c, scope, k, v) {
                            p.http_connection_pools = val;
                        }
                    }
                    _ => push_unknown_or_sealed(&mut c, scope, k, v),
                }
            }
            let report = validate_upload_profile(scope, &p);
            for issue in report.issues {
                c.push(issue);
            }
            c.truncated = c.truncated.saturating_add(report.truncated_issues);
            if !c.is_empty() {
                return Err(c.into_report());
            }
            Ok((MaterializedTransferProfile::Upload(p), false))
        }
    }
}

fn parse_opt_u64(
    c: &mut TransferIssueCollector,
    scope: &str,
    field: &str,
    value: &Value,
) -> Option<u64> {
    if value.is_null() {
        return None;
    }
    if let Some(n) = value.as_u64() {
        return Some(n);
    }
    c.push(TuningValidationIssue {
        scope: scope.to_owned(),
        field_path: field.to_owned(),
        actual: diagnostic_type_name(value),
        allowed_min: None,
        allowed_max: None,
        constraint_source: ConstraintSource::Schema,
        fix_hint: format!("[{field}] must be a non-negative integer or null"),
    });
    None
}

fn parse_opt_u16(
    c: &mut TransferIssueCollector,
    scope: &str,
    field: &str,
    value: &Value,
) -> Option<u16> {
    let n = parse_opt_u64(c, scope, field, value)?;
    if let Ok(v) = u16::try_from(n) {
        Some(v)
    } else {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: field.to_owned(),
            actual: n.to_string(),
            allowed_min: Some("0".to_owned()),
            allowed_max: Some(u16::MAX.to_string()),
            constraint_source: ConstraintSource::KernelHard,
            fix_hint: format!("[{field}] exceeds u16 range"),
        });
        None
    }
}

fn parse_opt_u8(
    c: &mut TransferIssueCollector,
    scope: &str,
    field: &str,
    value: &Value,
) -> Option<u8> {
    let n = parse_opt_u64(c, scope, field, value)?;
    if let Ok(v) = u8::try_from(n) {
        Some(v)
    } else {
        c.push(TuningValidationIssue {
            scope: scope.to_owned(),
            field_path: field.to_owned(),
            actual: n.to_string(),
            allowed_min: Some("0".to_owned()),
            allowed_max: Some(u8::MAX.to_string()),
            constraint_source: ConstraintSource::KernelHard,
            fix_hint: format!("[{field}] exceeds u8 range"),
        });
        None
    }
}

fn parse_opt_bool(
    c: &mut TransferIssueCollector,
    scope: &str,
    field: &str,
    value: &Value,
) -> Option<bool> {
    if value.is_null() {
        return None;
    }
    if let Some(b) = value.as_bool() {
        return Some(b);
    }
    c.push(TuningValidationIssue {
        scope: scope.to_owned(),
        field_path: field.to_owned(),
        actual: diagnostic_type_name(value),
        allowed_min: None,
        allowed_max: None,
        constraint_source: ConstraintSource::Schema,
        fix_hint: format!("[{field}] must be a boolean or null"),
    });
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_builtin_presets_satisfy_kernel_and_cross_field_invariants() {
        for &cc in TransferCaseClass::ALL {
            for &name in cc.builtin_preset_names() {
                let scope = cc.d1_scope_id(name).expect("valid D1 scope_id");
                assert!(!scope.contains(':'));
                match cc.direction() {
                    TransferDirection::Download => {
                        let p = builtin_download_preset(cc, name).expect("download preset");
                        let report = validate_download_profile(cc, &scope, &p);
                        assert!(
                            report.valid,
                            "builtin {scope} failed validation: {:?}",
                            report.issues
                        );
                    }
                    TransferDirection::Upload => {
                        let p = builtin_upload_preset(name).expect("upload preset");
                        let report = validate_upload_profile(&scope, &p);
                        assert!(
                            report.valid,
                            "builtin {scope} failed validation: {:?}",
                            report.issues
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn design_doc_jsonc_example_validates_cleanly() {
        let jsonc = r#"{
            // Valid commented transfer profile bundle
            "schema": "carrack-transfer-profile/v1",
            "case_class": "gdrive_direct_download",
            "profiles": {
                "default": {
                    "range_chunk_bytes": 16777216,
                    "range_deadline_ms": 120000,
                    "http_connection_pools": 4,
                    "min_progress_bytes_per_sec": 65536
                },
                "falcon-evening": {
                    "extends": "default",
                    "max_concurrency": 8,
                    "min_concurrency": 2,
                    "range_threshold_bytes": 8388608,
                    "range_chunk_bytes": 8388608,
                    "range_deadline_ms": 75000,
                    "min_progress_bytes_per_sec": 65536,
                    "progress_grace_ms": 15000,
                    "http_connection_pools": 4
                },
                "hawk-daytime": {
                    "extends": "legacy_v030",
                    "max_concurrency": 8,
                    "range_threshold_bytes": 67108864,
                    "range_chunk_bytes": 33554432,
                    "range_deadline_ms": 240000,
                    "min_progress_bytes_per_sec": 0
                }
            }
        }"#;
        let res = validate_transfer_profile_bundle_jsonc(jsonc, None);
        assert!(res.valid, "issues: {:?}", res.issues);
        assert_eq!(res.profile_digests.len(), 3);
    }

    #[test]
    fn rejects_hard_sealed_url_and_redacts_secret_value() {
        let secret_url = "https://user:super-secret-token@evil.example/proxy";
        let jsonc = format!(
            r#"{{
                "schema": "carrack-transfer-profile/v1",
                "case_class": "gdrive_direct_download",
                "profiles": {{
                    "default": {{
                        "proxy_url": "{secret_url}",
                        "authorization": "Bearer ya29.secret-leak-test"
                    }}
                }}
            }}"#
        );
        let res = validate_transfer_profile_bundle_jsonc(&jsonc, None);
        assert!(!res.valid);
        let serialized = serde_json::to_string(&res).expect("serialize");
        assert!(!serialized.contains("super-secret-token"));
        assert!(!serialized.contains("ya29.secret-leak-test"));
        assert!(res.issues.iter().all(|i| {
            i.constraint_source == ConstraintSource::HardSealed && i.actual == "<redacted>"
        }));
    }

    #[test]
    fn rejects_memory_envelope_overflow_and_timeout_storm_without_continuation() {
        let mut p = builtin_download_preset(TransferCaseClass::R2DirectDownloadMixed, "default")
            .expect("preset");
        // 128 * (512 KiB + 256 KiB) = 96 MiB > 64 MiB
        p.write_buffer_bytes = 512 * KIB;
        let report = validate_download_profile(TransferCaseClass::R2DirectDownloadMixed, "r2", &p);
        assert!(!report.valid);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.field_path == "write_buffer_bytes")
        );

        let mut gd = builtin_download_preset(TransferCaseClass::GdriveDirectDownload, "default")
            .expect("preset");
        // 32 MiB / 150 s = 223 KiB/s > 96 KiB/s floor with continuation disabled -> rejected
        gd.range_threshold_bytes = 64 * MIB;
        gd.range_chunk_bytes = 32 * MIB;
        gd.range_deadline_ms = 150_000;
        gd.continuation_enabled = false;
        gd.max_continuations_per_range = 0;
        let report = validate_download_profile(TransferCaseClass::GdriveDirectDownload, "gd", &gd);
        assert!(!report.valid);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.field_path == "continuation_enabled")
        );
    }

    #[test]
    fn enforces_aliyun_4mib_capability_and_50s_url_ttl() {
        let mut p = builtin_download_preset(TransferCaseClass::AliyunDirectDownload, "default")
            .expect("preset");
        p.range_threshold_bytes = 8 * MIB;
        p.range_deadline_ms = 60_000;
        let report = validate_download_profile(TransferCaseClass::AliyunDirectDownload, "al", &p);
        assert!(!report.valid);
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.field_path == "range_threshold_bytes")
        );
        assert!(
            report
                .issues
                .iter()
                .any(|i| i.field_path == "range_deadline_ms")
        );
    }

    #[test]
    fn cli_concurrency_precedence_and_conflict_rules() {
        let jsonc_sets_conc = r#"{
            "schema": "carrack-transfer-profile/v1",
            "case_class": "gdrive_direct_download",
            "profiles": {
                "default": {
                    "max_concurrency": 6,
                    "max_ranges_per_object": 6
                }
            }
        }"#;
        let err = resolve_download_profile(
            TransferCaseClass::GdriveDirectDownload,
            Some(jsonc_sets_conc),
            "default",
            Some(4),
        )
        .expect_err("explicit concurrency in both JSONC and CLI must conflict");
        assert!(
            err.issues
                .iter()
                .any(|i| i.constraint_source == ConstraintSource::ContextBound)
        );

        // null in JSONC resets to preset default and does NOT conflict with CLI --concurrency
        let jsonc_null = r#"{
            "schema": "carrack-transfer-profile/v1",
            "case_class": "gdrive_direct_download",
            "profiles": { "default": { "max_concurrency": null } }
        }"#;
        let ok = resolve_download_profile(
            TransferCaseClass::GdriveDirectDownload,
            Some(jsonc_null),
            "default",
            Some(3),
        )
        .expect("null should not conflict");
        assert_eq!(ok.profile.max_concurrency, 3);
        assert!(ok.profile.http_connection_pools <= 3);
        assert!(ok.profile.max_ranges_per_object <= 3);
        assert!(ok.profile.max_active_ranged_objects <= 3);

        // Reject > 8 on gdrive
        let err_gt8 = resolve_download_profile(
            TransferCaseClass::GdriveDirectDownload,
            None,
            "default",
            Some(9),
        )
        .expect_err("gdrive concurrency > 8 must fail closed");
        assert!(
            err_gt8
                .issues
                .iter()
                .any(|i| i.constraint_source == ConstraintSource::KernelHard)
        );
    }

    #[test]
    fn whole_only_open_budget_covers_4096_objects_and_checked_ms_math() {
        let whole = builtin_download_preset(TransferCaseClass::R2DirectDownloadWhole, "default")
            .expect("preset");
        assert_eq!(whole.sealed_run_open_budget(4_096), 12_288);

        let gd = builtin_download_preset(TransferCaseClass::GdriveDirectDownload, "default")
            .expect("preset");
        // 64 MiB at 64 KiB/s = 1024 s = 1_024_000 ms (NOT 1024 ms!)
        assert_eq!(gd.whole_object_deadline_ms(64 * MIB), 1_024_000);
    }

    #[test]
    fn upload_shared_lane_timing_and_zero_sentinel_step_symmetry() {
        let up = builtin_upload_preset("default").expect("upload preset");
        // 256 MiB * 2 lanes = 512 MiB at 5 MiB/s = 102.4 s + 10 s connect = 113 s <= 120 s (ok)
        assert!(validate_upload_session_timing(&up, 5 * MIB, 256 * MIB, 2).is_ok());
        // With 60 s timeout, 512 MiB / 5 MiB/s + 10 s > 60 s -> rejected!
        let mut tight = up;
        tight.request_timeout_ms = 60_000;
        assert!(validate_upload_session_timing(&tight, 5 * MIB, 256 * MIB, 2).is_err());

        // Zero-sentinel symmetry: disabling (pos -> 0) always allowed; enabling (0 -> pos) bounded.
        assert!(check_zero_sentinel_step_u64("s", "f", 64 * KIB, 0, 16 * KIB).is_none());
        assert!(check_zero_sentinel_step_u64("s", "f", 0, 32 * KIB, 16 * KIB).is_none());
        assert!(check_zero_sentinel_step_u64("s", "f", 0, 128 * KIB, 16 * KIB).is_some());
    }

    #[test]
    fn redacts_nested_sealed_objects_and_scans_unselected_siblings() {
        let jsonc = r#"{
            "schema": "carrack-transfer-profile/v1",
            "case_class": "gdrive_direct_download",
            "profiles": {
                "good": {
                    "range_chunk_bytes": 16777216
                },
                "bad_sibling": {
                    "topology_legs": [{"proxy_url": "https://user:nested-secret@proxy.invalid"}],
                    "access_key": "AKIA-SECRET-123"
                }
            }
        }"#;
        // Full bundle check preserves valid sibling digest while flagging invalid overall.
        let bundle = validate_transfer_profile_bundle_jsonc(jsonc, None);
        assert!(!bundle.valid);
        assert!(bundle.profile_digests.contains_key("good"));
        let serialized = serde_json::to_string(&bundle).expect("serialize");
        assert!(!serialized.contains("nested-secret"));
        assert!(!serialized.contains("AKIA-SECRET-123"));

        // Selecting `good` at runtime MUST still reject because `bad_sibling` has HARD_SEALED fields.
        let err = resolve_download_profile(
            TransferCaseClass::GdriveDirectDownload,
            Some(jsonc),
            "good",
            None,
        )
        .expect_err("bundle-wide HARD_SEALED field in sibling must reject");
        assert!(
            err.issues
                .iter()
                .any(|i| i.constraint_source == ConstraintSource::HardSealed)
        );
    }

    #[test]
    fn aliyun_kernel_timeout_bounds_and_upload_min_match_design_table() {
        let mut p = builtin_download_preset(TransferCaseClass::AliyunDirectDownload, "default")
            .expect("preset");
        // 40 s connect timeout with 45 s deadline MUST pass (connect max is 60 s, intersected with deadline).
        p.connect_timeout_ms = 40_000;
        p.idle_read_timeout_ms = 45_000;
        let report = validate_download_profile(TransferCaseClass::AliyunDirectDownload, "al", &p);
        assert!(report.valid, "issues: {:?}", report.issues);

        assert_eq!(upload_kernel_bounds().max_upload_bps_min, 360 * KIB);
        let desc = transfer_bounds_descriptor(Some(TransferCaseClass::GdriveDirectDownload));
        assert!(
            desc["cross_field_invariants"]
                .as_array()
                .is_some_and(|a| !a.is_empty())
        );
        assert!(desc["allowed_enums"]["http_version_policy"].is_array());
    }

    #[test]
    fn redacts_secrets_in_type_error_and_unknown_key_diagnostics() {
        let jsonc = r#"{
            "schema": "carrack-transfer-profile/v1",
            "case_class": "gdrive_direct_download",
            "profiles": {
                "bad_types": {
                    "extends": { "signed_url": "https://secret-extends-leak" },
                    "range_chunk_bytes": { "authorization": "Bearer ya29.secret-chunk-leak" },
                    "http_version_policy": "ya29.secret-enum-leak",
                    "enable_range_continuation": "ya29.secret-bool-leak",
                    "bearer_custom": "ya29.secret-unknown-leak"
                }
            }
        }"#;
        let bundle = validate_transfer_profile_bundle_jsonc(jsonc, None);
        assert!(!bundle.valid);
        let serialized = serde_json::to_string(&bundle).expect("serialize");
        assert!(!serialized.contains("secret-extends-leak"));
        assert!(!serialized.contains("secret-chunk-leak"));
        assert!(!serialized.contains("secret-enum-leak"));
        assert!(!serialized.contains("secret-bool-leak"));
        assert!(!serialized.contains("secret-unknown-leak"));
    }
}
