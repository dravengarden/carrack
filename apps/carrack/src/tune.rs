//! AI-friendly CLI for Tier-1 AI-safe parameter tuning (`carrack tune ...`).
//!
//! Supports offline string-aware JSONC validation (`check`), compiled kernel
//! bounds inspection (`bounds`), and Control Worker HTTP operations
//! (`diagnose`, `preview`, `apply`, `rollback`, `promote-lkg`) using a scoped
//! `TUNER_API_TOKEN` environment variable.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Read as _;
use std::path::PathBuf;

use anyhow::{Context as _, Result, bail, ensure};
use carrack_backup_contract::ai_tuning::jsonc::{
    MAX_TUNING_BUNDLE_JSONC_BYTES, MAX_TUNING_SCOPE_JSON_BYTES, parse_strict_jsonc_value,
};
use carrack_backup_contract::ai_tuning::shadow::{
    MAX_SHADOW_TUNING_BYTES, ShadowTuningAction, ShadowTuningChange, ShadowTuningFreezeChange,
    ShadowTuningPreview, ShadowTuningReceipt, ShadowTuningStatus, ShadowTuningTarget,
};
use carrack_backup_contract::ai_tuning::transfer::{
    TransferCaseClass, transfer_bounds_descriptor, validate_transfer_profile_bundle_jsonc,
};
use carrack_backup_contract::ai_tuning::{
    ParsedTier1Bundle, Tier1ScopeKind, parse_tier1_bundle_jsonc, tier1_kernel_bounds_descriptor,
    valid_scope_id, validate_tier1_bundle,
};
use carrack_cf_data_plane::auth::{
    tuner_token_blocklist_fingerprints_hex, tuner_token_fingerprint_hex_checked,
    valid_http_bearer_secret,
};
use clap::Subcommand;
use serde::Deserialize;
use serde_json::{Value, json};

/// Tier-1 AI-safe parameter tuning commands.
#[derive(Debug, Subcommand)]
pub enum TuneCommand {
    /// Print compiled-in Tier-1 kernel safe bounds and `HARD_SEALED` exclusions.
    Bounds,
    /// Print compiled-in AI-safe transfer profile bounds, cross-field invariants, and built-in presets.
    TransferBounds {
        /// Optional case class filter (e.g. `gdrive_direct_download`, `r2_direct_download_mixed`).
        #[arg(long)]
        case_class: Option<String>,
    },
    /// Validate a JSON/JSONC transfer profile file locally against compiled-in kernel bounds.
    CheckTransfer {
        /// Path to a JSON or commented JSONC `carrack-transfer-profile/v1` file.
        #[arg(long)]
        file: PathBuf,
        /// Optional named profile to validate (validates all profiles when omitted).
        #[arg(long)]
        profile: Option<String>,
    },
    /// Validate a candidate `TUNER_API_TOKEN` verbatim and derive its versioned `v2:<64-hex>`
    /// fingerprint for remote Worker preflight and deployment (`R10-H3`, `R11-L1`).
    Fingerprint {
        /// Environment variable name holding the raw candidate `TUNER_API_TOKEN`.
        #[arg(long, default_value = "CARRACK_TUNER_API_TOKEN")]
        token_env: String,
        /// Emit the raw `v2:<64-hex>` string directly (suitable for piping into Worker bindings).
        #[arg(long)]
        raw: bool,
    },
    /// Regenerate normalized `v2:<64-hex>` blocklist fingerprints from an existing or rotated
    /// `TUNER_API_TOKEN` (reporting whether malformed input requires rotating colliding
    /// privileged credentials, `R10-H3`, `R11-L1`).
    BlocklistFingerprints {
        /// Environment variable name holding the raw existing/previous `TUNER_API_TOKEN`.
        #[arg(long, default_value = "CARRACK_TUNER_API_TOKEN")]
        token_env: String,
        /// Emit the raw comma-separated `v2:<64-hex>` list directly (suitable for Worker bindings).
        #[arg(long)]
        raw: bool,
    },
    /// Validate a JSON/JSONC tuning bundle locally against Tier-1 schema and kernel bounds.
    Check {
        /// Path to a JSON or commented JSONC Tier-1 tuning bundle file.
        #[arg(long)]
        file: PathBuf,
    },
    /// Fetch low-token Tier-1 tuning diagnostics (freeze state, active/LKG configs, bounds, B4/B5 rollups).
    Diagnose {
        /// Filter diagnostics to one exact scope formatted as `<scope_kind>:<scope_id>`.
        #[arg(long)]
        scope: Option<String>,
        /// Keyset cursor formatted as `<scope_kind>:<scope_id>` for paginated listing.
        #[arg(long)]
        after_scope: Option<String>,
        /// Maximum number of scope records to return (`1..=128`).
        #[arg(long)]
        limit: Option<u64>,
        /// Control Worker base URL (or `CARRACK_CONTROL_URL`).
        #[arg(long, env = "CARRACK_CONTROL_URL")]
        control_url: String,
        /// Environment variable name holding the scoped bearer token.
        #[arg(long, default_value = "CARRACK_TUNER_API_TOKEN")]
        token_env: String,
    },
    /// Dry-run a JSON/JSONC tuning bundle against Control Worker (zero D1 writes).
    Preview {
        /// Path to a JSON or commented JSONC Tier-1 tuning bundle file.
        #[arg(long)]
        file: PathBuf,
        /// Control Worker base URL (or `CARRACK_CONTROL_URL`).
        #[arg(long, env = "CARRACK_CONTROL_URL")]
        control_url: String,
        /// Environment variable name holding the scoped bearer token.
        #[arg(long, default_value = "CARRACK_TUNER_API_TOKEN")]
        token_env: String,
    },
    /// Atomically apply a JSON/JSONC tuning bundle all-or-nothing after local and server validation.
    Apply {
        /// Path to a JSON or commented JSONC Tier-1 tuning bundle file.
        #[arg(long)]
        file: PathBuf,
        /// Control Worker base URL (or `CARRACK_CONTROL_URL`).
        #[arg(long, env = "CARRACK_CONTROL_URL")]
        control_url: String,
        /// Environment variable name holding the scoped bearer token.
        #[arg(long, default_value = "CARRACK_TUNER_API_TOKEN")]
        token_env: String,
    },
    /// Atomically roll back one Tier-1 scope to its immutable Class A LKG snapshot.
    Rollback {
        /// Scope target formatted as `<scope_kind>:<scope_id>` (e.g. `sink:aliyun-main`).
        #[arg(long)]
        scope: String,
        /// Expected active revision for CAS protection.
        #[arg(long)]
        expected_revision: u64,
        /// Unique idempotency key for this rollback request.
        #[arg(long)]
        apply_request_id: String,
        /// Audit rationale (8..=512 printable ASCII chars).
        #[arg(long)]
        reason: String,
        /// Optional telemetry/evidence reference.
        #[arg(long)]
        evidence_ref: Option<String>,
        /// Control Worker base URL (or `CARRACK_CONTROL_URL`).
        #[arg(long, env = "CARRACK_CONTROL_URL")]
        control_url: String,
        /// Environment variable name holding the scoped bearer token.
        #[arg(long, default_value = "CARRACK_TUNER_API_TOKEN")]
        token_env: String,
    },
    /// Promote a scope's current active configuration into its immutable Class A LKG snapshot.
    PromoteLkg {
        /// Scope target formatted as `<scope_kind>:<scope_id>` (e.g. `sink:aliyun-main`).
        #[arg(long)]
        scope: String,
        /// Expected active revision for CAS protection.
        #[arg(long)]
        expected_revision: u64,
        /// Unique idempotency key for this promotion request.
        #[arg(long)]
        apply_request_id: String,
        /// Audit rationale (8..=512 printable ASCII chars).
        #[arg(long)]
        reason: String,
        /// Optional telemetry/evidence reference.
        #[arg(long)]
        evidence_ref: Option<String>,
        /// Control Worker base URL (or `CARRACK_CONTROL_URL`).
        #[arg(long, env = "CARRACK_CONTROL_URL")]
        control_url: String,
        /// Environment variable name holding the scoped bearer token.
        #[arg(long, default_value = "CARRACK_TUNER_API_TOKEN")]
        token_env: String,
    },
    /// Inspect or change one exact, isolated Wave 2 shadow tuning scope.
    Shadow {
        /// Shadow tuning operation.
        #[arg(value_parser = parse_shadow_action)]
        action: ShadowTuningAction,
        /// Bounded JSON or JSONC request containing the exact shadow scope.
        #[arg(long)]
        file: PathBuf,
        /// Control Worker base URL (or `CARRACK_CONTROL_URL`).
        #[arg(long, env = "CARRACK_CONTROL_URL")]
        control_url: String,
        /// Bearer environment variable name. Freeze and unfreeze require the operator bearer.
        #[arg(long, default_value = "CARRACK_TUNER_API_TOKEN")]
        token_env: String,
    },
}

fn parse_shadow_action(raw: &str) -> Result<ShadowTuningAction, String> {
    match raw {
        "status" => Ok(ShadowTuningAction::Status),
        "preview" => Ok(ShadowTuningAction::Preview),
        "apply" => Ok(ShadowTuningAction::Apply),
        "promote" => Ok(ShadowTuningAction::Promote),
        "rollback" => Ok(ShadowTuningAction::Rollback),
        "freeze" => Ok(ShadowTuningAction::Freeze),
        "unfreeze" => Ok(ShadowTuningAction::Unfreeze),
        _ => Err("expected status, preview, apply, promote, rollback, freeze or unfreeze".into()),
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
struct ExpectedScopeTarget {
    scope_kind: Tier1ScopeKind,
    scope_id: String,
    expected_revision: u64,
}

#[derive(Debug, Clone, Eq, PartialEq)]
enum ExpectedSuccessResponse {
    Diagnose,
    Preview,
    Apply {
        expected_apply_request_id: String,
        expected_scopes: Vec<ExpectedScopeTarget>,
    },
    RollbackOrPromote {
        expected_action: &'static str,
        expected_apply_request_id: String,
        expected_scope: ExpectedScopeTarget,
    },
}

#[derive(Debug, Deserialize)]
struct AppliedScopeReceipt {
    scope_kind: Tier1ScopeKind,
    scope_id: String,
    prev_revision: u64,
    new_revision: u64,
    digest_hex: String,
}

/// Per-operation maximum HTTP response body ceilings for `carrack tune` (R4-M14).
const MAX_DIAGNOSE_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
const MAX_PREVIEW_RESPONSE_BYTES: usize = 512 * 1024;
const MAX_MUTATION_RESPONSE_BYTES: usize = 256 * 1024;
const MAX_ERROR_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Debug, Deserialize)]
struct MutationScopeReceipt {
    scope_kind: Tier1ScopeKind,
    scope_id: String,
    prev_revision: u64,
    new_revision: u64,
    lkg_revision: u64,
    active_digest_hex: String,
    /// Explicitly distinguishes exact LKG restoration (`false`) from clearing all
    /// dataset overrides (`true`) (R4-M15).
    #[serde(default)]
    fallback_to_empty_baseline: Option<bool>,
}

fn valid_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn parse_scope_arg(raw: &str) -> Result<(Tier1ScopeKind, String)> {
    let Some((kind_str, id)) = raw.split_once(':') else {
        bail!("scope argument must be formatted as <scope_kind>:<scope_id>, got [{raw}]");
    };
    let Some(kind) = Tier1ScopeKind::parse(kind_str) else {
        bail!(
            "unsupported scope_kind [{kind_str}]; expected one of dataset, sink, data_plane, executor_profile"
        );
    };
    if !valid_scope_id(id) {
        bail!("invalid scope_id [{id}] in [{raw}]");
    }
    if kind == Tier1ScopeKind::DataPlane && id != "global" {
        bail!("data_plane scope_id must be 'global', got [{id}]");
    }
    Ok((kind, id.to_owned()))
}

fn validate_bearer_verbatim(token: &str, token_env: &str) -> Result<String> {
    if !valid_http_bearer_secret(token) {
        bail!(
            "bearer token in [{token_env}] must be at least 32 visible ASCII bytes (0x21..=0x7e) with no whitespace, CR/LF, or control characters"
        );
    }
    Ok(token.to_owned())
}

fn derive_checked_tuner_fingerprint(raw_token: &str, token_env: &str) -> Result<Value> {
    let fp = tuner_token_fingerprint_hex_checked(raw_token).map_err(|_| {
        anyhow::anyhow!(
            "candidate TUNER_API_TOKEN in [{token_env}] failed strict syntax check (must be >= 32 visible ASCII bytes 0x21..=0x7e with no whitespace, CR/LF, or control chars)"
        )
    })?;
    Ok(json!({
        "fingerprint": fp,
        "format": "v2_normalized_sha256",
    }))
}

fn derive_blocklist_tuner_fingerprints(raw_token: &str, token_env: &str) -> Result<Value> {
    let fps = tuner_token_blocklist_fingerprints_hex(raw_token).map_err(|_| {
        anyhow::anyhow!(
            "TUNER_API_TOKEN in [{token_env}] is empty/whitespace-only; rotate affected privileged credentials directly"
        )
    })?;
    let malformed = !valid_http_bearer_secret(raw_token);
    Ok(json!({
        "fingerprints": fps,
        "comma_separated": fps.join(","),
        "format": "v2_normalized_sha256",
        "malformed_input": malformed,
        "rotate_colliding_privileged_credentials_required": malformed,
    }))
}

fn format_fingerprint_cli_output(out: &Value, raw_field: &str, raw: bool) -> Result<String> {
    if raw {
        out.get(raw_field)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| anyhow::anyhow!("missing expected output field [{raw_field}]"))
    } else {
        Ok(serde_json::to_string_pretty(out)?)
    }
}

fn load_bearer(token_env: &str) -> Result<String> {
    let token = env::var(token_env)
        .with_context(|| format!("missing bearer token environment variable [{token_env}]"))?;
    validate_bearer_verbatim(&token, token_env)
}

fn read_bounded_bundle_file(file: &PathBuf) -> Result<String> {
    let f = fs::File::open(file)
        .with_context(|| format!("failed to open tuning bundle file {}", file.display()))?;
    let cap = MAX_TUNING_BUNDLE_JSONC_BYTES.saturating_add(1);
    let mut buf = Vec::with_capacity(cap.min(4096));
    f.take(cap as u64)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed to read tuning bundle file {}", file.display()))?;
    if buf.len() > MAX_TUNING_BUNDLE_JSONC_BYTES {
        bail!(
            "tuning bundle file {} exceeds maximum size of {} bytes",
            file.display(),
            MAX_TUNING_BUNDLE_JSONC_BYTES
        );
    }
    String::from_utf8(buf)
        .with_context(|| format!("tuning bundle file {} is not valid UTF-8", file.display()))
}

fn read_bounded_transfer_file(file: &PathBuf) -> Result<String> {
    let f = fs::File::open(file)
        .with_context(|| format!("failed to open transfer profile file {}", file.display()))?;
    let cap = MAX_TUNING_SCOPE_JSON_BYTES.saturating_add(1);
    let mut buf = Vec::with_capacity(cap.min(4096));
    f.take(cap as u64)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed to read transfer profile file {}", file.display()))?;
    if buf.len() > MAX_TUNING_SCOPE_JSON_BYTES {
        bail!(
            "transfer profile file {} exceeds maximum size of {} bytes",
            file.display(),
            MAX_TUNING_SCOPE_JSON_BYTES
        );
    }
    String::from_utf8(buf).with_context(|| {
        format!(
            "transfer profile file {} is not valid UTF-8",
            file.display()
        )
    })
}

fn check_transfer_jsonc_file_locally(
    file: &PathBuf,
    profile: Option<&str>,
) -> Result<carrack_backup_contract::ai_tuning::transfer::TransferBundleValidationResult> {
    let raw = read_bounded_transfer_file(file)?;
    let report = validate_transfer_profile_bundle_jsonc(&raw, profile);
    if !report.valid {
        println!("{}", serde_json::to_string_pretty(&report)?);
        bail!(
            "local transfer profile validation failed with {} issue(s)",
            report.issues.len()
        );
    }
    Ok(report)
}

fn check_jsonc_file_locally(file: &PathBuf) -> Result<(String, ParsedTier1Bundle, Value)> {
    let raw = read_bounded_bundle_file(file)?;
    let parsed = match parse_tier1_bundle_jsonc(&raw) {
        Ok(b) => b,
        Err(report) => {
            println!("{}", serde_json::to_string_pretty(&report)?);
            bail!(
                "local JSONC validation failed with {} issue(s)",
                report.issues.len()
            );
        }
    };
    match validate_tier1_bundle(&parsed, &BTreeMap::new(), 0, false, false, false) {
        Ok((mutations, report)) => Ok((
            raw,
            parsed,
            json!({
                "valid": true,
                "local_kernel_check_only": true,
                "scope_count": mutations.len(),
                "report": report,
            }),
        )),
        Err(report) => {
            println!("{}", serde_json::to_string_pretty(&report)?);
            bail!(
                "local Tier-1 kernel validation failed with {} issue(s)",
                report.issues.len()
            );
        }
    }
}

fn validate_control_url(raw_url: &str) -> Result<reqwest::Url> {
    let parsed = reqwest::Url::parse(raw_url)
        .with_context(|| format!("invalid --control-url [{raw_url}]"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("--control-url [{raw_url}] is missing a host"))?;
    let is_loopback = matches!(host, "localhost" | "127.0.0.1" | "::1" | "[::1]");
    match parsed.scheme() {
        "https" => Ok(parsed),
        "http" if is_loopback => Ok(parsed),
        other => bail!(
            "refusing to transmit bearer token over {other}://{host}; use https:// (http:// is allowed only for localhost/127.0.0.1/::1)"
        ),
    }
}

fn build_diagnostics_url(
    control_url: &str,
    scope: Option<&str>,
    after_scope: Option<&str>,
    limit: Option<u64>,
) -> Result<reqwest::Url> {
    if scope.is_some() && after_scope.is_some() {
        bail!("--scope and --after-scope are mutually exclusive");
    }
    if let Some(lim) = limit
        && !(1..=128).contains(&lim)
    {
        bail!("--limit must be between 1 and 128, got {lim}");
    }

    let base = format!(
        "{}/api/v1/tuning/diagnostics",
        control_url.trim_end_matches('/')
    );
    let mut url = validate_control_url(&base)?;
    {
        let mut pairs = url.query_pairs_mut();
        if let Some(s) = scope {
            let (kind, id) = parse_scope_arg(s)?;
            pairs.append_pair("scope_kind", kind.as_str());
            pairs.append_pair("scope_id", &id);
        }
        if let Some(a) = after_scope {
            let (kind, id) = parse_scope_arg(a)?;
            pairs.append_pair("after_scope_kind", kind.as_str());
            pairs.append_pair("after_scope_id", &id);
        }
        if let Some(lim) = limit {
            pairs.append_pair("limit", &lim.to_string());
        }
    }
    if url.query() == Some("") {
        url.set_query(None);
    }
    Ok(url)
}

/// Builds an HTTP client that disables redirects and bypasses ambient proxy
/// environment variables (`HTTP_PROXY`/`ALL_PROXY`) for loopback plaintext
/// `http://` URLs so bearer credentials are never leaked to a proxy (#3).
fn build_http_client(validated_url: &reqwest::Url) -> Result<reqwest::Client> {
    let mut builder = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(30));
    if validated_url.scheme() == "http" {
        builder = builder.no_proxy();
    }
    builder.build().context("failed to build HTTP client")
}

/// Verifies operation-specific JSON success semantics on HTTP 2xx responses so
/// proxy/login interstitials or malformed payloads fail closed (#26).
#[expect(
    clippy::too_many_lines,
    reason = "verifies exact typed JSON receipts for all four tuning HTTP operation families"
)]
fn validate_success_json_response(
    expected: &ExpectedSuccessResponse,
    body_text: &str,
) -> Result<Value> {
    let parsed: Value = serde_json::from_str(body_text).context(
        "control plane returned 2xx with non-JSON response body (possible proxy/login interstitial)",
    )?;
    let Some(obj) = parsed.as_object() else {
        bail!("control plane returned non-object JSON payload");
    };

    match expected {
        ExpectedSuccessResponse::Diagnose => {
            let Some(fs_obj) = obj.get("freeze_state").and_then(Value::as_object) else {
                bail!("diagnostics response missing object field [freeze_state]");
            };
            if fs_obj.get("frozen").and_then(Value::as_bool).is_none()
                || fs_obj.get("freeze_epoch").and_then(Value::as_u64).is_none()
            {
                bail!(
                    "diagnostics [freeze_state] missing boolean [frozen] or integer [freeze_epoch]"
                );
            }
            if obj.get("scopes").and_then(Value::as_array).is_none() {
                bail!("diagnostics response missing array field [scopes]");
            }
        }
        ExpectedSuccessResponse::Preview => {
            if obj.get("valid").and_then(Value::as_bool) != Some(true) {
                bail!("preview response did not confirm valid=true");
            }
            if obj.get("scope_count").and_then(Value::as_u64).is_none() {
                bail!("preview response missing integer field [scope_count]");
            }
        }
        ExpectedSuccessResponse::Apply {
            expected_apply_request_id,
            expected_scopes,
        } => {
            if obj.get("applied").and_then(Value::as_bool) != Some(true) {
                bail!("apply response did not confirm applied=true");
            }
            let got_req_id = obj.get("apply_request_id").and_then(Value::as_str);
            if got_req_id != Some(expected_apply_request_id.as_str()) {
                bail!(
                    "apply response apply_request_id mismatch: expected [{expected_apply_request_id}], got {got_req_id:?}"
                );
            }
            let Some(raw_scopes) = obj.get("scopes") else {
                bail!("apply response missing [scopes] array");
            };
            let receipts: Vec<AppliedScopeReceipt> = serde_json::from_value(raw_scopes.clone())
                .context("apply response [scopes] contains malformed scope receipt")?;
            if receipts.len() != expected_scopes.len() {
                bail!(
                    "apply response [scopes] length {} disagrees with submitted {}",
                    receipts.len(),
                    expected_scopes.len()
                );
            }
            for target in expected_scopes {
                let Some(rec) = receipts
                    .iter()
                    .find(|r| r.scope_kind == target.scope_kind && r.scope_id == target.scope_id)
                else {
                    bail!(
                        "apply response missing receipt for {}:{}",
                        target.scope_kind.as_str(),
                        target.scope_id
                    );
                };
                if rec.prev_revision != target.expected_revision
                    || rec.new_revision != target.expected_revision.saturating_add(1)
                    || !valid_hex_sha256(&rec.digest_hex)
                {
                    bail!(
                        "apply response receipt for {}:{} has invalid revision ({} -> {}) or digest",
                        target.scope_kind.as_str(),
                        target.scope_id,
                        rec.prev_revision,
                        rec.new_revision
                    );
                }
            }
        }
        ExpectedSuccessResponse::RollbackOrPromote {
            expected_action,
            expected_apply_request_id,
            expected_scope,
        } => {
            let got_action = obj.get("action").and_then(Value::as_str);
            if got_action != Some(*expected_action) {
                bail!(
                    "tuning mutation response action mismatch: expected [{expected_action}], got {got_action:?}"
                );
            }
            let got_req_id = obj.get("apply_request_id").and_then(Value::as_str);
            if got_req_id != Some(expected_apply_request_id.as_str()) {
                bail!(
                    "tuning mutation response apply_request_id mismatch: expected [{expected_apply_request_id}], got {got_req_id:?}"
                );
            }
            let Some(raw_scopes) = obj.get("scopes") else {
                bail!("tuning mutation response missing [scopes] array");
            };
            let receipts: Vec<MutationScopeReceipt> = serde_json::from_value(raw_scopes.clone())
                .context("tuning mutation response [scopes] contains malformed scope receipt")?;
            if receipts.len() != 1 {
                bail!(
                    "tuning mutation response expected 1 scope receipt, got {}",
                    receipts.len()
                );
            }
            let rec = &receipts[0];
            let lkg_ok = if *expected_action == "promote_lkg" {
                rec.lkg_revision == rec.new_revision
            } else {
                rec.lkg_revision <= rec.prev_revision
            };
            // R4-M15 + R5-M8 + R6-H2: Require `fallback_to_empty_baseline` on rollback receipts,
            // forbid `true` on executor_profile or promote_lkg, and when `true` require the exact
            // canonical empty digest for that scope kind (`dataset`, `data_plane`, or `sink`).
            let fallback_ok = if *expected_action == "rollback" {
                match rec.fallback_to_empty_baseline {
                    Some(false) => true,
                    Some(true) => {
                        let supports_empty_fallback = matches!(
                            rec.scope_kind,
                            Tier1ScopeKind::Dataset
                                | Tier1ScopeKind::DataPlane
                                | Tier1ScopeKind::Sink
                        );
                        let empty_digest =
                            carrack_backup_contract::ai_tuning::Tier1ScopeConfig::empty_for(
                                rec.scope_kind,
                            )
                            .canonical_json_and_digest()
                            .map(|(_, d)| d)
                            .unwrap_or_default();
                        supports_empty_fallback && rec.active_digest_hex == empty_digest
                    }
                    None => false,
                }
            } else {
                !matches!(rec.fallback_to_empty_baseline, Some(true))
            };
            if rec.scope_kind != expected_scope.scope_kind
                || rec.scope_id != expected_scope.scope_id
                || rec.prev_revision != expected_scope.expected_revision
                || rec.new_revision != expected_scope.expected_revision.saturating_add(1)
                || !lkg_ok
                || !fallback_ok
                || !valid_hex_sha256(&rec.active_digest_hex)
            {
                bail!(
                    "tuning mutation response receipt failed target/revision/lkg/fallback/digest verification for {}:{}",
                    expected_scope.scope_kind.as_str(),
                    expected_scope.scope_id
                );
            }
        }
    }

    Ok(parsed)
}

const fn max_success_response_bytes(expected: &ExpectedSuccessResponse) -> usize {
    match expected {
        ExpectedSuccessResponse::Diagnose => MAX_DIAGNOSE_RESPONSE_BYTES,
        ExpectedSuccessResponse::Preview => MAX_PREVIEW_RESPONSE_BYTES,
        ExpectedSuccessResponse::Apply { .. }
        | ExpectedSuccessResponse::RollbackOrPromote { .. } => MAX_MUTATION_RESPONSE_BYTES,
    }
}

/// Streams an HTTP response body into UTF-8 text while enforcing a hard byte ceiling (R4-M14).
async fn read_bounded_http_response(
    mut resp: reqwest::Response,
    max_bytes: usize,
    url_display: &str,
) -> Result<String> {
    if let Some(len) = resp.content_length()
        && len > max_bytes as u64
    {
        bail!(
            "HTTP response from {url_display} advertised {len} bytes exceeding maximum allowed {max_bytes} bytes"
        );
    }
    let mut buf = Vec::with_capacity(max_bytes.min(8 * 1024));
    while let Some(chunk) = resp
        .chunk()
        .await
        .with_context(|| format!("failed reading HTTP response body from {url_display}"))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            bail!(
                "HTTP response body from {url_display} exceeded maximum allowed {max_bytes} bytes"
            );
        }
        buf.extend_from_slice(&chunk);
    }
    String::from_utf8(buf)
        .with_context(|| format!("HTTP response body from {url_display} was not valid UTF-8"))
}

async fn run_http_request(
    method: reqwest::Method,
    validated_url: reqwest::Url,
    bearer: &str,
    body: Option<String>,
    expected_response: &ExpectedSuccessResponse,
) -> Result<()> {
    let text = tuning_http_request(
        method,
        validated_url,
        bearer,
        body,
        max_success_response_bytes(expected_response),
    )
    .await?;
    let parsed = validate_success_json_response(expected_response, &text)?;
    println!("{}", serde_json::to_string_pretty(&parsed)?);
    Ok(())
}

async fn tuning_http_request(
    method: reqwest::Method,
    validated_url: reqwest::Url,
    bearer: &str,
    body: Option<String>,
    max_success_bytes: usize,
) -> Result<String> {
    let url_display = validated_url.as_str().to_owned();
    let client = build_http_client(&validated_url)?;
    let mut req = client
        .request(method, validated_url)
        .header("authorization", format!("Bearer {bearer}"));
    if let Some(payload) = body {
        req = req.header("content-type", "application/json").body(payload);
    }
    let resp = req
        .send()
        .await
        .with_context(|| format!("request failed: {url_display}"))?;
    let status = resp.status();
    let byte_ceiling = if status.is_success() {
        max_success_bytes
    } else {
        MAX_ERROR_RESPONSE_BYTES
    };
    let text = read_bounded_http_response(resp, byte_ceiling, &url_display).await?;
    if !status.is_success() {
        if let Ok(parsed) = serde_json::from_str::<Value>(&text) {
            println!("{}", serde_json::to_string_pretty(&parsed)?);
        } else if !text.is_empty() {
            println!("{text}");
        }
        bail!("control plane returned HTTP {}", status.as_u16());
    }
    Ok(text)
}

enum ShadowRequest {
    Status(ShadowTuningTarget),
    Change(ShadowTuningChange),
    Freeze(ShadowTuningFreezeChange),
}

fn parse_shadow_request(action: ShadowTuningAction, raw: &str) -> Result<ShadowRequest> {
    let value = parse_strict_jsonc_value(raw, MAX_SHADOW_TUNING_BYTES)
        .map_err(|_| anyhow::anyhow!("invalid strict JSONC shadow tuning request"))?;
    match action {
        ShadowTuningAction::Status => serde_json::from_value::<ShadowTuningTarget>(value)
            .ok()
            .filter(ShadowTuningTarget::valid)
            .map(ShadowRequest::Status),
        ShadowTuningAction::Freeze | ShadowTuningAction::Unfreeze => {
            serde_json::from_value::<ShadowTuningFreezeChange>(value)
                .ok()
                .filter(ShadowTuningFreezeChange::valid)
                .map(ShadowRequest::Freeze)
        }
        _ => serde_json::from_value::<ShadowTuningChange>(value)
            .ok()
            .filter(|req| req.valid(action))
            .map(ShadowRequest::Change),
    }
    .context("invalid shadow scope, revision or action request")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ShadowFreezeReceipt {
    target: ShadowTuningTarget,
    freeze_epoch: u64,
    frozen: bool,
}

impl ShadowRequest {
    fn validate_response(&self, action: ShadowTuningAction, text: &str) -> Result<Value> {
        let parsed = parse_strict_jsonc_value(text, 4 * MAX_SHADOW_TUNING_BYTES)
            .map_err(|_| anyhow::anyhow!("invalid shadow tuning response"))?;
        let matches = match self {
            Self::Status(target) => serde_json::from_value::<ShadowTuningStatus>(parsed.clone())
                .is_ok_and(|status| status.binds(target)),
            Self::Change(request) if action == ShadowTuningAction::Preview => {
                serde_json::from_value::<ShadowTuningPreview>(parsed.clone()).is_ok_and(|preview| {
                    preview.receipt.binds(action, request)
                        && preview.candidate.kind() == request.target.scope_kind
                        && preview
                            .candidate
                            .canonical_json_and_digest()
                            .is_ok_and(|(_, digest)| digest == preview.receipt.active_digest_hex)
                })
            }
            Self::Change(request) => serde_json::from_value::<ShadowTuningReceipt>(parsed.clone())
                .is_ok_and(|receipt| receipt.binds(action, request)),
            Self::Freeze(request) => serde_json::from_value::<ShadowFreezeReceipt>(parsed.clone())
                .is_ok_and(|receipt| {
                    receipt.target == request.target
                        && receipt.freeze_epoch == request.expected_freeze_epoch + 1
                        && receipt.frozen == (action == ShadowTuningAction::Freeze)
                }),
        };
        ensure!(
            matches,
            "shadow tuning response differs from the exact requested scope or CAS"
        );
        Ok(parsed)
    }
}

fn shadow_control_url(control_url: &str, action: ShadowTuningAction) -> Result<reqwest::Url> {
    let origin = reqwest::Url::parse(control_url)
        .map_err(|_| anyhow::anyhow!("invalid shadow Control origin URL"))?;
    ensure!(
        origin.username().is_empty()
            && origin.password().is_none()
            && origin.query().is_none()
            && origin.fragment().is_none()
            && origin.path() == "/",
        "shadow tuning requires a Control origin URL"
    );
    let mut url = validate_control_url(origin.as_str())?;
    url.set_path(action.path());
    Ok(url)
}

async fn run_shadow_request(
    action: ShadowTuningAction,
    file: &PathBuf,
    control_url: &str,
    token_env: &str,
) -> Result<()> {
    let raw = read_bounded_transfer_file(file)?;
    let request = parse_shadow_request(action, &raw)?;
    let url = shadow_control_url(control_url, action)?;
    let bearer = load_bearer(token_env)?;
    let text = tuning_http_request(
        reqwest::Method::POST,
        url,
        &bearer,
        Some(raw),
        4 * MAX_SHADOW_TUNING_BYTES,
    )
    .await?;
    let response = request.validate_response(action, &text)?;
    println!("{}", serde_json::to_string_pretty(&response)?);
    Ok(())
}

/// Executes a `carrack tune ...` subcommand.
///
/// # Errors
///
/// Returns an error if validation fails, the bearer token is missing, or Control
/// Worker rejects the request.
#[expect(
    clippy::too_many_lines,
    reason = "dispatches all seven carrack tune CLI subcommands"
)]
pub async fn run(command: TuneCommand) -> Result<()> {
    match command {
        TuneCommand::Shadow {
            action,
            file,
            control_url,
            token_env,
        } => run_shadow_request(action, &file, &control_url, &token_env).await,
        TuneCommand::Bounds => {
            println!(
                "{}",
                serde_json::to_string_pretty(&tier1_kernel_bounds_descriptor())?
            );
            Ok(())
        }
        TuneCommand::TransferBounds { case_class } => {
            let filter = match case_class {
                Some(raw) => Some(TransferCaseClass::parse(&raw).ok_or_else(|| {
                    anyhow::anyhow!(
                        "unsupported transfer case_class [{raw}]; expected one of {:?}",
                        TransferCaseClass::ALL
                            .iter()
                            .map(|c| c.as_str())
                            .collect::<Vec<_>>()
                    )
                })?),
                None => None,
            };
            println!(
                "{}",
                serde_json::to_string_pretty(&transfer_bounds_descriptor(filter))?
            );
            Ok(())
        }
        TuneCommand::CheckTransfer { file, profile } => {
            let report = check_transfer_jsonc_file_locally(&file, profile.as_deref())?;
            println!("{}", serde_json::to_string_pretty(&report)?);
            Ok(())
        }
        TuneCommand::Fingerprint { token_env, raw } => {
            let secret = env::var(&token_env).with_context(|| {
                format!("missing candidate tuner token environment variable [{token_env}]")
            })?;
            let out = derive_checked_tuner_fingerprint(&secret, &token_env)?;
            println!(
                "{}",
                format_fingerprint_cli_output(&out, "fingerprint", raw)?
            );
            Ok(())
        }
        TuneCommand::BlocklistFingerprints { token_env, raw } => {
            let secret = env::var(&token_env).with_context(|| {
                format!("missing tuner token environment variable [{token_env}]")
            })?;
            let out = derive_blocklist_tuner_fingerprints(&secret, &token_env)?;
            println!(
                "{}",
                format_fingerprint_cli_output(&out, "comma_separated", raw)?
            );
            Ok(())
        }
        TuneCommand::Check { file } => {
            let (_raw, _parsed, summary) = check_jsonc_file_locally(&file)?;
            println!("{}", serde_json::to_string_pretty(&summary)?);
            Ok(())
        }
        TuneCommand::Diagnose {
            scope,
            after_scope,
            limit,
            control_url,
            token_env,
        } => {
            let bearer = load_bearer(&token_env)?;
            let url = build_diagnostics_url(
                &control_url,
                scope.as_deref(),
                after_scope.as_deref(),
                limit,
            )?;
            run_http_request(
                reqwest::Method::GET,
                url,
                &bearer,
                None,
                &ExpectedSuccessResponse::Diagnose,
            )
            .await
        }
        TuneCommand::Preview {
            file,
            control_url,
            token_env,
        } => {
            let (raw, _parsed, _local) = check_jsonc_file_locally(&file)?;
            let bearer = load_bearer(&token_env)?;
            let url = validate_control_url(&format!(
                "{}/api/v1/tuning:preview",
                control_url.trim_end_matches('/')
            ))?;
            run_http_request(
                reqwest::Method::POST,
                url,
                &bearer,
                Some(raw),
                &ExpectedSuccessResponse::Preview,
            )
            .await
        }
        TuneCommand::Apply {
            file,
            control_url,
            token_env,
        } => {
            let (raw, parsed, _local) = check_jsonc_file_locally(&file)?;
            let bearer = load_bearer(&token_env)?;
            let url = validate_control_url(&format!(
                "{}/api/v1/tuning:apply",
                control_url.trim_end_matches('/')
            ))?;
            run_http_request(
                reqwest::Method::POST,
                url,
                &bearer,
                Some(raw),
                &ExpectedSuccessResponse::Apply {
                    expected_apply_request_id: parsed.apply_request_id,
                    expected_scopes: parsed
                        .scopes
                        .iter()
                        .map(|s| ExpectedScopeTarget {
                            scope_kind: s.scope_kind,
                            scope_id: s.scope_id.clone(),
                            expected_revision: s.expected_revision,
                        })
                        .collect(),
                },
            )
            .await
        }
        TuneCommand::Rollback {
            scope,
            expected_revision,
            apply_request_id,
            reason,
            evidence_ref,
            control_url,
            token_env,
        } => {
            let (kind, id) = parse_scope_arg(&scope)?;
            let bearer = load_bearer(&token_env)?;
            let body = serde_json::to_string(&json!({
                "apply_request_id": apply_request_id,
                "reason": reason,
                "evidence_ref": evidence_ref,
                "scopes": [{
                    "scope_kind": kind.as_str(),
                    "scope_id": id,
                    "expected_revision": expected_revision,
                }]
            }))?;
            let url = validate_control_url(&format!(
                "{}/api/v1/tuning:rollback",
                control_url.trim_end_matches('/')
            ))?;
            run_http_request(
                reqwest::Method::POST,
                url,
                &bearer,
                Some(body),
                &ExpectedSuccessResponse::RollbackOrPromote {
                    expected_action: "rollback",
                    expected_apply_request_id: apply_request_id,
                    expected_scope: ExpectedScopeTarget {
                        scope_kind: kind,
                        scope_id: id,
                        expected_revision,
                    },
                },
            )
            .await
        }
        TuneCommand::PromoteLkg {
            scope,
            expected_revision,
            apply_request_id,
            reason,
            evidence_ref,
            control_url,
            token_env,
        } => {
            let (kind, id) = parse_scope_arg(&scope)?;
            let bearer = load_bearer(&token_env)?;
            let body = serde_json::to_string(&json!({
                "apply_request_id": apply_request_id,
                "reason": reason,
                "evidence_ref": evidence_ref,
                "scopes": [{
                    "scope_kind": kind.as_str(),
                    "scope_id": id,
                    "expected_revision": expected_revision,
                }]
            }))?;
            let url = validate_control_url(&format!(
                "{}/api/v1/tuning:promote-lkg",
                control_url.trim_end_matches('/')
            ))?;
            run_http_request(
                reqwest::Method::POST,
                url,
                &bearer,
                Some(body),
                &ExpectedSuccessResponse::RollbackOrPromote {
                    expected_action: "promote_lkg",
                    expected_apply_request_id: apply_request_id,
                    expected_scope: ExpectedScopeTarget {
                        scope_kind: kind,
                        scope_id: id,
                        expected_revision,
                    },
                },
            )
            .await
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_request_and_response_bind_exact_scope_and_cas() {
        let target = json!({
            "scope_kind":"dedicated_sink", "scope_id":"shadow-drive", "enrollment_id":"enrollment",
            "activation_seq":1, "allowed_envelope_digest_hex":"a".repeat(64),
        });
        let payload = json!({
            "target":target,"operation_id":"rollback-1","expected_revision":14,
            "expected_freeze_epoch":9,"reason":"Restore known-good retry timing"
        });
        let rollback = ShadowTuningAction::Rollback;
        let request = parse_shadow_request(rollback, &payload.to_string()).unwrap();
        let mut receipt = json!({
            "target":target,"operation_id":"rollback-1","action":"rollback",
            "previous_revision":14,"config_revision":15,"freeze_epoch":9,
            "active_digest_hex":"b".repeat(64),"rollup_id":null,"rollup_sha256_hex":null,
        });
        assert!(
            request
                .validate_response(rollback, &receipt.to_string())
                .is_ok()
        );
        receipt["target"]["activation_seq"] = json!(2);
        assert!(
            request
                .validate_response(rollback, &receipt.to_string())
                .is_err()
        );
        let mut overridden = payload;
        overridden["useful_verified_encoded_bytes"] = json!(1);
        assert!(parse_shadow_request(rollback, &overridden.to_string()).is_err());
        assert!(parse_shadow_request(ShadowTuningAction::Status, &target.to_string()).is_ok());
        assert!(
            shadow_control_url("https://control.example.invalid/?query=value", rollback).is_err()
        );
        assert_eq!(
            shadow_control_url("https://control.example.invalid", rollback)
                .unwrap()
                .path(),
            rollback.path()
        );
    }

    #[test]
    fn offline_check_accepts_valid_jsonc_and_rejects_hard_sealed_bundle() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ok_path = dir.path().join("ok.jsonc");
        fs::write(
            &ok_path,
            r#"{
                // Increase Aliyun part size cleanly
                "schema": "carrack-tier1-tuning-apply/v1",
                "apply_request_id": "cli-ok-1",
                "reason": "Raise Aliyun part size from 16 MiB to 32 MiB",
                "scopes": [
                    {
                        "scope_kind": "sink",
                        "scope_id": "aliyun-main",
                        "expected_revision": 0,
                        "patch": { "aliyun_part_bytes": 33554432 }
                    }
                ]
            }"#,
        )
        .expect("write ok");
        let (_raw, parsed, summary) = check_jsonc_file_locally(&ok_path).expect("valid");
        assert_eq!(parsed.apply_request_id, "cli-ok-1");
        assert_eq!(summary["valid"], serde_json::json!(true));

        let bad_path = dir.path().join("bad.jsonc");
        fs::write(
            &bad_path,
            r#"{
                "schema": "carrack-tier1-tuning-apply/v1",
                "apply_request_id": "cli-bad-1",
                "reason": "Attempt to lower warm_cache_ttl_ms",
                "scopes": [
                    {
                        "scope_kind": "dataset",
                        "scope_id": "hl-main",
                        "expected_revision": 0,
                        "patch": { "warm_cache_ttl_ms": 0 }
                    }
                ]
            }"#,
        )
        .expect("write bad");
        assert!(check_jsonc_file_locally(&bad_path).is_err());
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "comprehensive unit assertions covering URL safety, diagnostics query params, and typed response checks"
    )]
    fn validates_urls_diagnostics_filters_and_operation_specific_responses() {
        assert!(
            validate_control_url("https://control.example.com/api/v1/tuning/diagnostics").is_ok()
        );
        assert!(validate_control_url("http://127.0.0.1:8787/api/v1/tuning/diagnostics").is_ok());
        assert!(validate_control_url("http://localhost:8787/api/v1/tuning/diagnostics").is_ok());
        assert!(
            validate_control_url("http://control.example.com/api/v1/tuning/diagnostics").is_err()
        );

        // #3: loopback HTTP client builds cleanly with `.no_proxy()`.
        let local_url = validate_control_url("http://127.0.0.1:8787/api/v1/tuning/diagnostics")
            .expect("loopback ok");
        assert!(build_http_client(&local_url).is_ok());

        // #27: diagnostics query params encode scope, cursor, and limit cleanly.
        let exact_url = build_diagnostics_url(
            "https://control.example.com/",
            Some("sink:aliyun-main"),
            None,
            None,
        )
        .expect("exact scope url");
        assert_eq!(
            exact_url.as_str(),
            "https://control.example.com/api/v1/tuning/diagnostics?scope_kind=sink&scope_id=aliyun-main"
        );
        let page_url = build_diagnostics_url(
            "https://control.example.com",
            None,
            Some("dataset:hl-main"),
            Some(25),
        )
        .expect("paged url");
        assert_eq!(
            page_url.as_str(),
            "https://control.example.com/api/v1/tuning/diagnostics?after_scope_kind=dataset&after_scope_id=hl-main&limit=25"
        );
        assert!(
            build_diagnostics_url(
                "https://control.example.com",
                Some("sink:a"),
                Some("sink:b"),
                None
            )
            .is_err()
        );
        assert!(build_diagnostics_url("https://control.example.com", None, None, Some(0)).is_err());
        assert!(
            build_diagnostics_url("https://control.example.com", None, None, Some(129)).is_err()
        );

        // #26: operation-specific typed response assertions fail closed on false booleans or mismatched IDs/actions.
        assert!(
            validate_success_json_response(
                &ExpectedSuccessResponse::Diagnose,
                r#"{"freeze_state":{"frozen":false,"freeze_epoch":0},"scopes":[]}"#
            )
            .is_ok()
        );
        assert!(
            validate_success_json_response(
                &ExpectedSuccessResponse::Diagnose,
                r#"{"freeze_state":"bad"}"#
            )
            .is_err()
        );
        assert!(
            validate_success_json_response(
                &ExpectedSuccessResponse::Preview,
                r#"{"valid":true,"scope_count":1}"#
            )
            .is_ok()
        );
        assert!(
            validate_success_json_response(
                &ExpectedSuccessResponse::Preview,
                r#"{"valid":false,"scope_count":1}"#
            )
            .is_err()
        );
        let dig = "a".repeat(64);
        let apply_exp = ExpectedSuccessResponse::Apply {
            expected_apply_request_id: "req-1".to_owned(),
            expected_scopes: vec![ExpectedScopeTarget {
                scope_kind: Tier1ScopeKind::Sink,
                scope_id: "a".to_owned(),
                expected_revision: 0,
            }],
        };
        assert!(
            validate_success_json_response(
                &apply_exp,
                &format!(r#"{{"applied":true,"apply_request_id":"req-1","scopes":[{{"scope_kind":"sink","scope_id":"a","prev_revision":0,"new_revision":1,"digest_hex":"{dig}"}}]}}"#)
            )
            .is_ok()
        );
        // R3-M12: `[null]` or missing revision/digest MUST be rejected!
        assert!(
            validate_success_json_response(
                &apply_exp,
                r#"{"applied":true,"apply_request_id":"req-1","scopes":[null]}"#
            )
            .is_err()
        );
        assert!(
            validate_success_json_response(
                &apply_exp,
                r#"{"applied":true,"apply_request_id":"req-1","scopes":[{"scope_kind":"sink","scope_id":"a"}]}"#
            )
            .is_err()
        );

        let rb_exp = ExpectedSuccessResponse::RollbackOrPromote {
            expected_action: "rollback",
            expected_apply_request_id: "rb-1".to_owned(),
            expected_scope: ExpectedScopeTarget {
                scope_kind: Tier1ScopeKind::Sink,
                scope_id: "aliyun-main".to_owned(),
                expected_revision: 1,
            },
        };
        assert!(
            validate_success_json_response(
                &rb_exp,
                &format!(r#"{{"action":"rollback","apply_request_id":"rb-1","scopes":[{{"scope_kind":"sink","scope_id":"aliyun-main","prev_revision":1,"new_revision":2,"lkg_revision":0,"active_digest_hex":"{dig}","fallback_to_empty_baseline":false}}]}}"#)
            )
            .is_ok()
        );
        // R4-M15 + R6-H2: Omitting `fallback_to_empty_baseline` on rollback fails closed,
        // non-empty digest on sink/data_plane fallback fails closed, exact empty sink/data_plane
        // downgrade rollback succeeds, and executor_profile empty fallback fails closed!
        assert!(
            validate_success_json_response(
                &rb_exp,
                &format!(r#"{{"action":"rollback","apply_request_id":"rb-1","scopes":[{{"scope_kind":"sink","scope_id":"aliyun-main","prev_revision":1,"new_revision":2,"lkg_revision":0,"active_digest_hex":"{dig}"}}]}}"#)
            )
            .is_err()
        );
        assert!(
            validate_success_json_response(
                &rb_exp,
                &format!(r#"{{"action":"rollback","apply_request_id":"rb-1","scopes":[{{"scope_kind":"sink","scope_id":"aliyun-main","prev_revision":1,"new_revision":2,"lkg_revision":0,"active_digest_hex":"{dig}","fallback_to_empty_baseline":true}}]}}"#)
            )
            .is_err()
        );
        let (_, empty_sink_digest) =
            carrack_backup_contract::ai_tuning::Tier1ScopeConfig::empty_for(Tier1ScopeKind::Sink)
                .canonical_json_and_digest()
                .expect("empty sink digest");
        assert!(
            validate_success_json_response(
                &rb_exp,
                &format!(r#"{{"action":"rollback","apply_request_id":"rb-1","scopes":[{{"scope_kind":"sink","scope_id":"aliyun-main","prev_revision":1,"new_revision":2,"lkg_revision":1,"active_digest_hex":"{empty_sink_digest}","fallback_to_empty_baseline":true}}]}}"#)
            )
            .is_ok()
        );
        let data_plane_rb_exp = ExpectedSuccessResponse::RollbackOrPromote {
            expected_action: "rollback",
            expected_apply_request_id: "rb-dp-1".to_owned(),
            expected_scope: ExpectedScopeTarget {
                scope_kind: Tier1ScopeKind::DataPlane,
                scope_id: "global".to_owned(),
                expected_revision: 1,
            },
        };
        let (_, empty_data_plane_digest) =
            carrack_backup_contract::ai_tuning::Tier1ScopeConfig::empty_for(
                Tier1ScopeKind::DataPlane,
            )
            .canonical_json_and_digest()
            .expect("empty data_plane digest");
        assert!(
            validate_success_json_response(
                &data_plane_rb_exp,
                &format!(r#"{{"action":"rollback","apply_request_id":"rb-dp-1","scopes":[{{"scope_kind":"data_plane","scope_id":"global","prev_revision":1,"new_revision":2,"lkg_revision":1,"active_digest_hex":"{empty_data_plane_digest}","fallback_to_empty_baseline":true}}]}}"#)
            )
            .is_ok()
        );
        let exec_rb_exp = ExpectedSuccessResponse::RollbackOrPromote {
            expected_action: "rollback",
            expected_apply_request_id: "rb-exec-1".to_owned(),
            expected_scope: ExpectedScopeTarget {
                scope_kind: Tier1ScopeKind::ExecutorProfile,
                scope_id: "hawk".to_owned(),
                expected_revision: 1,
            },
        };
        let (_, empty_exec_digest) =
            carrack_backup_contract::ai_tuning::Tier1ScopeConfig::empty_for(
                Tier1ScopeKind::ExecutorProfile,
            )
            .canonical_json_and_digest()
            .expect("empty executor digest");
        assert!(
            validate_success_json_response(
                &exec_rb_exp,
                &format!(r#"{{"action":"rollback","apply_request_id":"rb-exec-1","scopes":[{{"scope_kind":"executor_profile","scope_id":"hawk","prev_revision":1,"new_revision":2,"lkg_revision":1,"active_digest_hex":"{empty_exec_digest}","fallback_to_empty_baseline":true}}]}}"#)
            )
            .is_err()
        );
        let ds_rb_exp = ExpectedSuccessResponse::RollbackOrPromote {
            expected_action: "rollback",
            expected_apply_request_id: "rb-ds-1".to_owned(),
            expected_scope: ExpectedScopeTarget {
                scope_kind: Tier1ScopeKind::Dataset,
                scope_id: "hl-main".to_owned(),
                expected_revision: 2,
            },
        };
        let (_, empty_ds_digest) = carrack_backup_contract::ai_tuning::Tier1ScopeConfig::empty_for(
            Tier1ScopeKind::Dataset,
        )
        .canonical_json_and_digest()
        .expect("empty dataset digest");
        assert!(
            validate_success_json_response(
                &ds_rb_exp,
                &format!(r#"{{"action":"rollback","apply_request_id":"rb-ds-1","scopes":[{{"scope_kind":"dataset","scope_id":"hl-main","prev_revision":2,"new_revision":3,"lkg_revision":1,"active_digest_hex":"{empty_ds_digest}","fallback_to_empty_baseline":true}}]}}"#)
            )
            .is_ok()
        );
        // R5-M8: Contradictory empty-fallback receipt with non-empty digest MUST fail closed!
        assert!(
            validate_success_json_response(
                &ds_rb_exp,
                &format!(r#"{{"action":"rollback","apply_request_id":"rb-ds-1","scopes":[{{"scope_kind":"dataset","scope_id":"hl-main","prev_revision":2,"new_revision":3,"lkg_revision":1,"active_digest_hex":"{dig}","fallback_to_empty_baseline":true}}]}}"#)
            )
            .is_err()
        );
        assert!(
            validate_success_json_response(
                &rb_exp,
                r#"{"action":"rollback","apply_request_id":"rb-1","scopes":[{"scope_kind":"sink","scope_id":"aliyun-main"}]}"#
            )
            .is_err()
        );
        assert!(validate_success_json_response(&apply_exp, "<html>Login</html>").is_err());

        // R4-M14: Verify per-operation HTTP response byte ceilings are strictly bounded.
        assert_eq!(
            max_success_response_bytes(&ExpectedSuccessResponse::Diagnose),
            MAX_DIAGNOSE_RESPONSE_BYTES
        );
        assert_eq!(
            max_success_response_bytes(&ExpectedSuccessResponse::Preview),
            MAX_PREVIEW_RESPONSE_BYTES
        );
        assert_eq!(
            max_success_response_bytes(&rb_exp),
            MAX_MUTATION_RESPONSE_BYTES
        );

        // R3-L4: Bounded file reader rejects oversized bundles before decoding.
        let dir = tempfile::tempdir().expect("tempdir");
        let big = dir.path().join("oversized.jsonc");
        fs::write(&big, vec![b' '; MAX_TUNING_BUNDLE_JSONC_BYTES + 16]).expect("write big");
        assert!(read_bounded_bundle_file(&big).is_err());

        // R8-H1: CLI bearer loader rejects trailing newlines, whitespace, control bytes, and short secrets verbatim.
        let valid_tok = "tuner-cli-token-0123456789abcdef01234567";
        assert_eq!(
            validate_bearer_verbatim(valid_tok, "CARRACK_TUNER_TOKEN").expect("valid"),
            valid_tok
        );
        assert!(
            validate_bearer_verbatim(&format!("{valid_tok}\n"), "CARRACK_TUNER_TOKEN").is_err()
        );
        assert!(
            validate_bearer_verbatim(&format!("{valid_tok}\r"), "CARRACK_TUNER_TOKEN").is_err()
        );
        assert!(validate_bearer_verbatim(&format!(" {valid_tok}"), "CARRACK_TUNER_TOKEN").is_err());
        assert!(
            validate_bearer_verbatim(
                "tuner cli token 0123456789abcdef01234567",
                "CARRACK_TUNER_TOKEN"
            )
            .is_err()
        );
        assert!(validate_bearer_verbatim("too-short-token", "CARRACK_TUNER_TOKEN").is_err());

        // R10-H3: Provisioning fingerprint command rejects malformed candidates before
        // distribution, while blocklist regeneration normalizes exposed malformed tokens
        // to the same v2:<64-hex> fingerprint as the embedded privileged bearer!
        let checked = derive_checked_tuner_fingerprint(valid_tok, "CARRACK_TUNER_TOKEN")
            .expect("valid candidate fingerprint");
        let fp = checked["fingerprint"].as_str().expect("fp str");
        assert!(fp.starts_with("v2:") && fp.len() == 67);
        assert!(
            derive_checked_tuner_fingerprint(&format!("{valid_tok}\n"), "CARRACK_TUNER_TOKEN")
                .is_err()
        );
        let blocklist =
            derive_blocklist_tuner_fingerprints(&format!("{valid_tok}\n"), "CARRACK_TUNER_TOKEN")
                .expect("regenerated blocklist");
        assert_eq!(blocklist["comma_separated"].as_str(), Some(fp));
        assert_eq!(blocklist["malformed_input"].as_bool(), Some(true));
        assert_eq!(
            blocklist["rotate_colliding_privileged_credentials_required"].as_bool(),
            Some(true)
        );
        // R11-L1: `--raw` emits exact binding string (never JSON wrapper) for Worker staging.
        assert_eq!(
            format_fingerprint_cli_output(&checked, "fingerprint", true).expect("raw fp"),
            fp
        );
        assert_eq!(
            format_fingerprint_cli_output(&blocklist, "comma_separated", true)
                .expect("raw blocklist"),
            fp
        );
        assert!(
            format_fingerprint_cli_output(&checked, "fingerprint", false)
                .expect("json fp")
                .starts_with('{')
        );
        assert!(derive_blocklist_tuner_fingerprints("  \r\n ", "CARRACK_TUNER_TOKEN").is_err());
    }
}
