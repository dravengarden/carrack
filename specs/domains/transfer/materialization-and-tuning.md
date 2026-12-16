---
description: Read before changing Hawk materialization, route enforcement, exact tree verification or transfer tuning.
---

# Hawk materialization and transfer tuning

### req-d42001: Direct Hawk payload route

Hawk R2 payloads must use the native direct route, never HTTP/SOCKS proxy,
VPN/tunnel, relay or Worker/DO forwarding. Route loss must block work, not
trigger indirect fallback. Separate control traffic from object bodies.

The Rust raw materializer disables ambient proxy discovery when its proxy
option is absent, and rejects the retired Kyle endpoint mode. The Go
direct object-store client also rejects redirects and non-inspectable
transports (see [raw transfer](raw-transfer.md)).

**Known enforcement gap (SUSPECTED_BUG):** the Rust raw materializer still
accepts an explicit loopback proxy; its shared HTTP builder and segment
materializer do not explicitly reject redirects. Do not treat these
exceptions as allowed production routes. See the call-path audit below.

- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::removed_kyle_endpoint_fails_closed`
- Verified-by: `test:go/carrack-transfer/objectstore/s3/client_test.go::TestDirectR2ClientDisablesAmbientProxyAndValidatesRange`

## Route audit (implementation evidence, not permission)

All checked-in callers of the R2 materializer run path converge on
`crates/carrack-transfer/src/bin/carrack-r2-materialize.rs::run_materialize`
and `materialize.rs::run` → `build_client`. The latter takes the
explicit proxy branch at lines 4185–4186 or the no-proxy branch at 4190.

| Hawk entry | Boundary at the shared client |
| --- | --- |
| Nix Hawk materializer → agent direct-mirror claim | **Reachable explicit proxy.** The optional service setting is passed through the agent and CLI into materializer config. Default is absent; no automatic fallback is implemented. |
| Legacy Hawk queue (Nix service or ops wrapper) | Both pre-materialization and final run construct fixed arguments without proxy; service/wrapper remove ambient proxy variables. |
| Segment upload-set claim | Separate segment materializer, not the shared builder; its client does not explicitly disable ambient proxies or redirects. |
| Operator CLI invocation | Shared builder is reachable with an explicit proxy; config validation does not forbid it in direct mode. |

Evidence: `nix/modules/hawk-materializer.nix` optional setting and
service arguments; `apps/carrack-agent/src/main.rs` claim dispatch,
`execute_direct_mirror_materializer`;
`hawk_queue.rs::run_phase_materializer` and `run_materializer`;
`nix/modules/hawk-materialization-queue.nix` and
`ops/control-hawk-materialization-queue`. The direct-mirror agent
also builds a default Reqwest client for the R2 ledger HEAD/GET before
invoking the raw materializer. Neither that client nor the segment
client establishes the ambient-proxy/redirect invariant in code.

The existing `validates_pool_and_loopback_proxy` test rejects a non-loopback
proxy. This establishes configuration reachability without establishing
whether deployed traffic uses a proxy.

### req-d42002: Manifest maps remote identity injectively

Load only safe relative keys and local paths; reject duplicates and
path collisions. Strip an explicit source prefix when preparing the
local manifest; preserve prior records and optional provenance across
cumulative extension. The object-set root continues to identify remote
destination keys, sizes and body digests even with dataset-scoped local paths.

- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::manifest_rejects_duplicate_and_unsafe_keys`
- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::prepare_combines_ledgers_with_injective_local_paths`
- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::extend_manifest_preserves_previous_optional_provenance`
- Verified-by: `test:crates/carrack-transfer/src/hawk_queue.rs::queue_summary_root_uses_remote_destination_identity`

### req-d42003: Incremental queue is append-only and mount-bound

The legacy Hawk queue pins an absolute destination and expected mountpoint,
filesystem and dataset source; verify mount identity before creating state.
Consume contiguous finite windows in order and stop at the first absent
completion receipt. Reject removals and replacements before network I/O.

- Verified-by: `test:crates/carrack-transfer/src/hawk_queue.rs::destination_mount_identity_fails_closed_on_dataset_drift`
- Verified-by: `test:crates/carrack-transfer/src/hawk_queue.rs::queue_requires_contiguous_finite_windows`
- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::run_rejects_non_append_transition_before_network_io`

### req-d42004: Exact tree is the final local proof

Exact verification rejects symlinks, missing/extra files and incorrect
member sizes or SHA-256. Intermediate disjoint size phases may verify only
their members but must not claim exact cumulative membership. The queue
accepts a final summary only when run identity, totals, typed remote
object-set root and exact-tree flag agree.

- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::exact_verifier_rejects_fragments_and_hash_mismatches`
- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::manifest_verifier_allows_extras_but_still_hashes_members`
- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::exact_verifier_supports_dataset_scoped_local_paths`
- Verified-by: `test:crates/carrack-transfer/src/hawk_queue.rs::queue_rejects_overlapping_pre_materialization_phases`

### req-d42005: Raw Range receipts pin object identity

Range mode requires sufficient object size and a destination ETag.
Partition the body without gaps or overlap; send conditional exact Range
requests and require 206 with matching metadata and length. A range
receipt binds object identity, ETag, extent and digest after syncing data.
Rehash receipts before reuse and verify the complete object SHA-256 before
promotion; sync final file and parent directory. In-progress bodies are
same-filesystem adjacent partials, not final raw members. State and range
receipts are separate from the destination tree.

- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::partitions_large_objects_without_gaps_or_overlap`
- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::ranged_partial_requires_valid_receipts_and_full_checksum`

### req-d42006: Profiles select only transport settings

Manual keeps explicit settings; auto classifies the frozen workload,
using only added paths for an incremental run. Eligibility for automatic
large-range classification requires both the compiled size threshold and
an ETag. Auto selects direct large for all eligible bytes, direct mixed
long-tail for some, direct small for nonempty work with no eligible bytes,
or manual for empty work.

| Dated direct profile | Pools | Global concurrency | Range settings |
| --- | --- | --- | --- |
| Small 20260720 | 4 | 128 | Retains explicit range settings |
| Mixed 20260720 | 4 | 128 | 4 MiB chunks, 32 ranges/object |
| Mixed long-tail 20260721 | 4 | 128 | Mixed, 16 MiB threshold, 45 s deadline |
| Large 20260720 | 2 | 32 | 4 MiB chunks, 32 ranges/object |

- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::automatic_profile_selects_direct_policy_from_frozen_workload_shape`
- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::incremental_profile_uses_only_added_network_work`
- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::small_object_policy_does_not_replace_large_object_tuning`
- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::explicit_large_profile_is_reproducible_for_a_bounded_pilot`

### req-d42007: Bounded scheduler and experimental adaptation

Bound global and per-lane object concurrency and ranged requests.
Default CLI adaptation is disabled. Experimental direct-small modes
require a workload without range-eligible bytes; mixed modes require
both whole-object and ranged work and their own fixed ceilings. Do not
interpret object-completion windows as calibrated range concurrency evidence.

- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::scheduler_bounds_total_and_per_shard_object_lanes`
- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::small_lane_borrows_only_without_pending_range_demand`

### req-d42008: Performance assessment is secondary to correctness

Persist resolved transport settings and private event evidence; reconstruct
throughput and failure rates including stalled windows. Conflicting
transport configurations invalidate analysis. Performance assessment must
not replace the queue's exact verification gate.

- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::event_log_reconstructs_per_shard_performance`
- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::event_log_rejects_conflicting_transport_configurations`
- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::throughput_windows_include_stalls_after_warmup`
- Verified-by: `test:crates/carrack-transfer/src/hawk_queue.rs::performance_assessment_never_replaces_the_correctness_gate`

### req-d42009: Segment uploads preserve original bytes

Compress sealed artifacts losslessly and verify readback. Retain immutable
upload receipts; local source pruning requires a durable matching upload
receipt and does not remove that evidence. Continuous passes isolate
poison source receipts rather than block unrelated later sources.

- Verified-by: `test:crates/carrack-transfer/src/segment_upload.rs::compression_round_trips_exact_bytes`
- Verified-by: `test:crates/carrack-transfer/src/segment_upload.rs::pruning_requires_and_retains_the_durable_upload_receipt`
- Verified-by: `test:crates/carrack-transfer/src/segment_upload.rs::continuous_passes_isolate_poison_receipts_without_blocking_later_sources`

### req-d42010: Segment materialization binds exact upload set

Verify manifest size and SHA-256, strictly ordered unique member names
and relative path validation.
For each member, verify stored size/hash and decoded size/hash before
same-filesystem promotion; existing finals must pass raw verification.
Terminal materialization receipts are idempotent, not replaceable.
The receipt attests selected members, not unrelated files in the tree.

- Verified-by: `test:crates/carrack-transfer/src/segment_materialize.rs::rejects_segment_path_traversal_and_aliases`
- Verified-by: `test:crates/carrack-transfer/src/segment_materialize.rs::verifies_exact_manifest_size_and_digest`
- Verified-by: `test:crates/carrack-transfer/src/segment_materialize.rs::terminal_receipt_is_idempotent_but_not_replaceable`

### req-d42011: V2 tuning profiles are separate from legacy presets

The V2 contract in `carrack-backup-contract/src/ai_tuning/transfer.rs`
validates bounded JSONC `carrack-transfer-profile/v1` bundles against
case-specific kernel bounds and cross-field invariants. Reject sealed
fields (including in unselected profiles), redact unsafe diagnostic values
and reject memory envelope overflow or timeout/retry configurations that
violate continuation safeguards. Built-in presets must satisfy the same checks.

- Verified-by: `test:crates/carrack-backup-contract/src/ai_tuning/transfer.rs::all_builtin_presets_satisfy_kernel_and_cross_field_invariants`
- Verified-by: `test:crates/carrack-backup-contract/src/ai_tuning/transfer.rs::rejects_hard_sealed_url_and_redacts_secret_value`
- Verified-by: `test:crates/carrack-backup-contract/src/ai_tuning/transfer.rs::rejects_memory_envelope_overflow_and_timeout_storm_without_continuation`
- Verified-by: `test:crates/carrack-backup-contract/src/ai_tuning/transfer.rs::redacts_nested_sealed_objects_and_scans_unselected_siblings`

### req-d42012: Local recovery tuning does not depend on D1

V2 Google restore and drill resolve a named download profile from a
builtin or bounded local JSONC; CLI concurrency must obey profile
precedence and conflict checks. This is the isolated recovery path, not
authority to change fleet placement or legacy materializer settings.
Persist telemetry separately with no-clobber publication.

Zero-D1 shadow recovery uses independently pinned key custody and explicit
trusted head anchor or explicit disaster-recovery checkpoint selection
under req-b40057 plus authenticated Google marker history;
no fleet config, D1 availability or online tuner is required for the offline
restore. Scope-bound Tier-1 fleet tuning does not rewrite local recovery
profiles or their existing format.

- Verified-by: `test:crates/carrack-backup-contract/src/ai_tuning/transfer.rs::cli_concurrency_precedence_and_conflict_rules`
- Verified-by: `test:apps/carrack/src/v2_generation_tests.rs::generation_restore_renamed_objects_and_fail_closed`
- Verified-by: `manual:P2-06 restores the exact selected history using the offline verifier without D1; P2-10 preserves local profile behavior.`

### req-d42013: Claimed materialization is task-attempt scoped

Current Hawk service claims dispatch either a segment upload set or a
direct mirror ledger. Output and state roots
are separate and each is scoped by task and attempt; the legacy
dataset-scoped queue layout is not universal.

- Direct mirror: bound ledger GET by its declared size and 64 MiB ceiling;
  match claim digest, count and byte total before exact-tree materialization.
- Replay an existing durable terminal receipt without downloading again;
  clear the active claim only after successful receipt reporting or claim
  expiry/rejection. Control retains acceptance authority.

- Verified-by: `test:apps/carrack-agent/src/main.rs::materialization_receipt_must_match_the_exact_claim`
