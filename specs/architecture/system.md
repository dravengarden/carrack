---
description: Read before changing source ownership, logical storage or generation publication.
---

# Carrack system boundaries

### req-a10001: Source-neutral core

Providers own source decoding, lineage and quality decisions; shared core freezes
portable artifact identity, not source semantics. The generic generation builder
can produce only exploratory generations. Qualification is a separate
provider decision consumed as evidence by Corsair.

- Verified-by: `test:crates/carrack-core/src/generation.rs::freezes_sorted_byte_identity_without_local_root`
- Verified-by: `test:crates/carrack-core/src/generation.rs::publishes_corsair_compatible_quality_evidence_from_exact_bytes`

### req-a10002: Logical artifact namespaces

Logical paths are `/carrack/<provider>/{raw,derived}/<relative-path>`, not
physical storage keys. Raw represents source material; derived represents
transformed material. Artifact path construction rejects empty, absolute,
parent-relative and non-UTF-8 paths.

- Verified-by: `test:crates/carrack-core/src/lib.rs::builds_source_neutral_vfs_paths`
- Verified-by: `test:crates/carrack-core/src/lib.rs::rejects_paths_that_escape_the_provider_namespace`

### req-a10003: Portable frozen generation

The generation builder binds an explicitly enumerated set of artifacts.

- Reject duplicate paths, non-regular files and symlink artifacts.
- Sort members by relative path; record byte lengths and full SHA-256 digests.
- Pin provider code revision, dirty state and knowledge cutoff.
- Preserve provider-owned schema and half-open event-time coverage.
- Exclude the physical materialization root from the serialized manifest.

- Verified-by: `test:crates/carrack-core/src/generation.rs::freezes_sorted_byte_identity_without_local_root`
- Verified-by: `test:crates/carrack-core/src/generation.rs::rejects_parent_relative_and_symlink_membership`

### req-a10004: Qualification cannot rewrite source identity

Quality publication binds exact manifest bytes and digests of provider schema,
lineage, availability policy and economic-event schema. Rejection leaves the
generation exploratory; reason codes are canonicalized.

- Verified-by: `test:crates/carrack-core/src/generation.rs::publishes_corsair_compatible_quality_evidence_from_exact_bytes`
- Verified-by: `test:crates/carrack-core/src/generation.rs::rejection_stays_exploratory_and_canonicalizes_reason_order`

### req-a10005: Raw preservation is append-only

Direct materialization rejects non-append catalog transitions before network I/O
rather than replacing or deleting previously accepted raw files. Derived
publication is separate from raw preservation.

- Verified-by: `test:crates/carrack-transfer/src/materialize.rs::run_rejects_non_append_transition_before_network_io`

### req-a10006: Storage and lifecycle separation

D1 owns control decisions; R2 holds staged bodies and catalog handoff artifacts.
The registered materialization host supplies verification and backup receipts,
not deletion authority.
Pending raw retirement remains conditional on the active policy, safety delay
and absence of holds.

A V2 shadow archive is additional backup evidence, not authority over its
source dataset. D1 alone selects and accepts finite work. Neither enrollment,
shadow commit, marker publication, scrub nor repair may alter V1 schedules,
retention ownership or accepted raw/backup evidence. Control connections
carry metadata, never dataset bodies.

- Verified-by: `test:apps/control-worker/src/task_raw_retention_sql_tests.rs::safety_delay_and_new_holds_gate_already_admitted_deletions`
- Verified-by: `test:apps/control-worker/src/task_raw_retention_sql_tests.rs::policy_replacement_or_backup_requirement_stops_pending_deletion`
- Verified-by: `check:control-check`
- Verified-by: `manual:P2-11 compares nonempty V1 authority before and after shadow admission and repair.`

### req-a10007: Snapshot-bound backup

Hawk backup authority resolves the named ZFS snapshot GUID and requires the
canonical source root to lie inside that snapshot. Production bundle preparation
must reject a snapshot member whose bytes no longer match the frozen manifest.

- Verified-by: `test:apps/carrack/src/backup_bundle.rs::production_bundle_fails_if_the_snapshot_drifted`

### req-a10008: Provider and transport ownership

Provider crates own source semantics; source-neutral transfer components own
physical storage protocols. The operator application composes compiled providers
and transport libraries; research strategy and order execution are outside this
data acquisition and archival boundary.
