---
type: docs_index
description: Carrack data acquisition, control plane, storage, transfer, and operations documentation.
---

# Documentation index

## Scope

Carrack data acquisition, control plane, storage, transfer, and operations
documentation. The [Living Specs](../specs/README.md) are the normative source
of truth for all nine production areas. This index preserves design context,
operational guidance and historical notes; where a
legacy design differs from a Living Spec, follow the Living Spec.

## Reading order

- [Carrack V2 telemetry and offline Clio replay](clio/README.md) — Read-only Hawk and executor monitoring

- [Living Specs](../specs/README.md) — Canonical requirements, architecture contracts, and design changes

- [`requirements.md`](requirements.md) — Historical product requirements (superseded)
- [`architecture.md`](architecture.md) — Historical system architecture and ownership (superseded)
- [`cloudflare-control-plane-design.md`](cloudflare-control-plane-design.md) — Control-plane authority
- [`data-lifecycle-design.md`](data-lifecycle-design.md) — Raw-data lifecycle

## Core documents

- [`ai-safe-tuning-plan.md`](ai-safe-tuning-plan.md) — Tier-1 AI-safe parameter tuning contract (zero-approval kernel bounds, atomic JSONC codec, `TUNER_API_TOKEN` isolation, signed v2 grants, and LKG rollback)
- [`architecture.md`](architecture.md) — Historical architecture (superseded)
- [`architecture-v2-spec.md`](architecture-v2-spec.md) — Historical architecture V2 specification (superseded): edge packing, sink authority, dual backup plane, Zero-D1 restore, two-tier observability, and open-source split
- [`catalog-sync-design.md`](catalog-sync-design.md) — Catalog synchronization
- [V2 Google canary budget](design/cf-v2-canary-budget.md) — Spend authority, reservation, and metering design
- [V2 Phase 1 interface freeze](design/v2-phase1-interfaces.md) — M1 wire, generation, staging, scrub, retirement and budget contracts
- [V2 transfer engine & AI-safe tuning config](design/v2-transfer-tuning-config.md) — Generalized legacy transfer optimizations, per-case AI-safe JSONC config, kernel bounds, and Range telemetry
- [`cloudflare-backup-data-plane-design.md`](cloudflare-backup-data-plane-design.md) — Cloudflare-operated backup data plane: settled decisions and invariants, tagged open requirements, and the canary plan
- [`cloud-drive-backup-design.md`](cloud-drive-backup-design.md) — Historical cloud-drive backup design (superseded): authority, incremental publication, restore, and upload-lane calibration
- [`cloud-drive-complete-generation-design.md`](cloud-drive-complete-generation-design.md) — Complete D1 plus cloud-drive recovery, generic driver SPI, portable VFS, and optional encryption
- [`cloud-drive-pack-index-design.md`](cloud-drive-pack-index-design.md) — Provider layout, semantic batching, immutable incremental packs, and physical indexes
- [`cloud-infrastructure.md`](cloud-infrastructure.md) — Cloud infrastructure
- [`cloudflare-control-plane-design.md`](cloudflare-control-plane-design.md) — Cloudflare control plane
- [`control-protocol.md`](control-protocol.md) — Historical control protocol (superseded)
- [`control-web.md`](control-web.md) — Control web rendering and PWA contract
- [`data-lifecycle-design.md`](data-lifecycle-design.md) — Raw-data lifecycle
- [`deletion-policy.md`](deletion-policy.md) — Deletion policy
- [`deployment-boundaries.md`](deployment-boundaries.md) — Independent deployment boundaries
- [`download-runtime.md`](download-runtime.md) — Finite Go download runtime and driver boundary
- [`environment-and-release-design.md`](environment-and-release-design.md) — Environments and releases
- [`fleet-control-design.md`](fleet-control-design.md) — Executor fleet control
- [`hyperliquid-data-survey.md`](hyperliquid-data-survey.md) — Hyperliquid data survey
- [`local-raw-layout.md`](local-raw-layout.md) — Local raw-data layout
- [`observability-architecture.md`](observability-architecture.md) — Observability architecture
- [`pumpfun-data-acquisition.md`](pumpfun-data-acquisition.md) — Pump.fun chain acquisition, finite capture generations, source-quality findings, and research-readiness gates
- [`r2-raw-storage.md`](r2-raw-storage.md) — R2 raw storage
- [`raw-sync-refactor.md`](raw-sync-refactor.md) — Raw synchronization implementation
- [`realtime-recorder-design.md`](realtime-recorder-design.md) — Realtime recorder
- [`recurring-sync-framework.md`](recurring-sync-framework.md) — Recurring raw synchronization
- [`requirements.md`](requirements.md) — Historical requirements (superseded)
- [`shared-crate-boundaries.md`](shared-crate-boundaries.md) — Public shared crate extraction boundaries and Vasco spec workflow
- [`snapshot-catalog.md`](snapshot-catalog.md) — Snapshot catalog
- [`transfer-platform.md`](transfer-platform.md) — Historical transfer platform design (superseded): connector, driver, pool, composition, recorder, and route architecture
- [`v2-doc-design.md`](v2-doc-design.md) — V2 documentation architecture, core concepts glossary, persona reading paths, and contract sync rules
- [`work-placement-design.md`](work-placement-design.md) — Work placement and cost planning

## Design archive

- [`design/carrack-console-archive/README.md`](design/carrack-console-archive/README.md) — Archived console design source


## Runbooks

- [`runbooks/evidence-retention.md`](runbooks/evidence-retention.md) — Evidence retention
- [`runbooks/executor-billing.md`](runbooks/executor-billing.md) — Executor billing rules and observations
- [`runbooks/executor-enrollment.md`](runbooks/executor-enrollment.md) — Executor enrollment
- [`runbooks/offsite-backup.md`](runbooks/offsite-backup.md) — Offsite backup: setup, backfill, restore, alerts, and cost
