---
description: Locate normative Carrack Living Specs before changing production contracts.
---

# Specifications

This directory is the normative source of truth for Carrack requirements,
architecture contracts, and design changes. All production areas require
Living Specs. The [documentation index](../docs/INDEX.md) links retained design
context and generic runbooks.

Run `just vasco-check` for specification and documentation validation; use
`Vasco-Sync: req-…` commit trailers for affected requirements.

<!-- vasco:auto-index:start -->

## specs/architecture

- [Independent releases and environments](architecture/releases.md) — Read before changing deployment plans, artifact pins or infrastructure environments.
- [Shared Public Crate Boundaries](architecture/shared-crate-boundaries.md) — Read before extracting or changing shared public leaf crates consumed outside Carrack.
- [Storage and Transfer Primitives](architecture/storage-primitives.md) — Read before changing the five reusable storage, protocol, and range-transfer leaf crates or their downstream contracts.
- [Carrack system boundaries](architecture/system.md) — Read before changing source ownership, logical storage or generation publication.

## specs/decisions

- [ADR: Separate control authority from payload storage](decisions/adr-a30001-control-authority.md) — Read before moving lifecycle authority or payload storage across systems.
- [ADR: Preserve raw bytes and qualify explicit generations](decisions/adr-a30002-immutable-generations.md) — Read before changing raw reconciliation or provider quality publication.

## specs/domains

- [Control web](domains/control-web.md) — Read before changing browser rendering, session actions, PWA updates or live control state.
- [Finite download runtime](domains/download.md) — Read before changing finite object downloads, driver admission, resume state or local publication.
- [Bounded telemetry spool and import](domains/telemetry.md) — Read before changing OTLP sampling, local spool, regional relay, receipt delivery or Hawk import.

## specs/domains/backup

- [Backup authority and retention](domains/backup/authority-and-retention.md) — Read before changing backup admission, publication, generation completion or deletion gates.
- [Finite crypto and sink workers](domains/backup/data-plane-workers.md) — Read before changing Crypto Worker, Byte Mover, signed grants, object writes or independent verification.
- [Pack formats and encryption](domains/backup/format-and-encryption.md) — Read before changing physical pack encoding, seal verification or archive encryption.
- [Layout, indexes and namespace](domains/backup/layout-index-and-vfs.md) — Read before changing semantic batching, physical planning, logical or replica indexes, or VFS projection.
- [Cloud-drive adapters and clean-room recovery](domains/backup/providers-and-recovery.md) — Read before changing cloud-drive capability profiles, credential rotation, upload recovery or offline archive recovery.
- [V2 shadow dual-run authority and recovery](domains/backup/shadow-dual-run.md) — Read before changing V2 Phase 2 shadow dual-run authority, source custody, marker discovery, sole-sink repair or shadow scrub.

## specs/domains/control-plane

- [Placement, catalog and bounded control](domains/control-plane/placement-and-catalog.md) — Read before changing placement, paid lifecycle, catalog replication or tuning authority.
- [Control protocol and leases](domains/control-plane/protocol-and-leases.md) — Read before changing executor command delivery, task authority, lease or result transitions.

## specs/domains/providers

- [Pump.fun chain adapter](domains/providers/chain-adapters.md) — Read before changing Pump.fun capture selection, decoding or reconciliation.
- [Hyperliquid historical generations](domains/providers/hyperliquid.md) — Read before changing historical membership, schema transitions, evidence qualification or Hyperliquid backup layouts.
- [Opaque recording and finite synchronization](domains/providers/recording-and-sync.md) — Read before changing recorder framing, recovery, subscription selection or provider synchronization boundaries.

## specs/domains/transfer

- [Hawk materialization and transfer tuning](domains/transfer/materialization-and-tuning.md) — Read before changing Hawk materialization, route enforcement, exact tree verification or transfer tuning.
- [Raw transfer and composition](domains/transfer/raw-transfer.md) — Read before changing source snapshots, raw mirror jobs, transfer ledgers or transport composition contracts.

<!-- vasco:auto-index:end -->
