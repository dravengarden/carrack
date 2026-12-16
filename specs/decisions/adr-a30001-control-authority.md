---
description: Read before moving lifecycle authority or payload storage across systems.
---

# ADR: Separate control authority from payload storage

## Status

Accepted.

## Context

Hawk need not be online continuously. Byte staging and durable control decisions
have different retention and availability requirements.

## Decision

Keep decision and catalog-version authority in D1; stage bytes and bounded
catalog recovery artifacts in R2. Hawk reports verified materialization and
backup evidence. Only the control plane evaluates raw retirement.

## Consequences

Loss of executor availability does not transfer lifecycle authority to another
executor. Retention must recheck holds and policy even after admission.
See [system boundaries](../architecture/system.md#req-a10006-storage-and-lifecycle-separation).
