---
description: Read before changing raw reconciliation or provider quality publication.
---

# ADR: Preserve raw bytes and qualify explicit generations

## Status

Accepted.

## Context

A changed source listing or derived schema cannot safely rewrite accepted raw
observations. Generic byte verification cannot establish semantic quality.

## Decision

Reject non-append direct materialization transitions. Freeze explicit portable
artifact membership and full-body digests; leave qualification to the provider.

## Consequences

Corrections belong in a separately identified publication, not destructive raw
reconciliation. A mechanically verified generation is still exploratory until
provider evidence qualifies it. See [system boundaries](../architecture/system.md).
