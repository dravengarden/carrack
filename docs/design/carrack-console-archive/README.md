---
description: "Use the archived console design references only when investigating historical interface decisions."
---

# Carrack console design archive

This directory preserves historical console design references.

The files under `source/` are frozen React/TypeScript references. The sailing mark and ocean backdrop are now deliberately
adopted by `apps/control-web`; this archive remains the provenance snapshot and
is not itself part of the build, runtime, or authentication surface.

## Reuse boundary

A future Carrack UI may adapt:

- the Carrack sailing mark and wordmark rhythm;
- the generated SVG ocean, sunlight, waves, and physically coupled ship pose;
- the responsive translucent login-card composition;
- reduced-motion handling and environment visibility.

It must not copy external control-plane semantics, operator credentials, VFS
tokens, storage-driver configuration, or filesystem authorization. Any login
flow needs a Carrack-specific threat model and server-side contract.

The durable implementation handoff is tracked by the Columbus work item
`data-provider-ui-brand-assets`.
