---
description: "Read the raw mirror bucket and key contract before changing direct R2 staging or materialization."
---

# R2 raw mirror

## Regional staging

Cloudflare selects the active regional pool for each finite transfer.
Configure bucket bindings in the deployment and keep the Worker variables
consistent with those bindings. Names in the public templates are synthetic.
Retired buckets must never receive new tasks.

Keep the exact source-relative key and body bytes. Record the provider ETag,
last-modified time, version identity, size and SHA-256 in immutable transfer
evidence. R2 metadata alone cannot reconstruct source identity.

## Credentials and verification

Use short-lived credentials scoped to the required prefix and operation.
Keep parent keys separate from executors and inject credentials through
service bindings or the environment. Use `just test-minio` for local
compatibility checks.

Materialize over the native direct route without a proxy, tunnel or relay.
Verify the complete local body before promotion. Only the control plane can
authorize retirement after checking receipts, retention policy and holds.
See the [raw transfer contract](../specs/domains/transfer/raw-transfer.md)
and [evidence retention guide](runbooks/evidence-retention.md).
