---
name: carrack-control
description: Operate Carrack through its audited Cloudflare control plane and Hawk carrack CLI. Use for executor enrollment, provisioning, repair, or revocation across supported providers; task placement or inspection; dataset reconciliation; R2 retention decisions; allowance and cost review; Hawk materialization; backup coordination; telemetry; or Carrack incident diagnosis.
---

# Carrack Control

Use `carrack control` on Hawk as the operator interface. Codex is an intermittent
strategic operator: inspect durable history, choose the desired immutable
preset revision or typed exceptional operation, and submit it through the CLI.
Codex does not remain online afterward. Treat the Worker and D1 as the
deterministic validation, scheduling, safety, and state authority; treat Hawk,
Containers, Lightsail, Hetzner, Vultr, OVH, and other VPS agents as
provider-specific implementations of one executor contract.

## Start safely

1. Resolve the repository and enter `nix develop` before invoking Carrack tools.
2. Read [references/operations.md](references/operations.md) for the requested
   operation and its acceptance evidence.
3. Inspect current control-plane state before submitting a mutation.
4. Submit a typed, idempotent intent with an audit reason. Never write D1,
   delete R2 objects, run remote shell, or reinterpret an approved plan directly.
5. Wait for deterministic validation and report the plan or operation ID,
   blockers, cost ceiling, and resulting state. A WebSocket notification is
   only a hint; confirm by HTTPS.

## Identity workflow

- Request enrollment from Hawk only after an exact executor and paid-resource
  plan exists.
- Treat the returned bootstrap secret as write-only. Never print it in chat,
  logs, argv, user-data, Git, or task payloads.
- Let the selected typed provider adapter provision the exact approved resource
  and deliver the secret through the approved root-only bootstrap channel.
- Require the new executor to generate its own P-256 key. The bootstrap account
  and secret are consumed when that exact generation is enrolled.
- Revoke through `carrack control executor revoke`; then verify the generation,
  outstanding grants, sockets, leases, and scoped credentials are invalidated.

## Decision boundaries

- Obtain explicit approval before paid creation or enlargement. Bind approval
  to the exact plan digest and maximum cost.
- Codex may request a preferred eligible executor or configuration, but only the
  control plane may persist placement, issue leases, advance task state, or
  authorize staging retirement.
- Keep collectors running through control-plane or Hawk outages using their
  already accepted finite/continuous specifications and bounded local spool.
- Fail closed on generation, member-root, placement, allowance, credential,
  backup, or retention disagreement.
- Preserve immutable decision evidence and compact executor tombstones after
  temporary infrastructure is removed.

## Validation

For repository changes, run `nix develop -c just verify`. For operational work,
use the evidence checklist in the reference and distinguish planned, accepted,
running, verified, committed, and retired states precisely.
