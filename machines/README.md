# Machine instance records

Every Lightsail instance this project creates is recorded as one JSON file
under `instances/<instance-name>.json`. The record is the project-local audit
surface for created machines: durable facts only — identity, region, ARN,
reconciliation plan, creation instant, and disposition state.

- Schema: `carrack-machine-instance/v1` (see
  `apps/carrack/src/machine_records.rs` for the strict decoder).
- Written by `carrack control executor-provider-operation provision-lightsail
  --machines-dir <records-dir>` when an instance is created and
  bootstrapped; flipped to `retired` by the retirement execution command when
  the instance is deleted. Records are never deleted.
- Keep live private instance records outside this public repository (for
  example, in a private deployment repository passed via `--machines-dir`).
  The public repository ships with an empty `machines/instances/` directory.
- Mutable runtime state (delete deadlines, addresses, health) stays in the
  control plane; `reconciliation_plan_id` is null for backfilled records
  whose full plan id lives in the control plane.
- Validation: `just machines-check` walks every record and rejects unknown
  schemas, mismatched file names, invalid timestamps, or unknown states.

These records are operator-owned deployment audit state; do not commit live
cloud account IDs or production instance ARNs to the public repository.
