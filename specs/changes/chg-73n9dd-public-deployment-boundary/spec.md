# Separate deployment assets from the public platform

## Blast Radius

The public distribution contains reusable modules, schemas, synthetic fixtures
and local verification. Deployment inventories, campaign policy, concrete
stacks, private reports and the procedures that operate them belong with
the operator. No migration, runtime authority or release is part of this change.

## Pre-Flight Checks

Check compile-time fixture paths and preserve the exact Worker binding names.
Keep a versioned provider lock for every reusable module.

## Execution / Cutover Plan

Separate deployment inputs from examples under req-a20006. Verify example
bucket consistency across control and data-plane Workers. Configure external
OTLP receivers explicitly, since the importer defaults to loopback.

## Rollback Plan

Keep deployments pinned to the prior release if a contract check fails.
Correct the public fixture or module interface without publishing private data.

## Post-Deploy Receipt

Record the source revision and local verification results. No cloud action
or production receipt is expected.

## Verification

- Verified-by: `check:ops-check`
- Verified-by: `check:infra-check`
- Verified-by: `check:docs-index-check`
- Verified-by: `check:test`
