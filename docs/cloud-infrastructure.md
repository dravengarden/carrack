---
description: "Read the acquisition infrastructure ownership and deployment boundaries before changing collector placement."
---

# Cloud acquisition infrastructure

## Ownership

Carrack publishes reusable modules under `infra/opentofu/modules/`.
Operators maintain the stacks, identities, policies and state for each run.
The Lightsail acquisition workflow has these stages.

```text
machines profile
    -> infra/opentofu module
    -> source-region stack
    -> saved plan and explicit approval
    -> disposable Lightsail worker
    -> private run ledger
    -> verified destroy
```

Runtime state lives under `runs/<run-id>/` and per-worker OpenTofu state lives
under `${XDG_STATE_HOME:-~/.local/state}/carrack/opentofu/runs/`. Both are private
operator state and are ignored by Git. A run records the saved plan digest,
AWS account, source stack, cost envelope, expiry, resource identity, transfer
ledger, verification result, and destruction receipt.

## Shared provider cache

The Carrack Nix development shell exports one host-shared
`TF_PLUGIN_CACHE_DIR` below the user's cache directory. This prevents the large
AWS and other provider binaries from being downloaded separately for every
stack, worktree, and agent session. OpenTofu still verifies each cached package
against the versioned `.terraform.lock.hcl` of the active stack and links or
copies the accepted binary into that stack's generated `.terraform` directory.

`CARRACK_OPENTOFU_PLUGIN_CACHE` may select another absolute persistent path
before entering the development shell. The cache must remain outside any Git
worktree and must not also be configured as a filesystem mirror. Carrack does
not enable `TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE`; missing or
incompatible checksums fail closed. OpenTofu owns cache contents and never
automatically removes obsolete provider versions, so pruning is a separate
bounded maintenance action.

## Stacks

Set `CARRACK_OPENTOFU_STACKS` to the absolute path of the operator stack directory.
The operator stack selects the region and source identity. The shared module owns only
the disposable Lightsail instance shape and mandatory lifecycle tags. Bundle,
blueprint, and Availability Zone values must come from current AWS preflight
output and the reviewed variable file; stale IDs must not be copied from docs.

Workers use dual-stack networking and therefore retain a public IPv4 address
for management access. Static IPv4 addresses are not
created for disposable workers. IPv6-only is not an operator-selectable pilot
option; adopting it requires a separately reviewed replacement management path
and explicit user approval.

No R2 resource is provisioned here. R2 is a destination supplied to the future
transfer process through a secret channel, never through OpenTofu variables,
state, user data, argv, manifests, or Git.

## Paid-apply gate

`ops/tofu-plan` creates a saved plan and `approval-request.json`. Planning pins:

- the AWS account and stack;
- the plan and policy SHA-256 digests;
- the run ID and destruction deadline;
- estimated and hard maximum cost.

`ops/tofu-apply` accepts only an unexpired approval for that exact plan, with
`approved_by` matching the required `CARRACK_APPROVER_USER`, within the policy
cost ceiling. Agents must not manufacture that approval from standing AWS credentials. Conversation
authorization for a specific plan may be transcribed into the private approval
file; general permission to inspect AWS is not paid-apply approval.

After a successful apply, a non-secret receipt records the approval digest and
its maximum authorized cost. Fleet control sums these per-worker maxima before
allowing another wave; it never treats a low current bill as permission to
exceed the approved campaign envelope.

Destroy is intentionally not approval-gated because it reduces ongoing cost.
It is scoped by stack and run ID and requires the run's state and evidence.

## Circuit breakers

The operator policy limits instance lifetime, estimated spend, source
and destination bytes, network output, and S3 request counts. These are distinct
controls:

1. The transfer process must check byte and request counters before starting
   each object or multipart part and persist them to its ledger.
2. An external watchdog must run `ops/check-circuit-breaker` at least every
   five minutes. It destroys the instance when its deadline or AWS
   `NetworkOut` ceiling is reached.
3. AWS Budgets and billing alerts are delayed independent notifications, not a
   hard circuit breaker.
4. A reconciliation job must list all Lightsail instances, disks, snapshots,
   static IPs, and OpenTofu states tagged `Owner=carrack`; unexpected or
   expired resources are an incident.

Stopping an instance does not finish the lifecycle. Successful, failed, and
expired runs all end in OpenTofu destroy followed by an AWS inventory check.
`ops/aws-lightsail-inventory REGION` performs that read-only reconciliation and
must show no unaccounted Carrack resources after teardown.

Multi-worker campaigns require deterministic sharding, aggregate cost gates,
wave promotion, and campaign completion proof.

## Compliance gate

The pilot policy keeps `aws_lightsail_s3_relay_authorized` false. AWS Service
Terms prohibit using Lightsail to avoid data fees from other AWS services. A
large S3-to-Lightsail-to-R2 relay must remain disabled until AWS gives written
confirmation for the intended use. Creating a bounded worker to validate
provisioning is a separate action and still requires paid-plan approval.

## Secrets and state

Use separate least-privilege identities for infrastructure provisioning,
source reads, and R2 writes. OpenTofu receives only the infrastructure identity.
Source and R2 credentials must be injected after boot through a mechanism that
does not persist them in state or logs, and must be revoked after the run.

The local backend is deliberate for the first version: one operator,
small independent state and `TF_DATA_DIR` per worker, `0700` state directories,
and no additional remote backend credentials. This permits the operator to operate
independent workers in one source region without state or backend-initialization
races. A remote encrypted backend may replace it when multiple operators create
a measured locking and recovery need. Runs created before the per-worker layout
retain an explicit legacy fallback until their verified destroy completes.

## Promotion rule

Disposable instances remain run records. Promote one to
`machines/<machine-id>/machine.cue` only when its identity, disk, SSH endpoint,
or operated services must survive the job that created it. Promotion requires
an explicit persistent lifecycle, documentation, bootstrap, update, rollback,
and cost ownership contract.
