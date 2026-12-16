# Realtime recorder units

These units keep opaque recording and segment upload in independent cgroups.
Installing or restarting the relay must not restart a recorder shard.

Each shard has a root-owned `/etc/carrack/recorder/<shard>.env` containing only
non-secret placement and identity values:

```text
CARRACK_SHARD_COUNT=2
CARRACK_RECORDER_IDENTITY=executor-id@generation:shard-0
CARRACK_R2_ENDPOINT=https://ACCOUNT_ID.r2.cloudflarestorage.com
CARRACK_R2_BUCKET=carrack-example-realtime-apac
CARRACK_R2_PREFIX=hyperliquid/realtime/v1/executor-id/generation-1
```

R2 keys are delivered separately through systemd credentials. The recorder can
start without them and continues writing while the relay is unavailable.
Recorder deployment is independent from relay and telemetry deployment.

Provisioning a `realtime-recorder` executor installs only the independently
versioned Carrack agent. A digest-approved `recorder` release must install the
recorder binary, this repository-owned recorder unit and sysusers file, and one
exact environment before recording can begin. A separate `segment_relay`
release verifies that environment in place and installs only the uploader,
relay unit, and root-only R2 credentials. It must never replace the environment
or stop, restart, or reload the recorder service.

Every production shard atomically refreshes
`/var/lib/carrack-recorder/health-shard-<shard>.json` after synchronizing the
current segment. The evidence binds the recorder identity and shard, counts
only WebSocket text or binary application payloads, and is removed before each
process start. Release activation requires two fresh advancing samples; a
merely active process or a header-only segment is not recorder health.

The prospective all-perpetual context feed uses separate units and state:

- `carrack-hyperliquid-context-recorder.service`;
- `carrack-context-segment-upload.service`;
- `/etc/carrack/recorder/context-selection.json`;
- `/etc/carrack/recorder/context.env`;
- `/var/lib/carrack-context-recorder`; and
- `/var/lib/carrack-context-segment-upload`.

`context.env` has the same relay placement values plus:

```text
CARRACK_RECORDER_IDENTITY=executor-id@context-generation-1
CARRACK_SELECTION_DIGEST=semantic-digest-from-generator
CARRACK_R2_PREFIX=hyperliquid/realtime/active-asset-context/v1/executor-id/context-generation-1
```

Generate the selection with
`carrack-hyperliquid-context-selection`, install it root-owned with mode `0600`,
and verify its printed semantic digest before starting the context unit. These
units are additive: installing or starting them must not restart, reload, or
change desired state for any existing recorder shard.

The relay streams compression and performs a complete remote readback of both
the compressed segment and its immutable upload receipt. Only after the durable
local upload receipt exists does `--prune-uploaded-sources` remove the local
source receipt and sealed segment. The durable upload receipt remains on disk,
so a restart cannot forget or repeat an accepted upload. Pruning is idempotent,
also cleans harmless orphans left by an interruption between the two removals,
and needs explicit write access only to its recorder shard. The recorder never
deletes its own output and is not restarted when the relay changes.
