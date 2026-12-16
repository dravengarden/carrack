---
description: "Use the executor enrollment and heartbeat procedure when installing an approved systemd executor."
---

# Executor enrollment and heartbeat

This runbook covers the first minimal systemd deployment. Infrastructure
creation, enrollment issuance, secret delivery, and unit installation remain
typed Hawk operations. Do not copy a bootstrap secret into this repository,
cloud-init, an environment file, argv, instance metadata, tags, or logs.

## Files

- `/etc/carrack/carrack-agent.env` contains only generation-bound non-secret
  configuration based on `config/carrack-agent/agent.env.example`.
- `/etc/carrack/credentials/executor-bootstrap-secret` is a temporary root-only
  file delivered separately by Hawk.
- `/var/lib/carrack-agent/identity/key.pem` is generated locally as mode 0600
  PKCS#8 P-256 and survives service restarts.

## Activation order

1. Build the reviewed `carrack-agent`, calculate the exact executable SHA-256,
   and bind it into the enrollment request.
2. Request enrollment and derive the executor-local configuration from the
   same authoritative response:

   ```bash
   carrack control executor enrollment request \
     --file enrollment-request.json \
     --secret-output bootstrap-secret \
     --bootstrap-output bootstrap.json \
     --capabilities-digest-hex "$capabilities_digest" \
     --idempotency-key "$idempotency_key"
   ```

   Both output paths must be new. The CLI prints only the non-secret response.
   For a `historical-transfer` role, also pass the credential-free regional R2
   S3 origin as `--r2-endpoint https://<account>.r2.cloudflarestorage.com`.
   Other roles omit this flag. The provider adapter separately requires the
   root-only AWS source-read environment. It is never written into
   `bootstrap.json`.
3. The selected typed provider adapter verifies the target host key and exact
   provider resource identity, copies the approved binary plus
   `bootstrap.json`, and connects `bootstrap-secret` only to stdin of:

   ```text
   sudo carrack-agent bootstrap --config bootstrap.json
   ```

   `bootstrap` verifies its own executable hash, atomically installs the binary
   and embedded units, writes the root-only environment and temporary source
   secret, enrolls, deletes the source secret only after systemd reports
   success, and enables the heartbeat timer plus durable command inbox. The
   secret is never an argument, environment value, unit property, or remote
   command fragment.
4. Hawk confirms authoritative HTTPS state:

   ```bash
   carrack control executor enrollment await-ready "$enrollment_id"
   ```

5. Confirm a fresh `executor_observations_latest` row through the typed control
   API before making the executor task-eligible.

If enrollment fails, the root-only source secret remains on the executor for a
bounded retry with the same generation key. If enrollment succeeded but timer
or command-inbox activation failed, do not request another identity; run the same approved
binary as root with `carrack-agent reconcile --config bootstrap.json`.

The timer starts one bounded process approximately every minute. A failed
heartbeat is visible in journald and retried by the next timer firing; it does
not stop the recorder, relay, telemetry spool, or already accepted finite
tasks. Detailed history remains in regional R2 telemetry while D1 retains only
the latest scheduling summary.

The enrollment and heartbeat oneshots plus command inbox initially run as root
because the generation identity is root-only and observations inspect the
DynamicUser-owned telemetry spool. Runtime observation units receive only
`CAP_DAC_READ_SEARCH`; they do not receive `CAP_DAC_OVERRIDE` or any write
capability. They cannot gain additional privileges and run with strict
filesystem, device, namespace, CPU, memory, and I/O constraints. A future local
credential broker can split those read boundaries without weakening the
identity file permissions.

The command inbox keeps a hibernatable WebSocket only as a wake hint. Its local
SQLite acceptance and result state is authoritative for interruption recovery,
and every command body is replayed from D1 over signed HTTPS. Losing the socket
therefore delays work only until the bounded poll interval; it cannot lose or
invent a command.

If enrollment fails before the HTTPS response is accepted, rerun the same
unit after correcting connectivity. The already generated private key is
retained and reused; generating a replacement key would make an accepted but
lost response impossible to retry safely.

The local bootstrapper is deliberately provider-neutral. AWS Lightsail,
Hetzner, Vultr, and OVH adapters own target identity verification and transport;
they may invoke only this typed bootstrap entrypoint and must not expose a
general remote-shell operation through the control API.
