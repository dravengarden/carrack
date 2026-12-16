# Independent finite V2 backup runner

The three inert examples (minimal, Hawk preparation/signing/staging, and an
independent custody gateway) are not activation or deployment authorization.
All remain disabled and use synthetic identities and documentation-only
network addresses. The
runner loads only an explicitly pinned configuration digest and a signed
executor identity. Its environment and unit must not contain Control operator,
Crypto admin, sink admin, refresh, deletion, or general object credentials.

A private deployment pins the exact enrolled executor ID and generation, the
Control grant public key, and the specific shadow enrollments. Grant issuance
and the Control tick independently require D1 capabilities. Wave 2 repair
defaults to off.

For each local enrollment, the exact archive_id is required. The preparation
and signing role additionally binds snapshot_locator (a canonical JSON file
with the held ZFS snapshot GUID, root, hold tag and task root), source_pin_root
(an existing owner-private custody directory disjoint from the spool),
custody_evidence (the independently verified escrow evidence document),
and checkpoint_signing_credential (the name of a selected archive systemd
credential, beginning with checkpoint-).
The runner never creates or removes a source snapshot or hold. It verifies the
exact selected receipt pairs against the held snapshot. Pin roots must remain
durable even if local pack spool directories are retired by separate policy.

The stage object, when configured, pins host, address (IPv4), interface
(the native physical interface), source (IPv4), uplink_p25_bps,
r2_goodput_p25_bps (optional), and max_upload_bps. Control's
CARRACK_V2_SHADOW_STAGE_CAP_BPS must equal the resulting measured cap.
There is no proxy, tunnel, Worker relay, or fallback for staged payloads.

A Hawk selected for Wave 2 repair advertises schema 1 for
`v2.shadow.repair-prepare` and `v2.shadow.repair-stage` in its Control work
capabilities. Control admits these assignments only for a Wave 2 enrollment
with the repair capability enabled and `CARRACK_V2_SHADOW_REPAIR_ENABLED=true`.
Repair uses the same pinned direct R2 route and lease, pressure, and spool
limits. The runner reopens the exact assigned historical source pin and stages
only the selected attempt-set revision.

For an independent custody gateway, configure only its distinct
custody_domain and custody_handoff_root. The selected-work runner publishes
the exact metadata-only handoff under its assigned task identity there. Offline
custody append and the two isolated drill commands consume that same
handoff; the offline signing seed, keyring and Google read credential are
separate bindings to their respective isolation units. Return their exact
canonical signed result.json under that task directory. Never copy an
executor private key, lease token, grant, or general-purpose credential into
the handoff. Control selects a bounded number of enrollments per executor;
the runner services other selected metadata/custody work concurrently while
serializing all local body work. Anchor handoffs have a two-hour Control
deadline and at most a 90-minute result wait; drill handoffs have a six-hour
deadline and at most a four-hour result wait. The exact task directory and
signed result protocol are unchanged. A timed-out handoff is retained as
historical evidence, not rebound to another task. Late evidence is reconciled
by Control, not the gateway.

The NixOS module exports one default-off service independent of V1 or recorder
units. Pin the binary package and configuration SHA-256. The pinned state_dir must
match the unit stateRoot and the configured roots must be readable/writable
only for their intended roles. No service restart
dependency is introduced. Writable paths must be limited to the dedicated
spool, pin custody and selected handoff roots; source snapshots and escrow
metadata remain read-only.
