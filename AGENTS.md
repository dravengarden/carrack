# AGENTS.md — Carrack

Carrack is a predominantly Rust monorepo for source-specific data acquisition,
deterministic transformation, Cloudflare-controlled R2 staging, verified local
materialization, and backup. Hyperliquid is one provider among many.

Normative requirements live in [`specs/`](specs/README.md); retained design
context and generic runbooks are indexed in [`docs/INDEX.md`](docs/INDEX.md).

## Boundaries

- `providers/<source>` owns source discovery, acquisition, parsing,
  transformation, lineage, quality rules, and versioned usage-batch layouts;
  provider crates must never import storage SDKs.
- `carrack-core` owns only source-neutral contracts shared across providers.
- `carrack-transfer` mirrors byte-identical raw objects between S3-compatible
  endpoints and materializes verified R2 raw mirrors locally without provider
  transformation semantics (see [raw transfer](specs/domains/transfer/raw-transfer.md)).
- `runtimes/carrack-download` is the bounded, source-neutral Go download data
  plane (single opaque object ref, exact ranges, byte ceilings, verified
  promote; no listing, scheduling, or lifecycle decisions; see
  [download](specs/domains/download.md)).
- Cloudflare Worker, D1, R2, and Cron own the always-available control plane;
  Hawk is an intermittently available materialization and backup node.
- Strategy research, features, backtests, execution, and performance belong in
  Corsair. Never place trading credentials or order execution in Carrack.

## Provider and transport invariants

- Add a compiled crate under `providers/<source>` (or driver under
  `runtimes/carrack-download/internal/drivers/<driver>`) only for a measured
  need; do not build runtime plugin systems.
- Preserve immutable source identity and timestamps; derived artifacts must be
  reproducible from pinned inputs and versioned transform identities.
- Semantic usage batches are distinct from physical packs; the replica planner
  may split or co-pack only within frozen layout boundaries and verified
  destination capabilities (see [layout](specs/domains/backup/layout-index-and-vfs.md)).
- **Direct R2-to-Hawk route**: Every R2-to-Hawk payload transfer must use
  Hawk's native direct route — never inherit an HTTP/SOCKS proxy, traverse a
  VPN/tunnel, use a Worker/DO/relay/SSH jump host, or fall back to them.
  Public-source drivers (e.g. Google Drive) may use reviewed proxy env. Control
  connections never carry dataset bodies.

## Control-plane and safety rules

- Sharded D1 is the authoritative catalog, command log, finite-task queue, and
  report store. R2 holds only deletable staged payloads and bounded telemetry in
  region-specific placement pools. Per-agent hibernatable DOs route
  notifications only; Hawk recovers via D1 sequence replay and HTTPS polling
  (see [control-plane](specs/domains/control-plane/protocol-and-leases.md)).
- Cloudflare is the sole lifecycle, placement, allowance-reservation, and
  retention authority. Executors never self-schedule, accept output, authorize
  transfers from delayed metrics, or delete production raw data. Checked
  integer planners must match natively and in Worker-Wasm.
- Deleting a paid executor writes a tombstone without cascading audit/receipt
  evidence. Paid executors must be `ephemeral` (finite self-delete deadline) or
  `persistent` (audited retirement); provisioning either requires approval.
- Real-time recorders store opaque WebSocket bytes without schema parsing;
  compression/upload runs separately at lower cgroup priority. Deployment units
  are independent — non-recorder releases must never restart active recorders;
  pre-GA replacement requires an audited gap record
  (see [releases](specs/architecture/releases.md) and
  [recording](specs/domains/providers/recording-and-sync.md)).
- Processing/deduplication never gates accepted raw preservation. Publication
  is immutable and idempotent; logical paths are `/carrack/<source>/{raw,derived}`.
- **EXTREME DANGER — `archive_encryption_keys`**: The per-archive V2
  encryption keyring in D1 is permanently append-only (`DROP TABLE`, `ALTER
  TABLE`, `DELETE`, `UPDATE` of immutable columns, `INSERT OR REPLACE`, or
  dropping its triggers causes irreversible loss of every encrypted cloud
  backup). Never author or approve any migration, script, or ad-hoc SQL that
  mutates or drops `archive_encryption_keys` or its triggers, and never include
  key rows in ordinary D1 diagnostic dumps.
- Secrets enter only through service environment or credential bindings — never
  pass credentials, VFS bearers, or signed URLs on argv or persist them in
  datasets, logs, manifests, or Git.

## Engineering rules

- Put normative Living Specs and design changes under [`specs/`](specs/README.md),
  keep docs reachable from [`docs/INDEX.md`](docs/INDEX.md), and run
  `just vasco-check` for spec/doc validation.
- Rust is the default language (Edition 2024, `unsafe_code = "forbid"`, strict
  Clippy). Approved exceptions: TypeScript for `apps/control-web` UI, and Go
  for `runtimes/carrack-download`. Cloudflare Worker logic
  must be Rust compiled to Wasm (generated wasm-bindgen JS is build plumbing
  only). Code, comments, commits, and docs are English-only.
- Follow [`docs/shared-crate-boundaries.md`](docs/shared-crate-boundaries.md),
  [`specs/architecture/shared-crate-boundaries.md`](specs/architecture/shared-crate-boundaries.md),
  and [`specs/architecture/storage-primitives.md`](specs/architecture/storage-primitives.md)
  before extracting or changing reusable public leaf crates (`just leaf-check`).
- Single-purpose Rust execution images must be scratch-based, statically
  linked, stripped, non-root, shell-free, and `<= 16 MiB` uncompressed.
- Run OpenTofu inside `nix develop` using the host-shared plugin cache
  (`CARRACK_OPENTOFU_PLUGIN_CACHE`), keep lock files versioned, and never
  enable the dependency-lock bypass.
- Run `nix develop -c just verify-compact` before committing; keep `sccache`
  opt-in until cross-worktree hit rates are proven on the active host.

## Operational approvals

- Keep deployment inventories, operational evidence and approvals outside the
  public tree. Never disclose approval contents or metadata.
- Verify explicit authorization before using a restricted cloud path. Apply
  the narrowest scope. Testing never authorizes production scale, non-public
  data, external sharing or relays.
