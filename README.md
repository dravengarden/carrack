# Carrack

Carrack is an open-source data acquisition, verified transfer, and backup
platform. Independent providers discover and acquire source data and produce
reproducible transformations, while shared transport components preserve
immutable bytes, provenance, and exact manifest membership.

## Architecture

- Composable Rust crates and a `carrack` CLI, with bounded Go download and
  checkpoint-transfer runtimes.
- A Cloudflare Workers control plane using Rust/Wasm, D1 catalogs, R2 staging,
  Cron, and capability-based executor placement. Authentication uses a
  pluggable `ControlAuthProvider`, including Cloudflare Access support.
- V2 encrypted backup and restore with verified packs, framed authenticated
  encryption, immutable receipts, and portable recovery.
- AI-safe transfer tuning through `carrack-transfer-profile/v1`, with
  validated parameter bounds and fail-closed configuration handling.

Providers live under `providers/`, shared contracts and engines under
`crates/`, applications under `apps/`, and finite data-plane executables
under `runtimes/` and provider-specific bridges.

## Quickstart

With Nix installed, enter the development environment and build locally:

```bash
nix develop
pnpm install --frozen-lockfile
cargo run --locked -p carrack -- --help
pnpm web:dev
```

No production credentials are needed to inspect the CLI or develop locally.
Configure deployment-specific resources and secrets separately; never commit
them.

## Verification

```bash
nix develop -c just verify-compact
nix develop -c ops/check-docs-index
nix develop -c ops/check-public-hygiene
```

See the [documentation index](docs/INDEX.md), [architecture V2 specification](docs/architecture-v2-spec.md),
[transfer platform](docs/transfer-platform.md), and
[transfer tuning design](docs/design/v2-transfer-tuning-config.md).

Contributions are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) and
[SECURITY.md](SECURITY.md). Carrack is licensed under the [MIT License](LICENSE).
