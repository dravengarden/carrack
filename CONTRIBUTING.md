# Contributing

Discuss substantial changes in an issue before opening a pull request.
Keep changes focused, document changed contracts, and include regression tests.
Follow [AGENTS.md](AGENTS.md) for architecture and engineering constraints.

Use the Nix development shell and run `just verify-compact` before committing.
Run `ops/check-docs-index`, `ops/check-public-hygiene`, and `just spec-check`
(when `vasco` is installed) for documentation, publication hygiene, and living
spec validation. See [docs/shared-crate-boundaries.md](docs/shared-crate-boundaries.md)
for reusable public crate boundaries. Keep credentials, private infrastructure
identifiers, and deployment-specific configuration out of commits, fixtures,
and logs.

Report security issues privately as described in [SECURITY.md](SECURITY.md).
