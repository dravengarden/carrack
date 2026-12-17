set shell := ["bash", "-euo", "pipefail", "-c"]

default: verify

toolchain-check:
    required="$(cargo metadata --no-deps --format-version 1 | jq -r '.packages[] | select(.name == "carrack") | .rust_version')"; actual="$(rustc --version --verbose | awk '/^release:/ { print $2 }')"; test "$required" = "$actual" || { echo "rust-version $required does not match pinned rustc $actual" >&2; exit 1; }

identity-check:
    metadata="$(cargo metadata --no-deps --format-version 1)"; actual="$(jq -r '[.packages[].name] | sort | join(" ")' <<<"$metadata")"; test "$actual" = "carrack carrack-agent carrack-aliyun-drive-protocol carrack-backup-contract carrack-backup-index carrack-backup-layout carrack-backup-pack carrack-backup-vfs carrack-byte-mover-worker carrack-catalog-replica carrack-cf-data-plane carrack-cloud-drive carrack-cloud-drive-aliyun carrack-cloud-drive-credentials carrack-control-worker carrack-core carrack-crypto-worker carrack-exact-stream carrack-gdrive-resumable carrack-lightsail-allowance-observer carrack-offsite carrack-offsite-worker carrack-range-transfer carrack-recorder carrack-s3-create-only carrack-transfer carrack-transfer-contract hyperliquid-provider pumpfun-provider telemetry-spool"

backup-contract-check:
    cargo check -p carrack-backup-layout --target wasm32-unknown-unknown --locked
    cargo check -p carrack-backup-index --target wasm32-unknown-unknown --no-default-features --locked
    cargo check -p carrack-backup-pack --target wasm32-unknown-unknown --no-default-features --locked
    cargo check -p carrack-backup-vfs --target wasm32-unknown-unknown --locked
    cargo check -p carrack-backup-contract --target wasm32-unknown-unknown --no-default-features --locked
    cargo check -p carrack-backup-contract --features compiler --locked
    node ops/check-carrenc1-webcrypto.mjs

web-install:
    pnpm install --frozen-lockfile

web-check: web-install
    pnpm web:format:check
    pnpm web:lint
    pnpm web:check
    pnpm web:test
    pnpm web:build
    ops/check-control-web-build

control-check: web-install
    cargo check -p carrack-cf-data-plane --target wasm32-unknown-unknown --locked
    cargo check -p carrack-control-worker --target wasm32-unknown-unknown --locked
    cargo check -p carrack-crypto-worker --target wasm32-unknown-unknown --locked
    cargo check -p carrack-byte-mover-worker --target wasm32-unknown-unknown --locked
    cargo clippy -p carrack-offsite-worker --target wasm32-unknown-unknown --locked
    ops/check-offsite-worker
    ops/check-control-lifecycle-sqlite
    python3 ops/check-control-hot-queries.py
    ops/check-backup-authority-sqlite
    ops/check-v2-phase1-canary-sqlite
    ops/check-v2-phase1-sqlite
    ops/check-v2-phase2a-sqlite
    ops/check-v2-phase2a-linearized-delete-sqlite
    ops/check-d1-lifecycle-contract
    ops/check-catalog-raw-transfer-policy-drain
    ops/check-control-rust-runtime
    pnpm control:format:check
    pnpm control:lint
    pnpm control:check
    pnpm control:test

# Local Workerd/SQLite/CLI Wave 1 and Wave 2 integration; all fixtures are synthetic.
v2-dual-run-check: web-install
    ops/check-v2-dual-run-integrated-worker

container-doctor:
    ops/container-doctor

container-prepare:
    ops/prepare-catalog-container

container-build: container-doctor container-prepare
    docker build --file Dockerfile.catalog-scan --tag carrack/catalog-scan:local .

container-smoke: container-build
    ops/check-catalog-container

catalog-transfer-container-prepare:
    ops/prepare-catalog-transfer-container

catalog-transfer-container-build: container-doctor catalog-transfer-container-prepare
    docker build --file Dockerfile.catalog-transfer-plan --tag carrack/catalog-transfer-plan:local .

catalog-transfer-container-smoke: catalog-transfer-container-build
    ops/check-catalog-transfer-container

lightsail-rust-worker-prepare:
    ops/prepare-lightsail-rust-worker

fmt:
    cargo fmt --all
    gofmt -w go/carrack-transfer runtimes/carrack-download
    nixfmt flake.nix

check-format:
    cargo fmt --all --check
    nixfmt --check flake.nix
    tofu fmt -check -recursive infra/opentofu
    test -z "$(gofmt -l go/carrack-transfer runtimes/carrack-download)"

transfer-go-check:
    cd go/carrack-transfer && go test ./...
    cd go/carrack-transfer && go vet ./...

download-go-check:
    cd runtimes/carrack-download && go test ./...
    cd runtimes/carrack-download && go vet ./...

go-check: transfer-go-check download-go-check

machines-check:
    bash machines/check

ops-check:
    shellcheck ops/check-v2-phase1-fence-worker ops/check-v2-phase1-generation-worker ops/check-v2-dual-run-integrated-worker ops/check-v2-dual-run-repair-worker ops/check-crypto-v4-memory ops/check-offsite-worker
    node --check ops/check-crypto-v4-memory.cjs
    node --check ops/check-offsite-worker-e2e.cjs
    shellcheck ops/check-leaf-crates ops/test-public-hygiene ops/check-public-hygiene ops/check-control-deploy-config ops/check-control-production-source-config ops/check-control-web-build ops/check-catalog-raw-transfer-policy-drain ops/check-cf-data-plane-production-config
    shellcheck ops/check-executor-billing-rules
    shellcheck ops/lib.sh ops/container-doctor ops/check-docs-index ops/prepare-catalog-container ops/check-catalog-container ops/prepare-catalog-transfer-container ops/check-catalog-transfer-container ops/prepare-lightsail-rust-worker ops/prepare-control-container-config ops/check-control-container-config ops/tofu-plan ops/tofu-apply ops/tofu-destroy ops/check-control-lifecycle-sqlite ops/check-backup-authority-sqlite ops/check-v2-phase1-sqlite ops/check-v2-phase2a-sqlite ops/check-v2-phase2a-linearized-delete-sqlite ops/check-d1-lifecycle-contract ops/check-control-rust-runtime ops/check-cf-backup-data-plane-workers ops/check-control-parity-access-plan ops/check-control-parity-bootstrap ops/check-control-parity-access ops/check-hawk-materialization-queue-module ops/check-circuit-breaker ops/check-lightsail-billing ops/check-lightsail-fleet ops/check-lightsail-fleet-billing ops/control-hawk-materialization-queue ops/aws-lightsail-inventory ops/inventory-s3-prefix ops/inventory-r2-prefix ops/mirror-s3-manifest-to-r2 ops/test-minio ops/test-rust-transfer-worker-minio ops/test-s3-compatible ops/test-r2 ops/benchmark-r2-path ops/benchmark-r2-range-get ops/benchmark-r2-multi-object ops/benchmark-r2-locations ops/cleanup-r2-test ops/with-r2-credentials ops/materialize-s3-ledger ops/verify-local-materialization ops/check-rust-fleet-fixtures
    ops/check-public-hygiene
    ops/test-public-hygiene
    ops/check-control-container-config
    ops/check-control-production-source-config
    ops/check-cf-data-plane-production-config
    ops/check-hawk-materialization-queue-module
    ops/check-rust-fleet-fixtures
    CLOUDFLARE_ACCOUNT_ID=0123456789abcdef0123456789abcdef CARRACK_PARITY_DOMAIN=carrack-control-rust-parity.example.com CARRACK_PARITY_ALLOWED_EMAIL=operator@example.com ops/check-control-parity-access-plan ops/testdata/control-parity-access-plan-create.json ops/testdata/control-parity-access-plan-create.json >/dev/null
    ! CLOUDFLARE_ACCOUNT_ID=0123456789abcdef0123456789abcdef CARRACK_PARITY_DOMAIN=carrack-control-rust-parity.example.com CARRACK_PARITY_ALLOWED_EMAIL=operator@example.com ops/check-control-parity-access-plan ops/testdata/control-parity-access-plan-update.json ops/testdata/control-parity-access-plan-update.json >/dev/null 2>&1
    jq empty config/*/*.json ops/example-approval.json ops/example-fleet.json contracts/backup/carrenc1-golden-vectors-v1.json
    ops/check-executor-billing-rules

opentofu-cache-check:
    test -n "${TF_PLUGIN_CACHE_DIR:-}" || { echo "TF_PLUGIN_CACHE_DIR is missing; enter the Carrack Nix development shell" >&2; exit 1; }
    case "$TF_PLUGIN_CACHE_DIR" in /*) ;; *) echo "TF_PLUGIN_CACHE_DIR must be absolute" >&2; exit 1;; esac
    test -d "$TF_PLUGIN_CACHE_DIR" || { echo "TF_PLUGIN_CACHE_DIR does not exist" >&2; exit 1; }
    case "$TF_PLUGIN_CACHE_DIR/" in "$PWD"/*) echo "TF_PLUGIN_CACHE_DIR must be shared outside the worktree" >&2; exit 1;; esac
    test -z "${TF_PLUGIN_CACHE_MAY_BREAK_DEPENDENCY_LOCK_FILE:-}" || { echo "dependency-lock bypass is forbidden" >&2; exit 1; }

infra-check: opentofu-cache-check
    for module in infra/opentofu/modules/*; do tofu -chdir="$module" init -lockfile=readonly -backend=false -input=false >/dev/null; tofu -chdir="$module" validate; done

docs-index-check:
    ops/check-docs-index

spec-check:
    @if command -v vasco >/dev/null 2>&1; then tmp="$(mktemp)"; trap 'rm -f -- "$tmp"' EXIT; vasco spec check --json >"$tmp"; jq -e '.ok == true' "$tmp" >/dev/null; printf 'vasco spec ok (changes=%s, living=%s)\n' "$(jq -r '.index.changes | length' "$tmp")" "$(jq -r '.index.livingSpecs | length' "$tmp")"; elif [ "${CI:-}" = "1" ] || [ "${CI:-}" = "true" ] || [ "${CARRACK_REQUIRE_VASCO:-}" = "1" ]; then echo "vasco is required in CI/strict mode for spec-check" >&2; exit 1; else echo "vasco not installed; skipping spec-check (set CARRACK_REQUIRE_VASCO=1 to enforce)"; fi

vasco-check:
    vasco check --strict --require-specs --allow-warning=STALE_CHANGE

leaf-check:
    ops/check-leaf-crates

test-minio:
    ops/test-minio

test-rust-worker-minio:
    ops/test-rust-transfer-worker-minio

lint:
    cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

dependencies:
    cargo deny check
    cargo machete --with-metadata

test:
    cargo test --workspace --all-features --locked

test-fast:
    cargo nextest run --workspace --all-features --locked

check-fast:
    cargo check --workspace --all-targets --all-features --locked

# Use the shared compiler cache for clean or batch builds. Interactive Cargo
# commands intentionally keep rustc incremental state for the edit loop.
build-cached:
    RUSTC_WRAPPER=sccache CARGO_INCREMENTAL=0 cargo build --workspace --all-targets --all-features --locked

# Run the complete quality gate without growing workspace incremental caches.
# sccache stays opt-in until cross-worktree Rust cache hits are proven locally.
verify-compact:
    CARGO_INCREMENTAL=0 just verify

cache-stats:
    sccache --show-stats

# Whole-target cleanup is reserved for an inactive checkout. Cargo owns the
# exact generated-file set, so this avoids a partial cleaner that leaves the
# dominant incremental directory behind.
cache-usage:
    @if test -d target; then du -sh target; else echo "target: absent"; fi

cache-clean-dry:
    cargo clean --dry-run

cache-clean:
    cargo clean

build:
    cargo build --workspace --all-features --locked

release-package-check:
    nix build .#carrack-agent .#carrack-hawk-catalog-sync .#carrack-realtime-recorder .#carrack-v2-backup-runner --no-link

verify: toolchain-check identity-check backup-contract-check check-format go-check machines-check docs-index-check vasco-check leaf-check ops-check infra-check lint dependencies test build control-check v2-dual-run-check web-check release-package-check
