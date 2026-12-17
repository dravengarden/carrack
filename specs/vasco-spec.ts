import { defineSpecConfig } from "vasco/dsl";

export default defineSpecConfig({
  version: 1,
  visibility: "public",
  bloatLimits: { maxLines: 300, maxReqs: 25 },
  areas: {
    architecture: {
      paths: ["crates/carrack-core/**", "apps/carrack/**"],
      specs: ["specs/architecture/system.md", "specs/decisions/"],
      requireSpec: true,
    },
    "storage-primitives": {
      paths: [
        "crates/carrack-exact-stream/**",
        "crates/carrack-s3-create-only/**",
        "crates/carrack-gdrive-resumable/**",
        "crates/carrack-aliyun-drive-protocol/**",
        "crates/carrack-range-transfer/**",
      ],
      specs: [
        "specs/architecture/shared-crate-boundaries.md",
        "specs/architecture/storage-primitives.md",
      ],
      requireSpec: true,
    },
    "control-plane": {
      paths: [
        "apps/control-worker/**",
        "apps/carrack-agent/**",
        "crates/carrack-catalog-replica/**",
        "crates/lightsail-allowance-observer/**",
        "config/catalogs/**",
        "config/carrack-agent/**",
        "config/executor-billing/**",
        "config/executor-providers/**",
      ],
      specs: ["specs/domains/control-plane/"],
      requireSpec: true,
    },
    "control-web": {
      paths: ["apps/control-web/**"],
      specs: ["specs/domains/control-web.md"],
      requireSpec: true,
    },
    download: {
      paths: ["runtimes/carrack-download/**"],
      specs: ["specs/domains/download.md"],
      requireSpec: true,
    },
    transfer: {
      paths: [
        "crates/carrack-transfer/**",
        "crates/carrack-transfer-contract/**",
        "go/carrack-transfer/**",
        "contracts/transfer/**",
        "config/hawk-materialization/**",
        "config/hawk-materializer/**",
      ],
      specs: ["specs/domains/transfer/"],
      requireSpec: true,
    },
    backup: {
      paths: [
        "apps/byte-mover-worker/**",
        "apps/crypto-worker/**",
        "apps/offsite-worker/**",
        "crates/carrack-cf-data-plane/**",
        "crates/carrack-backup-contract/**",
        "crates/carrack-backup-index/**",
        "crates/carrack-backup-layout/**",
        "crates/carrack-backup-pack/**",
        "crates/carrack-backup-vfs/**",
        "crates/carrack-cloud-drive/**",
        "crates/carrack-offsite/**",
        "crates/carrack-cloud-drive-aliyun/**",
        "crates/carrack-cloud-drive-credentials/**",
        "contracts/backup/**",
      ],
      specs: ["specs/domains/backup/"],
      requireSpec: true,
    },
    providers: {
      paths: [
        "providers/**",
        "crates/carrack-recorder/**",
        "config/realtime-recorder/**",
      ],
      specs: ["specs/domains/providers/"],
      requireSpec: true,
    },
    telemetry: {
      paths: ["crates/telemetry-spool/**", "config/telemetry-spool/**"],
      specs: ["specs/domains/telemetry.md"],
      requireSpec: true,
    },
    infra: {
      paths: [
        "infra/**",
        "nix/**",
        "machines/**",
        "ops/**",
        "scripts/**",
        "config/deployments/**",
        "flake.nix",
        "flake.lock",
        "justfile",
      ],
      specs: ["specs/architecture/releases.md"],
      requireSpec: true,
    },
  },
});
