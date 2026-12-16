import { defineSpecChange } from "vasco/dsl";

export default defineSpecChange({
  version: 1,
  id: "chg-73n9dd",
  title: "Separate deployment assets from the public platform",
  kind: "ops",
  areas: [
    "architecture",
    "backup",
    "control-plane",
    "control-web",
    "infra",
    "telemetry",
    "transfer",
    "providers",
  ],
  targets: [
    "specs/architecture/system.md",
    "specs/architecture/releases.md",
    "specs/domains/control-web.md",
    "specs/domains/telemetry.md",
    "specs/domains/transfer/raw-transfer.md",
    "specs/domains/transfer/materialization-and-tuning.md",
    "specs/domains/control-plane/placement-and-catalog.md",
    "specs/domains/backup/data-plane-workers.md",
    "specs/domains/providers/chain-adapters.md",
    "specs/domains/providers/recording-and-sync.md",
  ],
  created: "2026-12-15T02:41:39.614Z",
});
