import { defineSpecChange } from "vasco/dsl";

export default defineSpecChange({
  version: 1,
  id: "chg-s75s9g",
  title: "Simplify V2 backup: Cloudflare authority and one recovery root",
  kind: "architecture",
  areas: ["backup", "control-plane"],
  targets: [
    "specs/domains/backup/shadow-dual-run.md",
    "specs/domains/backup/authority-and-retention.md",
    "specs/domains/backup/providers-and-recovery.md",
    "specs/domains/backup/format-and-encryption.md",
    "specs/domains/backup/data-plane-workers.md",
    "specs/domains/control-plane/placement-and-catalog.md",
    "specs/architecture/releases.md",
  ],
  created: "2026-12-17T00:31:10.997Z",
});
