import { defineSpecChange } from "vasco/dsl";

export default defineSpecChange({
  version: 1,
  id: "chg-s75s9g",
  title: "Lean offsite backup for unreplayable raw segments",
  kind: "architecture",
  areas: ["backup", "control-plane"],
  targets: ["specs/domains/backup/offsite.md", "specs/architecture/releases.md"],
  created: "2026-12-17T00:31:10.997Z",
  approved: {
    digest: "sha256:894eee870f4206a7f99be397d8616b84ae19e6554f46274fb617cc4bbe526e62",
    blob: "5469937b841c6db58d17adb1f0780b7db12bbfa0",
    at: "2026-12-17T02:50:09.564Z",
    by: "draven",
  },
});
