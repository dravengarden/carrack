import { defineSpecChange } from "vasco/dsl";

export default defineSpecChange({
  version: 1,
  id: "chg-s75s9g",
  title: "General transfer model and offsite backup",
  kind: "architecture",
  areas: ["architecture", "backup", "control-plane", "transfer"],
  targets: ["specs/domains/backup/offsite.md", "specs/architecture/releases.md", "specs/architecture/system.md", "specs/domains/transfer/raw-transfer.md"],
  created: "2026-12-17T00:31:10.997Z",
  approved: {
    digest: "sha256:894eee870f4206a7f99be397d8616b84ae19e6554f46274fb617cc4bbe526e62",
    blob: "5469937b841c6db58d17adb1f0780b7db12bbfa0",
    at: "2026-12-17T02:50:09.564Z",
    by: "draven",
  },
  amendments: [
    {
      reason: "Operator asked for a general collect, transfer and backup design with extensible sources, sinks and codecs",
      at: "2026-12-17T06:41:56.292Z",
      priorDigest: "sha256:894eee870f4206a7f99be397d8616b84ae19e6554f46274fb617cc4bbe526e62",
    },
  ],
});
