import { defineSpecChange } from "vasco/dsl";

export default defineSpecChange({
  version: 1,
  id: "chg-s75s9g",
  title: "General transfer model and offsite backup",
  kind: "architecture",
  areas: ["architecture", "backup", "control-plane", "transfer"],
  targets: [
    "specs/domains/backup/offsite.md",
    "specs/architecture/releases.md",
    "specs/architecture/system.md",
    "specs/domains/transfer/raw-transfer.md",
  ],
  created: "2026-12-17T00:31:10.997Z",
  approved: {
    digest: "sha256:479ece9b254b2c0fbed91a6f6777c8f5b10c1c1c1f39c89cec4f64dfc58a628e",
    blob: "4752e7a2804a035dd14aa8e6bdd240e2ed02c805",
    at: "2026-12-17T06:43:13.103Z",
    by: "draven <dravengarden@gmail.com>",
  },
  amendments: [
    {
      reason: "Operator asked for a general collect, transfer and backup design with extensible sources, sinks and codecs",
      at: "2026-12-17T06:41:56.292Z",
      priorDigest: "sha256:894eee870f4206a7f99be397d8616b84ae19e6554f46274fb617cc4bbe526e62",
    },
  ],
});
