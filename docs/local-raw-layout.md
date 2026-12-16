---
description: "Read the OpenZFS layout, source identity and verification rules before materializing raw data or building generations."
---

# Local raw data layout

Hawk stores durable raw datasets on the OpenZFS dataset mounted at
`${ZFS_STORAGE_ROOT}`. The physical layout separates the data domain from each
stable upstream source identity. Set `ZFS_STORAGE_ROOT` to the OpenZFS mount
and `CARRACK_DATA_ROOT` to the dedicated Carrack dataset mounted beneath it
(not the former PM1735 storage volume):

```text
${CARRACK_DATA_ROOT}/raw/
└── <data-domain>/
    └── sources/
        └── <source-id>/
            └── <source-relative-key>
```

The Hyperliquid tree is currently:

```text
${CARRACK_DATA_ROOT}/raw/hyperliquid/
└── sources/
    ├── hyperliquid-archive/
    │   └── asset_ctxs/...
    └── hydromancer-reservoir/
        ├── by_dex/...
        └── global/...
```

`hyperliquid` is the data domain, not an assertion that every source is
official. A source ID is a stable provenance boundary. For S3 datasets it is
normally the upstream bucket or dataset identity, and every path below it
preserves the source-relative object key. Future official archives, node
exports, APIs, and third-party datasets receive separate source roots; they do
not merge with or rewrite an existing source.

Only immutable or append-only raw object bodies belong below `raw/`. Transfer
state, partial files, manifests, logs, and verification reports stay outside
the raw tree. A migration or synchronization is accepted only after exact
membership, size, and full SHA-256 verification against a frozen manifest.
Materialization queue configuration pins the expected mountpoint, OpenZFS
dataset source, and filesystem type. The controller verifies that identity with
`findmnt` before creating state or starting a materializer, so a missing mount
cannot silently redirect raw writes to the Hawk system disk.

## PM1735 to OpenZFS migration

The 2026-07-21 migration copied the previously verified Hyperliquid raw mirror
from `<former-PM1735-mount>/carrack/raw/sources` into the layout above. Its
private run evidence is under
`runs/local-migration/pm1735-to-openzfs-20260721/` and records 135,376 objects,
470,946,667,902 bytes, and an exact SHA-256 object-set verification. The old
PM1735 raw tree was deleted only after that gate passed. The retained
compression-rewrite rollback point is the ZFS snapshot
`nvme0/data@zstd1-rewrite-complete-20260721`. The raw tree was subsequently
moved into its own `nvme0/carrack` dataset. Its canonical mount is
`${CARRACK_DATA_ROOT}`. The temporary former-path compatibility symlink
was removed on 2026-07-22 after active references and open handles were ruled
out; immutable historical evidence retains the former path as recorded text.

## OpenZFS compression

The `nvme0` pool sets `compression=zstd-1` as its local default. The dedicated
`nvme0/carrack` dataset uses `recordsize=1M`, `primarycache=metadata`,
`atime=off`, and `sync=standard` for the large, predominantly sequential raw
data workload. New datasets should inherit the pool default unless a measured
workload justifies an explicit override.

On 2026-07-21, every allocated block in `nvme0/data` was rewritten from LZ4 to
Zstd-1 with logical birth times preserved. Before removing the LZ4 rollback
snapshots, verification compared a frozen pre-rewrite snapshot with the live
dataset and found exact equality for 396,835 file-content SHA-256 records and
411,523 filesystem metadata records. The post-rewrite baseline is
`nvme0/data@zstd1-rewrite-complete-20260721`. The later dataset split was
verified with a full source-to-destination checksum comparison and is retained
as `nvme0/carrack@dataset-split-20260721`.

## Exploratory generation boundary

The source-neutral CLI can freeze an explicitly enumerated raw file set as an
exploratory generation:

```bash
carrack generation-build \
  --spec <generation-spec.json> \
  --output "${CARRACK_DATA_ROOT}/generations/<generation-id>/manifest.json"
```

The builder refuses directory discovery, unsafe or duplicate paths, symlinks,
non-regular files, and existing output files. It records sorted relative paths,
byte lengths, SHA-256 digests, event intervals, schema identities, knowledge
cutoff, and code dirty state; the physical source root is excluded from the
portable manifest. This generic builder proves membership and byte identity
only and can emit only `exploratory`. Provider-specific decode, deduplication,
availability-time, reconciliation, and quality gates must exist before a
separate provider-owned path may emit `qualified`.

The first Hawk manifest freezes 93 May 2026 artifacts: 31 Hyperliquid perp-fill
files, 31 one-second candle files, and 31 official asset-context files. Corsair
may consume it only with an explicit exploratory opt-in. It is not promotion
evidence.

Compact provider plans use `hyperliquid-generation-plan/v1`. The planner owns
the daily partition rules, requires every requested day, records the fills
schema transition on 2026-03-21, validates every order-book member, and expands
the request into an explicit `carrack-generation-build/v1` file before
any bytes are hashed. Directory discovery therefore happens only during the
reviewable planning step; immutable manifest membership remains explicit.

The current extended exploratory generations are:

| Generation | Window | Datasets | Files | Bytes |
|---|---|---|---:|---:|
| `hyperliquid-raw-bootstrap-complete-2026h1` | 2026-01-01 through 2026-06-29 | contexts, fills, 1s candles, 1m order book | 34,020 | 67,477,387,286 |
| `hyperliquid-raw-bootstrap-long-history-through-2026h1` | 2025-08-01 through 2026-06-29 | contexts, fills, 1s candles | 999 | 121,576,311,346 |
| `hyperliquid-spot-development-through-2026-04` | 2025-12-15 through 2026-04-30 | spot fills, 1m spot order book | 36,005 | 4,898,531,886 |
| `hyperliquid-spot-development-through-2026-05` | 2025-12-15 through 2026-05-31 | spot fills, 1m spot order book | 41,598 | 6,182,941,928 |

The long-history generation intentionally excludes the order book because its
continuous local coverage starts on 2025-12-15. Neither generation is
provider-qualified. The spot development generation uses distinct spot schema
identities and is likewise exploratory rather than promotion evidence.
