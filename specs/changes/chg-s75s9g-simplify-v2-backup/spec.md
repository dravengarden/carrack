# Lean offsite backup for unreplayable raw segments

Status: design draft for operator approval. No code or production change has
been made.

## Context

Carrack is operated by one person. The goal is one encrypted copy of the data
that cannot be downloaded again, stored outside Cloudflare and the Hawk host,
and restorable with one key.

The existing V2 shadow lane (103 tables, 544 triggers) was built for mutually
distrusting parties. It committed one 15 MB generation and then stopped behind
several independent gates: daily dual custody, a 36 h keyring audit, a drill
hold, a source hold that also blocks temporary cleanup, a one-day capacity
observation and a fixed 30-day campaign. Removing the gates one by one touches
most of that schema. This change adds a small separate lane and freezes the
old one.

### Scope

Only the two Hyperliquid realtime streams. Production D1 on 2026-12-17:

| Fact | Value |
| --- | --- |
| Accepted segments | 74,511, about 326 GB compressed |
| Retired from R2 (before 2026-11-19); Hawk holds the only recorded copy | about 58,400 segments, 285 GB |
| Accepted later, not retired, so expected in both R2 and Hawk | about 16,200 segments, 41 GB |
| Growth | about 1.1 GB/day compressed |
| Largest segment | 7.0 MB compressed, 33.7 MB uncompressed |

The split is derived from the last retirement decision in D1; R2 was not
listed. Data that a provider still serves (archives, Sui checkpoints) is out of
scope. Realtime data older than these streams is inventoried in step 4.

### Outcomes

| Event | Outcome |
| --- | --- |
| Hawk lost | Nothing already backed up is lost; restore from Google |
| Cloudflare account lost | Restore with the key and the Google files |
| Google file lost or damaged | Detected by a re-read, then rebuilt from raw |
| Operator's key copy lost, Cloudflare healthy | New key; every bundle is rebuilt from raw |
| Every copy of the key lost and raw lost | Unrecoverable; accepted |
| Key leaked | Anyone who also has the files can read them; accepted |
| Cloudflare account compromised | Attacker can read and delete the Google copy; raw on Hawk remains; accepted |

## Options & Trade-offs

| Option | Decision |
| --- | --- |
| Remove the gates from the old lane | Rejected. Hidden gates across many triggers, immutable enrollments and a singleton campaign. |
| Run a standard tool such as restic or rclone crypt on Hawk | Rejected. Simplest to write, but daily backup would depend on Hawk and the key would live there. |
| New small lane in the existing Workers | **Chosen.** Reuses CARRENC1 and the Google uploader; three tables. |
| One archive key derived from a root | Rejected. One key is enough; the new lane does not use the old key tables, where `key_id` is unique. |
| Chained generations with signed markers | Rejected. Each bundle describes itself, so one bad bundle cannot hide another. |

## Decision & Invariants

### D1. Cloudflare decides, one key encrypts

D1 is the only authority on what is backed up. No other host signs,
acknowledges or audits anything.

The key is 32 random bytes used directly as the CARRENC1 master key. Its text
form is `carrack-key-<number>-<base32 of the bytes and a 4-byte checksum>`.

- The operator runs `carrack offsite key new` on a trusted machine, saves the
  text in a password manager, and pastes it **from there** into
  `wrangler secret put`. Later the on-device Cardea Vault holds a second copy.
- `carrack offsite key check` reads the key from a prompt and compares its
  `key_id` fingerprint with the one the Crypto Worker reports. The lane cannot
  be enabled until the operator confirms that fingerprint for the key number.
- A Worker secret cannot be read back. Cloudflare can use the key but cannot
  return it, so the operator's copy is the only one that can restore without
  Cloudflare. Keep it in two places, readable without Cloudflare or Cardea
  being online and surviving a lost phone.
- Keys are numbered and never deleted. Rotation adds number `n+1` for new
  bundles; old bundles stay readable with their own key.
- The key never appears in argv, logs, chat, Git, D1 or a response. Agents do
  not run the create or paste step.

### D2. A bundle is self-contained

A bundle is one CARRENC1 file whose plaintext is a tar:

- first entry `MANIFEST.json`: format version, stream, bundle sequence, and for
  each segment its receipt key, file name, sizes, compressed and uncompressed
  SHA-256;
- then the `.carrack-segment.zst` files.

Plaintext is at most 32 MiB, normally about 10 segments, and never below the
largest segment. A bundle is planned when a stream has enough pending bytes or
its oldest pending segment is 24 h old.

Each stream numbers its bundles 1, 2, 3 without gaps. The number and members
never change after planning. Building is deterministic, so rebuilding a bundle
with the same members, stored bytes and key gives the same file. The Google
name is `<stream>-<sequence>-a<attempt>.tar.carrenc1`.

### D3. One short pipeline

| State | Work | Where |
| --- | --- | --- |
| `planned` | Pick segments and fix the member list | Control |
| `sealed` | Read members from R2, check SHA-256, build the tar in memory, encrypt, decrypt once to self-check, write one ciphertext object | Crypto Worker |
| `uploaded` | Copy it to Google create-only and check size and checksum | Byte Mover |
| `verified` | Download the whole file from Google and match its SHA-256 | Byte Mover |

Only `verified` counts as backed up. Each step runs from the existing minute
cron under a short lease. Retry keeps the sequence but uses a new attempt number, R2 key and
Google name. An ambiguous result is treated as failed; a possible duplicate
in Google is harmless and is never deleted automatically. Results from an
expired attempt are ignored.

Worker calls use the existing signed-grant mechanism with new grant kinds that
bind the bundle, attempt, exact objects, key number and deadline. Crypto Worker
gets read access to the raw bucket and never holds Google credentials. Byte
Mover never holds the key.

### D4. Tables

| Table | Content |
| --- | --- |
| `offsite_streams` | stream, enabled, next sequence, Google folder |
| `offsite_bundles` | stream, sequence, state, attempt, lease, ciphertext identity, key number and `key_id`, Google file ID, last error, created and verified times |
| `offsite_members` | stream, receipt key, bundle; unique per segment; optional temporary source object |

Segment identity stays in `segment_stream_receipts` and is not copied. The lane
does not read or write any `v2_shadow_*` table, the old key tables, source
holds, drills, campaigns or audits.

### D5. Temporary files expire by themselves

The only temporary objects are one ciphertext object per bundle attempt and,
during backfill, re-uploaded segments. They live under the dedicated prefix
`offsite/` in the V2 buckets, where an R2 lifecycle rule deletes them after 7
days. There is no retirement workflow. An object that expires too early is
rebuilt from raw, which this lane never deletes.

### D6. Backfill from Hawk

Segments already retired from R2 exist on Hawk as decoded files. A bounded
`carrack offsite backfill` command on Hawk:

1. asks Control for segments whose raw object is gone;
2. checks each local file against the uncompressed SHA-256 in D1;
3. compresses it again and uploads it by the direct R2 route to the temporary
   prefix, reporting the new compressed SHA-256.

The normal pipeline then bundles them; the manifest records the bytes actually
stored and the original uncompressed SHA-256. Hawk never receives the key. A
missing or mismatching file is reported by name and never skipped silently.
Live data keeps priority. At 20 GB/day the backfill takes about two weeks.

### D7. Restore needs only the key and the files

1. Download the Google folder with a browser or rclone using the owner's own
   login. The app's `drive.file` permission is not needed.
2. Run `carrack offsite restore <folder> <output>` and paste the key.

The command works offline. It recognises bundles by content, not name, checks
every hash, skips damaged files and duplicates, and continues. It writes both
streams' segments and a report of missing sequence numbers and damaged files.
Without Cloudflare it cannot know about bundles missing after the highest
sequence present, and the report says so.

The Google account needs a recovery method that does not depend on a mailbox or
domain in the same Cloudflare account.

### D8. Checks and repair

- Every verified bundle is fully read from Google again at least every 90 days,
  oldest first.
- Lost or damaged: alert, then return the bundle to `planned` with the same
  members and a new attempt. If raw is gone from R2, use D6.
- Once a year, and before the lane is trusted, the operator restores a sample
  by D7 with the key from their own store.

A failed check never stops other bundles.

### D9. Alerts and limits

Use the existing alert channel, once per condition, naming the stream, bundle,
state and last error:

- a segment is not `verified` 36 h after acceptance (backfill excluded);
- one bundle failed 5 times;
- a re-read failed or is more than 7 days overdue;
- backfill made no progress for 24 h while enabled;
- Google storage is above 90 percent.

Limits are one enable switch, a daily upload byte limit and a maximum number
of bundles in flight. Reaching the daily limit delays work; it does not need an
operator to resume it.

Google token refresh still runs from a timer on Hawk. If Hawk is down, uploads
pause and the first alert fires; raw data stays in R2 meanwhile.

### D10. Raw data is never deleted

This lane grants no permission to delete or release anything in R2, on Hawk or
in Google. The existing source hold stays. Using `verified` as a condition for
freeing raw space needs a separate approved change.

## Migration / Compatibility

| Step | Work | Continue when |
| --- | --- | --- |
| 1 | Local and test-bucket proof of one 32 MiB bundle: Worker memory, CPU time and Google upload | Fits with margin; otherwise lower the limit to 16 MiB |
| 2 | Tables, pipeline, restore command and alerts, deployed disabled. Operator creates the key, confirms Google has at least 1 TB free and approves the lifecycle rule and bucket binding | Fingerprint confirmed |
| 3 | Enable one stream, then both | A manual D7 restore matches, and 7 days pass without a stall |
| 4 | Inventory Hawk against D1, then backfill | All accepted segments `verified` or listed as missing |
| 5 | Keep the old lane frozen. Later and separately: remove its tables and code, its temporary R2 files and the ZFS snapshot | Operator approves each deletion |

- The migration only adds tables. `archive_encryption_keys`, V1 tables and old
  V2 evidence are not changed.
- Rollback is turning the switch off. Verified bundles stay restorable without
  the lane.
- Old-lane admission is turned off before step 3 so both lanes do not share the
  Google account at the same time. Its specs stay valid until its removal.
- Expected Google use is about 330 GB after backfill and 400 GB more per year.

## Delta

### ADDED req-ec9tjs: Only fully read-back bundles count as backed up

The offsite lane must move each bundle through planned, sealed, uploaded and
verified. A bundle is verified only after the complete Google file has been
read and matches the sealed ciphertext SHA-256. Each accepted segment belongs
to exactly one bundle. Late results from an expired attempt must not change
state.

- Verified-by: `manual:S3 local pipeline tests cover retry, expired attempt, ambiguous upload and checksum mismatch at every state.`

### ADDED req-bsn000: Offsite bundles are self-describing and bounded

Each bundle is one CARRENC1 file holding a deterministic tar whose manifest
comes first and lists every member's identity and hashes. Plaintext is at most
32 MiB. Sequence numbers are gapless per stream, and members never change after
planning.

- Verified-by: `manual:S1 golden test rebuilds an identical bundle and a production-size bundle fits Worker limits.`

### ADDED req-17w2nf: One numbered key restores without Cloudflare

The operator's key text plus downloaded bundle files must be sufficient to
restore offline. Restore must report and skip damaged bundles, report sequence
gaps, and state that missing newest bundles cannot be detected. The lane must
not be enabled before the operator confirms the current key fingerprint. Old
key numbers must remain usable. Key material must not reach argv, logs, D1,
Git or responses.

- Verified-by: `manual:S3 operator restore on a machine without Cloudflare access, including one damaged and one missing bundle.`

### ADDED req-bwq5wd: Offsite backup never authorizes raw deletion

The lane must not delete or release raw data, source holds or Google files.
Only objects under its temporary R2 prefix expire, by lifecycle rule, and any
of them can be rebuilt from raw.

- Verified-by: `manual:S2 review of grants, bindings and lifecycle prefix shows no delete path outside the temporary prefix.`

### ADDED req-fck563: Offsite stalls are visible and not self-inflicted

Drills, audits, custody receipts, old-lane state and source holds must never
gate the lane. Accepted live segments unverified after 36 h, repeated bundle
failures, failed or overdue re-reads, stalled backfill and low Google space
must alert with the blocking step.

- Verified-by: `manual:S3 each alert condition fires once in a local test, and a source hold does not block a bundle.`

### ADDED req-n8f68r: Backfill proves local bytes before upload

Backfill must match each Hawk file to the accepted uncompressed SHA-256 before
upload, use the direct R2 route, never receive the key, and list missing or
mismatching segments.

- Verified-by: `manual:S4 backfill test with a corrupt and a missing local file.`

## Verification

Implementation replaces the `manual:` anchors above with test anchors where a
test exists. The change closes only after step 4; step 5 is separate.
