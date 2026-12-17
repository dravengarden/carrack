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
most of that schema. This change adds one small separate Worker and freezes
the old lane.

### Scope

Only the two Hyperliquid realtime streams. Production D1 on 2026-12-17:

| Fact | Value |
| --- | --- |
| Segments recorded in `segment_stream_receipts` | 74,511, about 326 GB compressed |
| Recorded before 2026-11-19 and retired from R2; Hawk holds the only recorded copy | about 58,400 segments, 285 GB |
| Recorded later, expected to still be in R2 | about 16,200 segments, 41 GB |
| Growth | about 1.1 GB/day compressed |
| Largest segment | 7.0 MB compressed, 33.7 MB uncompressed |

The split is derived from the last retirement decision in D1; R2 was not
listed. Data that a provider still serves (archives, Sui checkpoints) is out of
scope. Realtime data older than these streams is inventoried in step 4.

### Outcomes

| Event | Outcome |
| --- | --- |
| Hawk lost | Verified bundles restore from Google; new data keeps being backed up |
| Cloudflare account lost | Restore with the key and the Google files |
| Google file lost or damaged | Detected by a re-read, then rebuilt from raw |
| Operator's key copy lost, Cloudflare healthy | New key; every bundle is rebuilt from raw |
| Every copy of the key lost and raw lost | Unrecoverable; accepted |
| Key leaked | Anyone who also has the files can read them; accepted |
| Cloudflare account or this Worker compromised | Attacker can read and delete the Google copy; raw on Hawk remains; accepted |

## Options & Trade-offs

| Option | Decision |
| --- | --- |
| Remove the gates from the old lane | Rejected. Hidden gates across many triggers, immutable enrollments and a singleton campaign. |
| Run restic or rclone crypt on Hawk | Rejected. Simplest to write, but daily backup would depend on Hawk and the key would live there. |
| Add a lane to the existing Crypto Worker and Byte Mover | Rejected. Their Google path only accepts canary or shadow grants, allows 300 files per day and one fixed folder, and its token refresh can be blocked by old-lane retirement rows. |
| One new standalone Worker | **Chosen.** It shares libraries with the old lane but no state, grants or credentials, so the old lane can later be deleted whole. |
| Keep the key and the Google credential in separate Workers | Rejected. It needs signed grants and an R2 hand-over to limit a risk already accepted above. |
| Chained generations with signed markers | Rejected. Each bundle describes itself, so one bad bundle cannot hide another. |

## Decision & Invariants

### D1. One Worker, one small database

`carrack-offsite-worker` runs once a minute and does all daily work. It has:

| Access | Use |
| --- | --- |
| Own D1 database | All offsite state; the only authority on what is backed up |
| Control D1 | Read `segment_stream_receipts` only |
| Raw realtime R2 bucket | Read only |
| New backfill R2 bucket | Temporary files from Hawk (D6) |
| Secrets | Encryption keys, the Google OAuth client and its own refresh token |

D1 and R2 bindings cannot be made read-only, so the Control and raw bindings
are wrapped in types that expose only reads, and a check fails if the Worker
uses them any other way. No other host signs, acknowledges or audits anything.

The Worker gets Google access tokens itself when it needs them. It uses a
separate authorization of the existing OAuth client and one Google folder
created by the app.

### D2. One key encrypts

The key is 32 random bytes used directly as the CARRENC1 master key. Its text
form is `carrack-key-<number>-<base32 of the bytes and a 4-byte checksum>`.

- The operator runs `carrack offsite key new` on a trusted machine, saves the
  text in a password manager, and pastes it **from there** into
  `wrangler secret put`. Later the on-device Cardea Vault holds a second copy.
- `carrack offsite key check` reads the key from a prompt, again from the
  password manager, and prints its `key_id` fingerprint. The operator puts the
  key number and fingerprint in the Worker configuration. The Worker refuses
  to run if they do not match its secret.
- A Worker secret cannot be read back. Cloudflare can use the key but cannot
  return it, so the operator's copy is the only one that can restore without
  Cloudflare. Keep it in two places, readable without Cloudflare or Cardea
  being online and surviving a lost phone.
- Keys are numbered and never deleted. Rotation adds number `n+1` for new
  bundles; old bundles stay readable with their own key.
- The key never appears in argv, logs, chat, Git, D1 or a response. Agents do
  not run the create or paste step.

### D3. A bundle is self-contained

A bundle is one CARRENC1 file whose plaintext is a tar:

- first entry `MANIFEST.json`: format version, stream, bundle sequence, and for
  each segment its receipt key, file name, sizes, compressed and uncompressed
  SHA-256;
- then the compressed segment files.

Plaintext is at most 32 MiB, normally about 10 segments and never more than
200. A segment too large for the limit is set aside with an alert. A bundle is made when
a stream has enough pending bytes or its oldest pending segment is 24 h old.

Each stream numbers its bundles 1, 2, 3 without gaps. The number and the set of
segments are fixed when the bundle row is created, which happens only after all
its segments were read and matched their SHA-256. They change in one case only: if
a segment is lost everywhere before a rebuild, the operator may confirm the
loss, and the bundle is rebuilt with that segment listed as missing in the
manifest. The Google name is
`<stream>-<sequence>-a<attempt>.tar.carrenc1`.

### D4. One step from pending to verified

Each run takes a lease and handles one bundle:

1. read the segments from R2, check SHA-256 and build the tar in memory;
2. encrypt one frame at a time with WebCrypto while uploading to Google;
3. download the whole file from Google, decrypt every frame and compare the
   plaintext SHA-256 with the tar that was built;
4. mark the bundle `verified`.

Only `verified` counts as backed up. Ciphertext is never stored in R2. If
anything fails or the run dies, the bundle stays `pending` and a later run
starts again with a new attempt number. A leftover file in Google is harmless
and is never deleted automatically. A run whose lease was replaced cannot
change state.

The attempt and next try are saved **before** work starts, so a run killed by a
memory or CPU limit also counts as a failure. Failures back off from 1 minute
to 6 hours, for a bundle and for a segment that cannot be read, so neither
holds up others. One bundle per minute is at most about 46 GB/day, so no parallelism
is needed. Work order: live segments, repairs, overdue re-reads, backfill.

### D5. Tables

| Table | Content |
| --- | --- |
| `segments` | stream, receipt key, name, sizes and hashes, raw object key, batch task, recorded time, source (`raw`, `wanted`, `staged`, `missing`, `too_large`), staged object with size and SHA-256, failures, next try, bundle sequence |
| `bundles` | stream, sequence, state, attempt, failures, next try, key number, plaintext and ciphertext SHA-256, Google file ID, verified and last-checked times, last error |
| `runs` | the lease, bytes uploaded per day, last import and backfill progress |

Segments are imported from `segment_stream_receipts` when Control records them,
before and independent of Hawk. Receipt keys do not arrive in order, so import
is a repeating bounded scan of the whole table that adds any key not seen yet;
it is never a one-way cursor. A full pass finishes at least daily and compares
counts. Switches and limits are Worker configuration.

### D6. Backfill from Hawk

A segment whose R2 object is gone or does not match its SHA-256 becomes
`wanted`. This covers the old
history and later repairs. The private backfill bucket is the only link between
Hawk and the Worker:

1. the Worker writes a bounded `wanted` list to the bucket;
2. `carrack offsite backfill` on Hawk reads it, checks each decoded local file
   against the uncompressed SHA-256, compresses it again, checks the result by
   decompressing it, and uploads it by the direct R2 route with the new
   SHA-256 in its name. A missing or mismatching file is reported there too;
3. the Worker marks the segment `staged` or `missing` and bundles it normally.

Hawk gets a credential for this bucket only and never receives the key. An R2
lifecycle rule deletes the bucket's objects after 14 days. If a staged object
expired too early, its segment becomes `wanted` again and its bundle waits
without blocking others. `missing` raises an alert; the operator decides,
and nothing else in that bundle is requested until then.
At 20 GB/day the backfill takes about two weeks.

### D7. Restore needs only the key and the files

1. Download the Google folder with a browser or rclone using the owner's own
   login. The app's `drive.file` permission is not needed.
2. Run `carrack offsite restore <folder> <output>` and paste the key, or
   several keys after a rotation.

The command works offline. It recognises bundles by content, not name, picks
the key by the `key_id` in each file, and checks compressed and uncompressed
hashes. It writes decoded segment files under safe relative paths, the same
bytes Hawk holds. Damaged files are skipped. Among several files for one
sequence the first fully valid one is used; valid files that disagree are
reported. The final report lists missing sequences, damaged files and files
that need another key. Without Cloudflare it cannot know about bundles missing
after the highest sequence present, and the report says so.

The Google account needs a recovery method that does not depend on a mailbox or
domain in the same Cloudflare account.

### D8. Checks and repair

- Every verified bundle is re-read and decrypted at least every 90 days, oldest
  first. A trashed file or one outside the folder counts as lost.
- Lost or damaged: alert, then return the bundle to `pending` with the same
  segments and a new attempt. Segments no longer in R2 go through D6.
- Before the lane is trusted, and then once a year, the operator restores a
  sample by D7 with the key from their own store.

### D9. Alerts and limits

The Worker reports a small status. Control reads it and sends alerts through
its existing channel, so a dead Worker is noticed too. Alert conditions:

- the Worker did not report or finish a run for 1 h;
- a live segment is not verified 36 h after it was recorded, or after the
  stream was enabled if later;
- one bundle or segment failed 5 times in a row;
- a full import pass is overdue or its counts disagree;
- a re-read failed or is more than 7 days overdue;
- a segment is missing on Hawk or too large, or enabled backfill made no progress for 24 h;
- Google storage is above 90 percent or authorization failed.

The limits are an enable switch, a backfill switch and a daily upload byte
limit. Reaching the daily limit delays work until the next day.

### D10. Raw data is never deleted

This lane grants no permission to delete or release anything in raw R2, on Hawk
or in Google. The existing source hold stays. Using `verified` as a condition
for freeing raw space needs a separate approved change.

## Migration / Compatibility

| Step | Work | Continue when |
| --- | --- | --- |
| 1 | Local proof with a test bucket and test Google folder: memory, CPU time and duration for a 32 MiB bundle | Peak memory at most 100 MB; otherwise lower the limit to 16 MiB |
| 2 | Worker, restore command and alerts, deployed disabled. The operator creates the key, authorizes Google, checks for at least 1 TB free, and approves the new D1 database, backfill bucket, bindings and credentials | Worker accepts the key fingerprint |
| 3 | Enable one stream, then both, starting with segments still in R2 | A manual D7 restore matches, and 7 days pass without a stall |
| 4 | Inventory Hawk against D1, then backfill | Every recorded segment is `verified` or listed as missing |
| 5 | Keep the old lane frozen. Later and separately: remove its tables, code, Workers, temporary R2 files and ZFS snapshot | Operator approves each deletion |

- Control changes only by the status check and its alerts. V1 tables, old V2
  evidence and `archive_encryption_keys` are not changed.
- Rollback is turning the switch off. Verified bundles stay restorable.
- Old V2 admission is turned off before step 3. Its specs stay valid until its
  removal.
- Expected Google use is about 330 GB after backfill and 400 GB more per year.

## Delta

### ADDED req-ec9tjs: Only decrypted read-back bundles count as backed up

The Offsite Worker must mark a bundle verified only after it read the complete
file back from Google, decrypted every frame and matched the plaintext SHA-256.
Each recorded segment belongs to at most one bundle, and a segment without a
verified bundle is reported as not backed up. Import must find receipts in any
key order. A run that lost its lease must
not change state.

- Verified-by: `manual:S3 local tests cover retry, lost lease, ambiguous upload, trashed file and damaged content.`

### ADDED req-bsn000: Offsite bundles are self-describing and bounded

Each bundle is one CARRENC1 file holding a tar whose manifest comes first and
lists every segment's identity and hashes. Plaintext is at most 32 MiB.
Sequence numbers are gapless per stream. A bundle's segments never change after
it is created, except that an operator-confirmed lost segment is replaced by a
missing entry in the manifest.

- Verified-by: `manual:S1 golden format test and a production-size bundle within Worker limits.`

### ADDED req-17w2nf: Numbered keys restore without Cloudflare

The operator's key text plus downloaded bundle files must be sufficient to
restore offline. Restore must match keys by `key_id`, never let a damaged file
hide a valid one, report sequence gaps, damaged files and unknown keys, and
state that missing newest bundles cannot be detected. The Worker must refuse to
run when its active key does not match the fingerprint confirmed by the
operator. Old key numbers must remain usable. Key material must not reach argv,
logs, D1, Git or responses.

- Verified-by: `manual:S3 operator restore on a machine without Cloudflare access, with two keys, one damaged and one missing bundle.`

### ADDED req-bwq5wd: Offsite backup never authorizes raw deletion

The Offsite Worker must not write to or delete from the Control database or the
raw bucket, release source holds, or delete Google files. Only objects in the
backfill bucket expire, by lifecycle rule.

- Verified-by: `manual:S2 static check that Control and raw bindings are used only through read-only wrappers, and that the Google client has no delete call.`

### ADDED req-fck563: Offsite stalls are visible and not self-inflicted

Hawk availability, drills, audits, custody receipts, old-lane state and source
holds must never gate live backup. A failing bundle or segment must not
block others, including when the run is killed.
Control must alert on every condition in the alert list, including a Worker
that stopped reporting.

- Verified-by: `manual:S3 each alert condition fires once in a local test; live backup continues with Hawk offline and a source hold active.`

### ADDED req-n8f68r: Backfill proves local bytes before upload

Backfill must match each Hawk file to the recorded uncompressed SHA-256 before
upload, use the direct R2 route, hold a credential for the backfill bucket
only, never receive the key, and report missing or mismatching segments.

- Verified-by: `manual:S4 backfill test with a corrupt, a missing and an expired staged file.`

### MODIFIED req-a20001 @ sha256:9ad36229da35: Exactly one deployment unit

A deployment plan names one independently deployable unit: control plane,
control web, agent, recorder, segment relay, telemetry, materializer,
processor, V2 backup runner, Crypto Worker, Byte Mover Worker or Offsite Worker. Its
restart list must equal that singleton. Non-recorder plans cannot include a
recorder restart.

- Verified-by: `test:apps/control-worker/src/deployment_boundary.rs::subsystem_deployment_cannot_restart_recorder`
- Verified-by: `manual:P2-11 verifies independent backup-runner and Worker release plans have no recorder restart or V1 restart.`

## Verification

Implementation replaces the `manual:` anchors above with test anchors where a
test exists. The change closes only after step 4; step 5 is separate.
