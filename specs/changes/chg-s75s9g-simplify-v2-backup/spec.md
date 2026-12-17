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
| Run restic with rclone on Hawk | Rejected by the operator. It is the least code, but the key and the Google authorization must be held and used by Cloudflare, not by Hawk. |
| Add a lane to the existing Crypto Worker and Byte Mover | Rejected. Their Google path only accepts canary or shadow grants, allows 300 files per day and one fixed folder, and its token refresh can be blocked by old-lane retirement rows. |
| One new standalone Worker | **Chosen.** It shares libraries with the old lane but no state, grants or credentials, so the old lane can later be deleted whole. |
| Keep the key and the Google credential in separate Workers | Rejected. It needs signed grants and an R2 hand-over to limit a risk already accepted above. |
| Chained generations with signed markers | Rejected. Each bundle describes itself, so one bad bundle cannot hide another. |

## Decision & Invariants

### D1. Cloudflare holds the key and the authorization

`carrack-offsite-worker` runs once a minute and does all daily work. Encryption,
decryption, the key and the Google authorization live only in this Worker. Hawk
never receives either of them.

| Access | Use |
| --- | --- |
| Own D1 database | What is backed up; the only authority |
| Control D1 | Read `segment_stream_receipts` only |
| Raw realtime R2 bucket | Read only |
| Temporary backfill R2 bucket | Read only; filled once by Hawk (D5) |
| Secrets | Encryption keys, Google OAuth client and refresh token |

Cloudflare bindings cannot be made read-only, so the read-only ones are wrapped
in types that expose only reads, and a check fails if the Worker uses them any
other way. The Worker gets Google access tokens itself and writes to one folder
created by the app.

### D2. One key, with a copy for the operator

The key is 32 random bytes used directly as the CARRENC1 master key. Its text
form is `carrack-key-<number>-<base32 of the bytes and a 4-byte checksum>`.

- A Worker secret can be used but never read back, so the operator keeps a copy
  for the day Cloudflare is gone. `carrack offsite key new` creates the key on
  a trusted machine. The operator saves it in a password manager and pastes it
  **from there** into `wrangler secret put`.
- Cardea Vault stores the operator's copy when it is ready. Vault content is
  end-to-end encrypted, so Cloudflare cannot read it there; the Worker keeps
  using its own secret. The Vault copy must be readable without Cloudflare.
- `carrack offsite key check` prints the fingerprint (`key_id`) of the saved
  copy. The operator puts it in the Worker configuration, and the Worker
  refuses to run if its secret does not match.
- A new key gets the next number and is used for new bundles. Old keys stay.
- The key never appears in argv, logs, chat, Git, D1 or a response. Agents do
  not run the create or paste step.

### D3. A bundle is self-contained

A bundle is one CARRENC1 file holding a tar: first `MANIFEST.json` with the
stream, bundle number and every segment's name, sizes and SHA-256 hashes, then
the compressed segments. It holds at most 32 MiB and 200 segments, normally
about 10. A bundle is made when enough data is waiting or the oldest waiting
segment is 24 h old.

Each stream numbers its bundles 1, 2, 3 without gaps. Number and segments are
fixed once all segments were read and matched their SHA-256. The Google name is
`<stream>-<number>-a<attempt>.tar.carrenc1`.

### D4. One step from pending to verified

Each run takes a lease and handles one bundle:

1. read the segments from R2, check SHA-256 and build the tar in memory;
2. encrypt frame by frame with WebCrypto while uploading to Google;
3. download the whole file, decrypt every frame and compare with the tar;
4. mark the bundle `verified`.

Only `verified` counts as backed up. If anything fails, the bundle stays
`pending` and is tried again with a new attempt number. The attempt and next
try are saved **before** work starts, so a killed run counts as a failure too.
Retries back off from 1 minute to 6 hours and do not hold up other bundles. A
run that lost its lease cannot change state. Leftover files in Google are
harmless and are never deleted automatically.

Work order: live segments, repairs, re-reads, backfill. One bundle per minute is
at most about 46 GB/day, which is enough without parallel work.

The database has two main tables, `segments` and `bundles`, and one row for the
lease. Segments are imported by scanning `segment_stream_receipts` again and
again and adding unknown keys, because keys do not arrive in order. Import does
not wait for Hawk.

### D5. Old data: one upload from Hawk

The Worker looks for a segment in the raw bucket first and in the backfill
bucket second. For segments already gone from R2, `carrack offsite upload` on
Hawk runs once:

1. it takes the list of recorded segments and checks each local file against
   its uncompressed SHA-256;
2. it compresses the file again, checks the result, and uploads it by the
   direct R2 route under a name containing both hashes;
3. it prints missing and mismatching files.

It can be stopped and repeated. Hawk uses a temporary credential for this
bucket only. When everything is verified, the operator approves deleting the
bucket and the credential. Until then it costs a few dollars per month.

The same command uploads single named segments for a later repair.

### D6. Restore needs only the key and the files

Download the Google folder with the owner's own login, run
`carrack offsite restore <folder> <output>` and paste the key or keys. It works
offline. It recognises bundles by content, picks the key by `key_id`, checks all
hashes and writes the decoded files that Hawk holds. A damaged file is skipped
and never hides a valid copy of the same bundle.

The report lists missing numbers, damaged files and files that need another
key. Without Cloudflare it cannot know about bundles missing after the highest
number present, and it says so.

The Google account needs a recovery method that does not depend on a mailbox or
domain in the same Cloudflare account.

### D7. Checks and repair

- Every verified bundle is re-read and decrypted at least every 90 days. A
  trashed or moved file counts as lost.
- A lost or damaged bundle raises an alert and returns to `pending`. If one of
  its segments no longer exists anywhere, the operator may confirm the loss;
  the bundle is then rebuilt with that segment listed as missing.
- Before the lane is trusted, and then once a year, the operator restores a
  sample with their own copy of the key.

### D8. Four alerts, one switch

Control reads the Worker's status and alerts through its existing channel:

- the Worker has not finished a run for 1 h;
- a segment is not verified 36 h after it was recorded or became available,
  or recorded and imported counts disagree for a day;
- a bundle or segment failed 5 times, or a re-read failed or is overdue;
- Google authorization failed or storage is above 90 percent.

One switch turns the Worker off. There are no drills, audits, holds or budgets
that can stop it.

### D9. Raw data is never deleted

This lane grants no permission to delete or release anything in raw R2, on Hawk
or in Google. The existing source hold stays. Freeing raw space needs a
separate approved change.

## Migration / Compatibility

| Step | Work | Continue when |
| --- | --- | --- |
| 1 | Local proof with a test bucket and test Google folder: memory, CPU time and duration for a 32 MiB bundle | Peak memory at most 100 MB; otherwise lower the limit to 16 MiB |
| 2 | Worker, restore command and alerts, deployed switched off. The operator creates the key, authorizes Google, checks for at least 1 TB free, and approves the new D1 database, bucket, bindings and credentials | Worker accepts the key fingerprint |
| 3 | Switch on, starting with segments still in R2 | A manual restore matches, and 7 days pass without a stall |
| 4 | One upload of old data from Hawk | Every recorded segment is `verified` or listed as missing |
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
raw bucket, release source holds, or delete Google files. The backfill bucket
is deleted only after operator approval.

- Verified-by: `manual:S2 static check that Control and raw bindings are used only through read-only wrappers, and that the Google client has no delete call.`

### ADDED req-fck563: Offsite stalls are visible and not self-inflicted

Hawk availability, drills, audits, custody receipts, old-lane state and source
holds must never gate live backup. A failing bundle or segment must not
block others, including when the run is killed.
Control must alert on every condition in the alert list, including a Worker
that stopped running.

- Verified-by: `manual:S3 each alert condition fires once in a local test; live backup continues with Hawk offline and a source hold active.`

### ADDED req-n8f68r: Hawk proves bytes and never holds the key

Backfill must match each Hawk file to the recorded uncompressed SHA-256 before
upload, use the direct R2 route, hold a credential for the backfill bucket
only, and report missing or mismatching segments. The encryption key and the
Google authorization must never be sent to Hawk.

- Verified-by: `manual:S4 backfill test with a corrupt and a missing local file.`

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
