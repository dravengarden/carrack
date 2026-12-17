# General transfer model and offsite backup

Status: amended draft for operator approval. A narrower version, limited to
realtime segments and Google Drive, is implemented on this branch and tested
locally. Nothing is deployed and no file has been uploaded, so every format
may still change.

## Context

Carrack collects data of any kind from sources anywhere in the world, moves it
to a destination and can back it up to one or more sinks. It does not look at
what the data is. Sources, sinks and encodings are extensible. It is operated
by one person, so the core must stay small.

This change fixes that general model and builds its first backup: an encrypted
copy, outside Cloudflare and the Hawk host, of data that cannot be downloaded
again, restorable with one key.

The existing V2 shadow lane (103 tables, 544 triggers) was built for mutually
distrusting parties. It committed one 15 MB generation and then stopped behind
several independent gates: daily dual custody, a 36 h keyring audit, a drill
hold, a source hold that also blocks temporary cleanup, a one-day capacity
observation and a fixed 30-day campaign. Removing the gates one by one touches
most of that schema. This change adds one small separate Worker and freezes
the old lane.

### Scope

The file format and the database handle any object. The first data backed up is
the two Hyperliquid realtime streams, and the first sink is Google Drive.
Production D1 on 2026-12-17:

| Fact | Value |
| --- | --- |
| Segments recorded in `segment_stream_receipts` | 74,511, about 326 GB compressed |
| Recorded before 2026-11-19 and retired from R2; Hawk holds the only recorded copy | about 58,400 segments, 285 GB |
| Recorded later, expected to still be in R2 | about 16,200 segments, 41 GB |
| Growth | about 1.1 GB/day compressed |
| Largest segment | 7.0 MB compressed, 33.7 MB uncompressed |

The split is derived from the last retirement decision in D1; R2 was not
listed. Data that a provider still serves (archives, Sui checkpoints) is
excluded by the operator's choice, not by the format. Realtime data older than
these streams is inventoried in step 5.

### Outcomes

| Event | Outcome |
| --- | --- |
| Hawk lost | Verified bundles restore from Google; new data keeps being backed up |
| Cloudflare account lost | Restore with the key and the Google files |
| Google file lost or damaged | Detected by a re-read, then copied from another sink or rebuilt from raw |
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
| Reuse `carrack-transfer-contract` and its compositions | Rejected. Nested descriptors and digests, yet no region, egress, rate or encoding. The existing upload receipt already describes any file. |
| Load customer code at run time, or WebAssembly | Rejected for now. Every codec is reviewed and compiled in. |
| Back up every new dataset automatically | Rejected. Data sent to an external account cannot be recalled, and some data may not leave its region. |
| Chained generations with signed markers | Rejected. Each bundle describes itself, so one bad bundle cannot hide another. |

## Decision & Invariants

### D0. The general model

The path is fixed: source, then R2 near the source, then Hawk, and from R2 an
encrypted copy to each sink. Four concepts are enough:

| Concept | Meaning |
| --- | --- |
| Object | An immutable file. Identity is dataset, optional stream, name and SHA-256 of the original bytes |
| Upload receipt | Describes one object that is complete in one R2 bucket. Realtime and finite transfers both write it today |
| Store | A place that holds objects: R2, Hawk or a sink |
| Dataset | Owner of objects and the only place where a policy is attached |

Three things are extended with reviewed, compiled-in code:

| Extension | What someone writes |
| --- | --- |
| Source | A collector that hands sealed files and relative names to the common Carrack publisher, or a finite transfer task. The publisher does checks, encoding, upload and receipts |
| Sink | Create a file from a stream, read it back, inspect it; storage usage is optional. No delete. Credentials and upload sessions stay inside the sink |
| Codec | Lossless `encode` and `decode` with an immutable name such as `zstd` or `acme-tick/v1`, test vectors, and no external dictionary or service |

Everything else is an optional policy on the dataset: region, egress address,
request rate, expected frequency, encoding, backup sinks and transfer tuning.
Unset fields use built-in defaults. If a required region, egress address or
sink cannot be met, only that dataset stops, with an alert and no fallback.

Hashing, encryption, read-back, create-only writes, deletion rules and the
direct R2 route are not extensible. A lossy transformation makes a separate
derived dataset. Codecs never run in the Worker that holds the key. Before a
codec from outside Carrack is accepted, restore is split so that decoding runs
in a process without keys.

Only the parts in the migration steps are built now. Another source kind,
second sink, large-object slicing or custom codec is added when a real dataset
needs it, without changing uploaded files.

### D1. Cloudflare holds the key and the authorization

`carrack-offsite-worker` runs once a minute and does all daily work. Encryption,
decryption, the key and the Google authorization live only in this Worker. Hawk
never receives either of them.

| Access | Use |
| --- | --- |
| Own D1 database | What is backed up; the only authority |
| Control D1 | Read datasets, segment receipts and the bucket recorded for them |
| Raw R2 buckets, one binding for each bucket | Read only |
| Temporary backfill R2 bucket | Read only; filled once by Hawk (D5) |
| Secrets | Encryption keys, Google OAuth client and refresh token |

Cloudflare bindings cannot be made read-only, so the read-only ones are wrapped
in types that expose only reads, and a check fails if the Worker uses them any
other other way. The Worker gets Google access tokens itself and writes to one folder
created by the app.

The bucket of an object comes from its recorded transfer, not from its region.
A missing binding stops only the datasets in that bucket.

A reviewed deployment file lists for each dataset the sinks it is backed up to,
or the reason it is excluded. A dataset that is not listed is not backed up and
raises an alert until the operator decides.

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

### D3. A bundle is self-contained and never changes

A bundle is one CARRENC1 file holding a ustar archive: first `MANIFEST.json`,
then the stored objects, named `000001`, `000002` and so on by their position in
the manifest. The payload of an entry marked missing is left out and its number
is skipped.

```json
{"schema": "carrack-bundle/v1",
 "archive_id": "<32 hex>", "dataset_id": "...", "stream_id": "...",
 "sequence": 3, "replaces": 2,
 "objects": [{
   "name": "2026/12/17/a.json", "sha256": "...", "bytes": 123,
   "encoding": "zstd", "stored_sha256": "...", "stored_bytes": 45,
   "discovered_at_ms": 0, "source_at_ms": 0, "media_type": "...",
   "missing": true,
   "slice": {"offset": 0, "bytes": 1, "sha256": "..."}}]}
```

- `stream_id`, `replaces`, `source_at_ms`, `media_type`, `missing` and `slice`
  are left out when they do not apply.
- `archive_id` is random, made once for a new database and kept when the
  database is recovered. Each dataset and stream numbers its bundles 1, 2, 3
  without gaps and never reuses a number.
- `sha256` and `bytes` describe the original file, `stored_*` the encoded file.
  `encoding` is always written; `identity` means stored unchanged.
- A name is a relative UTF-8 path of at most 1,024 bytes separated by `/`,
  without empty, `.` or `..` parts, backslashes or control characters.
- An empty object has an empty payload. A missing object has none and never
  counts as restored.
- A slice is a range of the encoded file. `stored_*` then describe the whole
  encoded file. The object counts only when all its slices are verified.
- The writer's JSON and tar bytes are fixed by an encrypted test file in the
  repository. The reader ignores unknown fields. A change of meaning needs a
  new `schema`.

Bundles hold at most 32 MiB of plaintext and 200 objects, normally about 10.
These are writer limits; the reader has its own safety limits. A bundle is made
when enough data is waiting or the oldest waiting object is 24 h old.

Number, objects, key number and plaintext hash are fixed when the bundle is
created. Encryption is deterministic, so every try and every sink gets the same
bytes. If the same bytes cannot be made again, because an object was encoded
again or is lost, the bundle is retired. A new bundle with the next number and
`replaces` takes over its objects. The file name may change later because
restore recognises bundles by content.

### D4. One step from pending to verified, for each sink

Each run takes a lease and handles one bundle for one sink:

1. read the objects from R2, check SHA-256 and build the archive in memory;
2. encrypt frame by frame with WebCrypto while uploading to the sink;
3. download the whole file, decrypt every frame and compare with the archive;
4. mark this copy `verified`.

Only `verified` counts as backed up, and an object is fully backed up when
every sink of its dataset has a verified copy. If anything fails, the copy
stays `pending` and is tried again as a new file. The attempt and next
try are saved **before** work starts, so a killed run counts as a failure too.
Retries back off from 1 minute to 6 hours and do not hold up other bundles or
sinks. Waiting for a missing object does not count as a failure. A
run that lost its lease cannot change state. Leftover files in a sink are
harmless and are never deleted automatically.

Work order: live objects, repairs, re-reads, backfill. One bundle per minute is
at most about 46 GB/day, which is enough without parallel work.

The database has the tables `streams`, `objects`, `bundles` and `bundle_copies`
and one row for the lease and the archive ID. Objects are imported by scanning
`segment_stream_receipts` again and again and adding unknown keys, because keys
do not arrive in order. Where a row came from is kept in the database, not in
the manifest. One bad stream does not stop the others, and import does not wait
for Hawk. A second reader for finite upload sets is added with the first such
dataset; until then, enabling one raises an alert. Objects too large for a
bundle are reported as not backed up.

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
hashes and writes the original files. A damaged file is skipped and never hides
a valid copy of the same bundle. If a name has several versions, all are written
under `versions/`, each in a directory named by its hash, and the report lists
them. An object with an unknown encoding is written as stored and reported.

The report lists missing numbers, damaged files and files that need another
key. Without Cloudflare it cannot know about bundles missing after the highest
number present, and it says so.

The Google account needs a recovery method that does not depend on a mailbox or
domain in the same Cloudflare account.

### D7. Checks and repair

- Every verified bundle is re-read and decrypted at least every 90 days. A
  trashed or moved file counts as lost.
- A lost or damaged copy raises an alert and returns to `pending`. It is copied
  from a healthy sink, or rebuilt from raw if there is none. If an object
  no longer exists anywhere, the operator may confirm the loss; a replacing
  bundle then lists it as missing.
- The publisher decodes every encoded file and compares it with the original
  hash before it uploads the receipt. On a mismatch it keeps the original,
  publishes nothing and raises an alert. Hawk keeps its own later check. Today
  only Hawk decodes, possibly after the collector removed the original.
- Before the lane is trusted, and then once a year, the operator restores a
  sample with their own copy of the key.

### D8. Four alerts, one switch

Control reads the Worker's status and alerts through its existing channel:

- the Worker has not finished a run for 1 h;
- a segment is not verified 36 h after it was recorded or became available,
  or recorded and imported counts disagree for a day;
- a bundle or segment failed 5 times, or a re-read failed or is overdue;
- a sink's authorization failed or its storage is above 90 percent, or a
  dataset is undecided, unsupported or has no bucket binding.

One switch turns the Worker off. There are no drills, audits, holds or budgets
that can stop it.

### D9. Raw data is never deleted

This lane grants no permission to delete or release anything in raw R2, on Hawk
or in Google. The existing source hold stays. Freeing raw space needs a
separate approved change. Until raw deletion itself waits for backup, every
dataset enabled for backup needs a source hold.

## Migration / Compatibility

| Step | Work | Continue when |
| --- | --- | --- |
| 1 | Local proof with a test bucket and test Google folder: memory, CPU time and duration for a 32 MiB bundle | Peak memory at most 100 MB; otherwise lower the limit to 16 MiB |
| 2 | General format, database and restore from this amendment; a publisher check before upload, released to collectors with separate approval | Local tests pass with two buckets, nested names, two versions of one name, a key change during a retry, a changed encoding and a confirmed loss |
| 3 | Worker, restore command and alerts, deployed switched off. The operator creates the key, authorizes Google, checks for at least 1 TB free, and approves the new D1 database, bucket, bindings and credentials | Worker accepts the key fingerprint |
| 4 | Switch on, starting with segments still in R2 | A manual restore matches, and 7 days pass without a stall |
| 5 | One upload of old data from Hawk | Every recorded segment is `verified` or listed as missing |
| 6 | Keep the old lane frozen. Later and separately: remove its tables, code, Workers, temporary R2 files and ZFS snapshot | Operator approves each deletion |

- Control changes only by the status check and its alerts. V1 tables, old V2
  evidence and `archive_encryption_keys` are not changed.
- Rollback is turning the switch off. Verified bundles stay restorable.
- Old V2 admission is turned off before step 4. Its specs stay valid until its
  removal.
- Offsite commands stop using code of the old lane before step 6.
- Expected Google use is about 330 GB after backfill and 400 GB more per year.

### Cost

| Item | Cost |
| --- | --- |
| Cloudflare | $0 to $2 per month on the existing plan |
| Google 2 TB | about $10 per month, or nothing if enough space is already paid for |
| Backfill | about $6 once |
| Ten times today's volume | about 4 TB per year; Google 5 TB is about $20 per month |
| R2 as a second sink, later | about $18.50 per TB and month |

A collector in a new region is priced before it is added.

## Delta

### ADDED req-ec9tjs: Only decrypted read-back bundles count as backed up

The Offsite Worker must mark a bundle copy verified only after it read the
complete file back from that sink, decrypted every frame and matched the
plaintext SHA-256. Each sink has its own state. An object of an enabled dataset
without a verified copy at every chosen sink is reported as not backed up.
Import must find receipts in any key order. A run that lost its lease must not
change state.

- Verified-by: `manual:S2 local tests cover retry, lost lease, ambiguous upload, trashed file and damaged content.`

### ADDED req-bsn000: Offsite bundles are self-describing and immutable

Each bundle is one CARRENC1 file holding a ustar archive whose manifest comes
first and lists every object's identity, encoding and hashes. Written plaintext
is at most 32 MiB. Numbers are gapless for each dataset and stream and are never
reused. Objects, key and plaintext of a numbered bundle never change; different
content needs a new bundle that names the one it replaces. The same bundle has
the same bytes at every sink. Readers must ignore unknown manifest fields.

- Verified-by: `manual:S1 golden format test and a production-size bundle within Worker limits.`

### ADDED req-17w2nf: Numbered keys restore without Cloudflare

The operator's key text plus downloaded bundle files must be sufficient to
restore offline. Restore must match keys by `key_id`, never let a damaged file
hide a valid one, write every version of a name, write objects of unknown
encoding as stored, report sequence gaps, damaged files and unknown keys, and
state that missing newest bundles cannot be detected. The Worker must refuse to
run when its active key does not match the fingerprint confirmed by the
operator. Old key numbers must remain usable. Key material must not reach argv,
logs, D1, Git or responses.

- Verified-by: `manual:S4 operator restore on a machine without Cloudflare access, with two keys, one damaged and one missing bundle.`

### ADDED req-bwq5wd: Offsite backup never authorizes raw deletion

The Offsite Worker must not write to or delete from the Control database or the
raw buckets, release source holds, or delete files in a sink. The backfill bucket
is deleted only after operator approval.

- Verified-by: `manual:S2 static check that Control and raw bindings are used only through read-only wrappers, and that the Google client has no delete call.`

### ADDED req-fck563: Offsite stalls are visible and not self-inflicted

Hawk availability, drills, audits, custody receipts, old-lane state and source
holds must never gate live backup. A failing bundle, object, stream, dataset or
sink must not block others, including when the run is killed.
Control must alert on every condition in the alert list, including a Worker
that stopped running.

- Verified-by: `manual:S2 each alert condition fires once in a local test; live backup continues with Hawk offline and a source hold active.`

### ADDED req-n8f68r: Hawk proves bytes and never holds the key

Backfill must match each Hawk file to the recorded uncompressed SHA-256 before
upload, use the direct R2 route, hold a credential for the backfill bucket
only, and report missing or mismatching segments. The encryption key and the
Google authorization must never be sent to Hawk.

- Verified-by: `manual:S2 backfill test with a corrupt and a missing local file.`

### ADDED req-h4t8wz: Carrack moves opaque objects through three extension points

Core transfer and backup code must not depend on the content or provider of an
object. Only sources, sinks and codecs are extended with code, compiled in and
reviewed. An extension must not change hashing, encryption, read-back,
create-only writes or deletion rules, and codecs must not run where the backup
key is. A required policy that cannot be met stops only its dataset, without a
fallback.

- Verified-by: `manual:S2 static check that the Offsite Worker has no codec or provider dependency.`

### ADDED req-k6v3pn: Backup of a dataset is an explicit decision

Only datasets listed in the reviewed deployment file are sent to a sink. An
excluded dataset needs a reason. A dataset without a decision, without a
supported import or without a bucket binding must raise an alert and must not
stop other datasets.

- Verified-by: `manual:S2 local test with an enabled, an excluded and an undecided dataset.`

### ADDED req-r9d2mf: Encoded files are decoded before they are published

Before a receipt is published, the encoded file must be decoded and match the
size and SHA-256 of the original. On a mismatch the original must be kept and
no receipt published.

- Verified-by: `manual:S2 uploader test with a damaged encoding and with a source file that changes during encoding.`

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
test exists. The change closes only after step 5; step 6 is separate.
