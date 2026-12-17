---
description: "Set up, operate, restore, and cost the encrypted offsite backup of chosen datasets."
---

# Offsite backup

`carrack-offsite-worker` keeps an encrypted copy of every chosen dataset in each
of its sinks. The first sink is Google Drive, and only realtime streams can be
imported today. Cloudflare holds the encryption key and the Google authorization. Hawk never gets either of them. The approved design is
change `chg-s75s9g`.

Steps marked **operator** handle secrets. Agents do not run them, and their
input and output never go into a chat, a log or Git.

## Set up

Do all of this with `OFFSITE_ENABLED` set to `"false"`.

1. Create the D1 database `carrack-offsite` and the temporary backfill bucket.
   Copy `apps/offsite-worker/wrangler.production.example.jsonc` to a private
   file and fill in the account, database and bucket values. `OFFSITE_BUCKETS`
   maps every raw bucket to its binding. `OFFSITE_DATASETS` holds one decision
   for every dataset (see [Choose datasets](#choose-datasets)).
2. Apply `apps/offsite-worker/migrations/` to the new database.
3. **Operator**, on your own machine, not on Hawk: run
   `carrack offsite key new`. Save the key in the password manager and paste it
   back from there. Put the printed fingerprint in `OFFSITE_KEY_FINGERPRINTS`.
4. **Operator**: run `carrack offsite google-login` with a desktop OAuth client.
   Its consent screen must be *published*: Google ends the authorization of an
   app in *testing* after 7 days. Put the folder ID in `OFFSITE_SINKS`. The account needs 1 TB of free space and a
   recovery method that does not depend on this Cloudflare account.
5. Deploy the Worker. **Operator**: set these secrets with `wrangler secret put`,
   pasting the key from the password manager: `OFFSITE_KEY_1`,
   `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, `GOOGLE_REFRESH_TOKEN`.
6. Deploy Control with the `OFFSITE` service binding. Deploy the Offsite Worker
   first: Control cannot bind a Worker that does not exist.
7. Check that the old V2 lane admits nothing:
   `CARRACK_V2_SHADOW_ADMISSION_ENABLED` must be `"false"` in the deployed
   Control, Crypto Worker and Byte Mover Worker.
8. Set `OFFSITE_ENABLED` to `"true"` and deploy the Worker again. Objects that
   are still in R2 are backed up first.

The first bundles must be restored once with the operator's own copy of the key
before the backup is trusted (see [Restore](#restore)).

## Choose datasets

`OFFSITE_DATASETS` in the deployment file decides what leaves Cloudflare:

```json
{
  "dataset-a": { "sinks": ["google-main"] },
  "dataset-b": { "exclude": "The provider still serves this data." }
}
```

- A dataset that is not listed is not backed up and raises an alert. So does an
  excluded one without a reason.
- Before a dataset is enabled, it needs a source hold. Raw deletion does not
  wait for the backup yet.
- Excluding a dataset later stops new uploads. Existing files stay.
- A sink that is added later also receives the bundles that already exist.
  Never reuse the name of a sink for another folder.

## Backfill old objects

Start only after a manual restore matched and 7 days passed without a stall.

Objects that are no longer in R2 have `source = 'absent'`. Write the list:

```bash
wrangler d1 execute carrack-offsite --remote --json --command \
  "SELECT name, batch_task_id, sha256, bytes
     FROM objects WHERE source = 'absent' ORDER BY discovered_at_ms LIMIT 10000" \
  > objects.json
```

On Hawk, run the upload as a user that can read the materializations. Give it a
temporary R2 credential for the backfill bucket only, through
`AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. Start with `--dry-run`.

```bash
carrack offsite upload --objects objects.json \
  --materializations <materializations root> \
  --bucket <backfill bucket> --r2-host <account>.r2.cloudflarestorage.com \
  --r2-address <pinned address> --interface <device> --source <address>
```

The command can be stopped and repeated. It prints objects that are missing or
different. After the Worker has found the uploads, write the next list.

When every object is verified or confirmed as lost, ask for approval to delete
the bucket, its binding and the credential. The bucket costs money until then.

## Restore

Download the Google folder and run this on a machine that may hold the key:

```bash
carrack offsite restore <downloaded folder> <new output folder>
```

Paste every key that was ever used, one complete `carrack-key-...` text per line,
then an empty line. The output folder holds:

| Path | Content |
| --- | --- |
| `files/<dataset>@<stream>/<name>` | The original files |
| `versions/<dataset>@<stream>/<SHA-256>/<name>` | Every version of a name that has more than one |
| `stored/<dataset>@<stream>/<SHA-256>/` | Stored bytes in an encoding this program does not know |
| `REPORT.json` | Missing bundle numbers, damaged files, files with an unknown key, lost objects, versions and changed names |

If a bundle was replaced twice before its first upload, the first number is
reported as missing although no data is. Leftover files of failed uploads are
harmless. Bundles newer than the highest number in
the folder cannot be known without Cloudflare.

Repeat a sample restore once a year.

## Alerts

| Alert | Meaning and first step |
| --- | --- |
| `offsite_worker_stalled` | No run finished for an hour, or the Worker does not answer. Read `last_error` in `worker_state`. `key_fingerprint_mismatch` means that the secret is not the confirmed key. |
| `offsite_backup_overdue` | An object or bundle is not verified in time, a new object is in no bucket or cannot be bundled, or the import differs from Control. Also a dataset without a decision or without a supported import, and a raw bucket without a binding. |
| `offsite_verification_failed` | A bundle or object failed 5 times, or a stored file was lost or damaged. Rebuilding is automatic; the alert stays for an hour after it. |
| `offsite_google_unavailable` | A sink refused the authorization: renew it as described below. Or its storage is above 90 percent. |

**Renew the Google authorization.** Run `carrack offsite google-login
--folder-id <current folder ID>` with the same Google account and OAuth client,
and replace `GOOGLE_REFRESH_TOKEN`. Without `--folder-id` the command creates a
new folder and splits the backup.

**Objects were marked absent by mistake**, for example because a bucket had the
wrong binding. Correct the binding, then let the Worker look again:

```sql
UPDATE objects SET source = 'raw'
 WHERE source = 'absent' AND last_error = 'object_not_found' AND bucket = '<bucket>';
```

`waiting` in the Worker's status counts the objects that are in no bundle yet.
Before the backfill bucket is removed, old absent objects are only counted there.
Afterwards each one raises an alert until it is found or confirmed as lost.

**An object exists nowhere.** If a bundle waits with
`object_missing_or_damaged`, upload the object from Hawk. If the backfill bucket
was already deleted, create it again, restore the `BACKFILL_OBJECTS` binding,
deploy, and issue a new credential for it. Remove them again after the repair is
verified.

Only if Hawk has no copy either, the operator confirms the loss. A new bundle
then takes over the remaining objects and lists this one as missing:

```sql
UPDATE objects SET source = 'lost'
 WHERE name = '<name>' AND sha256 = '<SHA-256>' AND source = 'absent'
   AND stream = (SELECT stream FROM streams
                  WHERE dataset_id = '<dataset>' AND stream_id = '<stream>');
```

**Stop everything.** Set `OFFSITE_ENABLED` to `"false"` and deploy. Verified
bundles stay restorable.

**New key.** Create it with `--number <next>`, add the secret `OFFSITE_KEY_<n>`
and its fingerprint, then change `OFFSITE_ACTIVE_KEY`. Keep all old keys in the
Worker and in the password manager.

## Cost

Estimate of 2026-12-17 from list prices, 1.1 GB of new data per day and 285 GB
of backfill. It is the extra cost; the Workers Paid plan is already in use. The
low end applies while the account's included usage is not used up.

| Item | Cost |
| --- | --- |
| Workers requests and CPU, about 1 s of CPU per bundle | $0 to $0.15 per month |
| D1 | $0 to $2 per month |
| R2 operations | $0 to $0.30 per month |
| Google storage, 330 GB growing by 400 GB per year | $0 with an existing plan, or about $10 per month for 2 TB |
| Backfill bucket, 285 GB | about $5.30 per month until it is deleted |
| Backfill requests and CPU | $0.50 to $1 once |

2 TB last about 4 years. Ten times the volume is about 4 TB per year; 5 TB of
Google storage cost about $20 per month. Check the first Cloudflare invoice after the backfill
against this table.
