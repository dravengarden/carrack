# Simplify V2 backup: Cloudflare authority and one recovery root

Status: design draft for review. The per-requirement delta is authored only
after the operator accepts this design (see [Delta](#delta)).

## Context

Carrack is operated by one person. The purpose of V2 is one encrypted copy of
the raw data outside the materialization host, restorable when Cloudflare is
gone. V2 Phase 2 was instead built as if no party were trusted, and its
safety gates stopped the pilot after one generation. Production D1 and the
current code show four independent blockers:

1. **Daily dual custody.** `v2_shadow_fresh_heads` requires an anchor exported
   to two custody machines within 24 h. Those runners were started by hand for
   Generation 1 and are offline. `select_executor` finds none and returns
   `None`, so nothing is scheduled and nothing is reported.
2. **36 h keyring audit.** `v2_shadow_fresh_keyring` expires and nothing
   renews it. Scrub also depends on it, so scrub silently stops too.
3. **Drill freeze.** `v2_shadow_ordinary_continuation` and `PREPARE_NEXT_SQL`
   stop backup when two windows, or one window older than 24 h, lack a
   restore drill passed from both custody domains.
4. **Source hold blocks temporary cleanup.** Retirement of V2's own R2 copies
   also honours holds on the *source* dataset. The indefinite hold protecting
   V1 raw data therefore keeps every V2 temporary copy forever.

The encrypted write path, independent verification and clean-room restore all
worked for Generation 1 and are kept.

### Threat model

| Event | Outcome required |
| --- | --- |
| Materialization host lost | Restore from Google Drive, normal path |
| Cloudflare account lost, locked or rolled back | Restore with the recovery root and Google access only |
| Google copy lost or corrupted | Detected by scrub, alert, back up again from V1 raw |
| Recovery root lost while Cloudflare is healthy | Alert-free; operator stores it again from a confirmed export |
| Cloudflare and recovery root both lost | Unrecoverable from Google; accepted |
| Recovery root leaked | All derived archives readable by someone with the ciphertext; accepted, handled by a new root epoch |
| Cloudflare compromised | Attacker can read and delete the Google copy; V1 raw on the host remains; accepted |
| Newest generations deleted from Google while Cloudflare is also gone | May be undetectable; accepted |

## Options & Trade-offs

| Option | Decision |
| --- | --- |
| Repair the current design: permanent custody runners plus a keyring audit timer | Rejected. Adds two more hosts that can stop backup, for rollback protection that matters only after losing Cloudflare. |
| Replace V2 with a separate backup tool | Rejected for now. The V2 write and restore paths already work; most of the change is removing gates. |
| Use the same raw archive master key for every archive | Rejected. `key_id` derives from key material and is a global primary key in both key tables, so two archives cannot register one key. |
| One recovery root, per-archive derived keys | **Chosen.** One secret to keep, no CARRENC1 format change, distinct `key_id` per archive. |
| Keep the root out of Cloudflare and import each derived key | Rejected. Every new archive would need the operator's device; Cloudflare already holds the archive keys. |

## Decision & Invariants

### D1. Cloudflare is the only runtime authority

D1 owns the committed head, scheduling, admission and retirement. No other
host must be online, sign or acknowledge anything for backup to continue,
except the materialization host that reads the source. Custody domains,
custody signers, dual anchor export and their freshness are removed from
every admission, commit, scrub, drill and retirement predicate.

### D2. One recovery root

- The recovery root is 32 random bytes, encoded as 44-character base64. Each
  root has an integer `root_epoch` starting at 1.
- `archive_key = HKDF-SHA256(ikm=root, salt=empty,
  info="carrack-archive-root/v1" || 0x00 || u32_le(root_epoch) ||
  u32_le(len(archive_id)) || archive_id)`, 32 bytes. It is used as the existing
  `ArchiveMasterKey`; CARRENC1 and per-object derivation are unchanged.
- Crypto Worker's keyring stores the root wrapped exactly like current archive
  keys, derives on demand, and never returns it through a regular route.
- The operator generates the root with a local CLI on a trusted machine. The
  CLI shows it once on the terminal. The operator stores it in a password
  manager, and later in the on-device Cardea Vault. Enrollment is enabled only
  after the operator re-enters it **from that store** and the derived
  fingerprint matches. This confirmation is recorded once per epoch and never
  expires.
- The store must be usable without Cloudflare and must survive replacing the
  phone. A Cardea feature that needs Cardea online to reveal the root does not
  qualify.
- The root never appears in argv, logs, chat, Git, D1 or receipts. Agents must
  not run the generation or reveal step.
- A root epoch is append-only. Rotation creates a new epoch used by new
  archives; old epochs stay readable.

### D3. Restore without Cloudflare

Required inputs are exactly: the recovery root, access to the Google account,
and a Carrack CLI build from the public repository. Everything else must be in
Google Drive. Therefore:

- Control publishes an encrypted `recovery-index` object in each backup root,
  readable with a key derived from the root under its own HKDF label. It lists
  archive IDs, root epochs, object prefixes and checkpoint verifying keys. It
  is rewritten as a new object on enrollment changes; the previous two are
  kept.
- Every generation keeps its existing encrypted commit marker.
- Restore picks the highest generation whose marker authenticates, whose
  predecessor chain is complete and whose objects all verify. It reports the
  chosen generation and commit time, and reports any newer marker it rejected.
  It never selects by filename or modification time.
- The Google account must have a sign-in recovery path that does not rely on a
  mailbox or domain hosted on the same Cloudflare account.

### D4. Continuation gates

A new ordinary generation needs only:

- active enrollment, admission enabled and budget open;
- a healthy Google sink and credential (existing 24 h check, renewed by the
  existing timers);
- a confirmed recovery root for the archive's epoch and a key attested by the
  current issuer, with no age limit;
- the previous generation committed and its marker verified once;
- capacity, V1 health and no open `source` or `integrity` hold.

Drill status, anchor age and audit age are never continuation gates.

### D5. Scrub and drills report, they do not gate

- Every object is fully verified from Google once after upload, before it
  counts as committed. Lookup stays weekly and full scrub every 30 days.
- A monthly automated drill restores one generation, alternating newest and
  random, on the materialization host and compares whole-file hashes.
- A manual drill uses only the D3 inputs, before the first production archive
  is enrolled and then yearly.
- A missing or corrupt Google object opens an `integrity` hold for that
  archive, alerts, and is repaired by backing the window up again from V1 raw.
  Other archives continue.

### D6. Temporary R2 cleanup

Staging and ciphertext copies of a committed generation are deletable when:

- every object and the marker passed the post-upload full verification;
- 24 h have passed since the commit;
- no live lease, write grant or reader references the copy;
- no hold applies to the **shadow** dataset, the sink, or globally.

Holds on the source dataset no longer apply, because these copies are never
the source. The existing exact identity, external fence, stage-before-cipher
order, drain and confirmed-absence steps stay unchanged.

### D7. V1 source data is never deleted by V2

V2 remains `shadow_only` and gives no deletion authority over V1 raw data.
Existing source holds stay in place. Because V1 raw data is kept, the
host-side source pin or snapshot of a window is released once the generation
is committed, verified and past the 24 h delay; it no longer lasts for the
lifetime of the archive. Freeing V1 space requires a separate approved change.

### D8. No silent stalls

Control raises an operator alert through the existing alert channel when:

- an enabled enrollment with pending source data has not committed a
  generation for 24 h, naming the first failing gate;
- an eligible task found no executor for 30 min;
- a temporary copy is still present 72 h after commit;
- a scrub or drill failed, or a monthly drill is 7 days overdue;
- sink credentials are unhealthy for 6 h.

Every early return that declines to schedule work records its reason.

### D9. Out of scope

Wave 2 repair, early retirement and tuning stay disabled; their code is
deleted in a later change after the simplified path is stable. This change
adds no provider, does not enroll derived data, and does not raise the
two-enrollment, 30-day campaign, 8 GiB R2 or USD 1 limits.

## Migration / Compatibility

Forward-only and additive. `archive_encryption_keys` and its triggers are not
touched, and no committed evidence is rewritten.

| Step | Change | Result |
| --- | --- | --- |
| M1 | Migration replaces the two freshness views and the continuation and commit triggers per D4; retirement view and SQL per D6; Control stops issuing anchor sign/export and drill-batch freezes; D8 alerts | Existing pilot archive resumes on its current key |
| M2 | Root derivation crate code, Crypto Worker root record and import, CLI `recovery-root generate`, `confirm` and `restore` | Root can be created and confirmed |
| M3 | `recovery-index` publication; new enrollment whose key derives from the root; manual D3 drill | Second archive runs on the final design |
| M4 | Retire the pilot archive after 14 stall-free days of the new one | One model left |

- The pilot archive keeps its independent key. Its existing encrypted export
  stays until M4 removes the archive.
- Custody columns in `v2_shadow_enrollments` are `NOT NULL` and exclude the
  host and Cloudflare. They stay as inert legacy values, set to fixed labels
  for new rows, and no predicate reads them.
- M1 before any key work: it changes no cryptography and restores service.
- Rollback of M1 disables admission; already committed generations remain
  valid under both versions.
- Before enrolling beyond the pilot, measure sustained generations per day,
  Google quota and cost against the real V1 raw size and daily growth.

## Delta

To be authored with `vasco spec delta-init` after design acceptance.

| Requirement | Intended change |
| --- | --- |
| `req-b40057` | Markers stay; remove head anchors and dual custody; restore selection per D3 |
| `req-b40059` | Drills and scrub report only, per D5 |
| `req-b40056` | Source pin lifetime per D7 |
| `req-b40053` | Retirement eligibility per D6 |
| `req-b40050` | Offline custody becomes one confirmed recovery root |
| Placement and catalog: shadow enrollment | Continuation gates per D4 |
| `releases.md`: Phase 2 rollout gate | Remove dual-custody anchor and two-domain drill conditions |
| New requirements | Root derivation and confirmation (D2), recovery index (D3), stall alerts (D8) |

## Verification

- Restore on a clean machine with only the D3 inputs and no Cloudflare access.
- Derivation golden vectors, independently reproduced.
- Migration test on a populated copy of the current schema: the pilot archive
  admits Generation 2 with no custody executor and an expired audit.
- A source-dataset hold does not block temporary cleanup; a shadow-dataset,
  sink or global hold does.
- Each D8 condition raises one alert, with the blocking gate named.
