---
description: "Read the finite Go download contract before adding drivers or changing resume, verification or atomic promotion."
---

# Carrack download runtime

## Status and purpose

`runtimes/carrack-download` is the approved source-neutral Go data plane for
downloading one explicitly selected remote object into one Carrack logical
path. It exists as a small independently built static binary because public
source protocols can need response handling and proxy behavior that do not
belong in a provider's semantic implementation.

The runtime is not another controller. Cloudflare and provider code still own
discovery, the immutable object set, scheduling, leases, source semantics,
acceptance, backup, and retention. One invocation can inspect or fetch only the
opaque object reference injected into that process.

## Code organization

```text
runtimes/carrack-download/
├── cmd/carrack-download/          CLI and secret-safe environment binding
├── internal/download/             ranges, resume, limits, hashing, promotion
└── internal/drivers/
    ├── registry.go                explicit compiled driver registry
    └── googledrive/               public HTTP and drive.file API adapters
```

The `download.Driver` interface is intentionally object-level. A driver
publishes a `carrack-transfer-driver/v1` descriptor, validates an opaque
reference, and opens one exact finite byte range. The engine
owns every invariant shared by Google Drive and future R2, S3, or GCS adapters:

- a positive expected size and hard byte ceiling;
- a private `<destination>.part` body that is rehashed before resume;
- a private state record that binds the partial or final to the driver, opaque
  reference digest, logical path, expected size, and optional upstream hash;
- exact offset, response length, and total-size validation;
- bounded per-range retries that continue from the durable byte count;
- full-body SHA-256 and optional upstream-hash comparison;
- fsync before publication; and
- atomic no-overwrite publication plus safe adoption of an already verified
  final file.

Objects below 64 MiB use the original single-stream path. A driver must
explicitly declare that concurrent `Open` calls are safe before the engine can
parallelize it. The measured authenticated Google Drive API driver uses eight
concurrent 32 MiB ranges by default, which is also the hard active-range limit;
the confirmation-session public driver remains serial. Parallel mode
preallocates the same-filesystem partial and writes only
disjoint offsets. A completed range becomes reusable only after the partial is
synced and an owner-only range receipt has been atomically published below the
private state directory. Restart rehashes every receipted range before reuse;
a corrupt local range loses only its receipt and is downloaded again. A final
whole-file SHA-256 remains mandatory before the ordinary no-overwrite
publication path runs.

An existing sequential prefix can migrate without discarding bytes. Its size
and SHA-256 are frozen in the parallel state before preallocation, then checked
again on every restart. Current sequential state uses
`carrack-download-state/v3`; parallel state uses v4. Both bind driver revision,
capability generation, and complete descriptor digest. Legacy v1/v2 documents
remain decodable but cannot match an unfinished current transfer, which
prevents an upgraded binary from adopting bytes under a different driver
contract. Completion rewrites compact v3 state before publication and removes
the temporary range receipts.

Adding a driver requires one package under `internal/drivers`, one explicit
registry entry, protocol conformance tests, route-policy tests, and a measured
source need. Empty R2, S3, and GCS stubs are intentionally absent. Common code
may be extracted after two real adapters demonstrate the same requirement.
`carrack-download drivers` emits the complete machine-readable compiled
driver catalog without credentials or source references.

## Google Drive drivers

The initial `google-drive` driver accepts a single public file ID. It enters
through Google's public browser-download endpoint and, for a large file,
parses the bounded virus-scan confirmation form before submitting its dynamic
`uuid` with the same cookie jar. The confirmed URL and cookies stay in memory
for later ranges and source-read retries in that invocation. Confirmation
actions and redirects are restricted to trusted HTTPS Google and
Googleusercontent hosts. The driver also disables content encoding, classifies
quota pages without retaining their HTML, and cancels a response that makes no
read progress for two minutes.

The separate `google-drive-api` driver downloads one file that the operator
explicitly selected through Google Picker. Its OAuth grant is limited to the
non-sensitive `drive.file` scope. It cannot enumerate the user's Drive, and it
never copies, moves, uploads, shares, or deletes a Drive object. Source bytes
stream directly from `www.googleapis.com` into the local Carrack destination,
so the transfer does not consume the user's Drive storage allocation.

`carrack-download authorize google-drive-api` is an explicit interactive
credential lifecycle command, not a fallback inside `Driver.Open`. It uses
PKCE, a random state value, and a loopback-only callback. The downloaded OAuth
desktop-client document and the resulting Carrack token document must both be
regular owner-only files. Refreshes replace the token document atomically with
mode `0600`; tokens, authorization codes, account identity, file IDs, and
physical credential paths never enter receipts or errors. The one-time
authorization URL is operator output and must not be retained in service logs.

The API transport sends its Bearer token only to the pinned HTTPS
`www.googleapis.com` host and rejects redirects. It preserves the same exact
Range and content-length contract as the public driver. An authenticated API
request can still receive a source-file download quota response; authorization
does not promise quota bypass.

`inspect` performs a real one-byte public download in its own process and
therefore creates a separate Google confirmation session. When the controller
already has an independently pinned expected size, it should invoke `fetch`
directly instead of probing immediately beforehand.

Google Drive traffic deliberately uses Go's reviewed
`HTTP_PROXY`, `HTTPS_PROXY`, and `NO_PROXY` environment behavior. That choice
does not apply to object stores automatically. In particular, a future
production direct-R2 driver must set a no-proxy transport and fail rather than
fall back to an indirect route. R2 and generic S3 should remain separate
registry profiles even if they later share signing code.

Folder traversal, shortcut discovery, service-account access, file cloning,
and account rotation are outside both drivers.

## Invocation contract

The source reference and physical data root are environment bindings, not
arguments. The command line contains only a stable driver name, a Carrack
logical path, and finite integrity bounds:

```bash
export CARRACK_GOOGLE_DRIVE_FILE_ID='<public-file-id>'
export CARRACK_DOWNLOAD_ROOT='<absolute-data-root>'

carrack-download inspect google-drive

carrack-download fetch google-drive \
  --logical-path /carrack/example/raw/object.bin \
  --expected-bytes 123456 \
  --maximum-bytes 123456
```

For authenticated access, first create a Google OAuth desktop client with the
Drive API and Google Picker API enabled. Configure only the `drive.file` scope,
install the client JSON as an owner-only file, and authorize the exact finite
file set supplied by the controller:

```bash
export CARRACK_GOOGLE_DRIVE_OAUTH_CLIENT_FILE='<absolute-0600-client-json>'
export CARRACK_GOOGLE_DRIVE_OAUTH_TOKEN_FILE='<absolute-0600-token-json>'
export CARRACK_GOOGLE_DRIVE_PICK_FILE_IDS='<file-id>[,<file-id>...]'

carrack-download authorize google-drive-api \
  --listen-address 127.0.0.1:8765
```

The command emits a one-time authorization URL and waits for its loopback
callback. A browser on another machine requires a temporary authenticated
loopback tunnel to that exact port. After Google Picker returns the selected
IDs and the token has been stored, ordinary invocations use the same source
reference binding as the public driver:

```bash
export CARRACK_GOOGLE_DRIVE_FILE_ID='<authorized-file-id>'
export CARRACK_DOWNLOAD_ROOT='<absolute-data-root>'

carrack-download inspect google-drive-api

carrack-download fetch google-drive-api \
  --logical-path /carrack/example/raw/object.bin \
  --expected-bytes 123456 \
  --maximum-bytes 123456
```

Large-object tuning is explicit and source-neutral:

```bash
carrack-download fetch google-drive-api \
  --logical-path /carrack/example/raw/large-object.bin \
  --expected-bytes 1234567890 \
  --maximum-bytes 1234567890 \
  --range-concurrency 8 \
  --range-bytes 33554432 \
  --parallel-threshold-bytes 67108864
```

`--range-concurrency` is bounded to `1..8` and cannot exceed the selected
driver's declared limit; setting it to `1` keeps a new transfer on the
sequential path. `--range-bytes` is bounded to 1 MiB through 1 GiB. The range
size is frozen when parallel state is first created, while concurrency may
change on a later invocation. A resumed parallel transfer with concurrency `1`
preserves its range receipts and completes them serially.

`CARRACK_DOWNLOAD_STATE_DIRECTORY` may select the private lock and source-
binding state directory. It defaults to the Carrack download directory below
`XDG_STATE_HOME`, or below the user's home state directory when
`XDG_STATE_HOME` is unset. An unbound partial is rejected rather than mixed with
a newly supplied source reference. A same-sized final without an independent
expected hash is adopted only when its complete local hash matches the bound
completion state.

`inspect` requests one byte and reports the declared total. It is source
metadata, not proof of body identity. `fetch` always reports the locally
computed SHA-256. Supply `--expected-sha256` when the publisher provides an
independent digest; without it, expected size pins the transfer while the
computed hash supports local resume and later Carrack acceptance.

Successful output is one `carrack-download-receipt/v2` JSON object. It includes
the driver kind and revision, capability generation, driver descriptor digest,
logical path, byte count, body hash, resume count, attempts, and a SHA-256
digest of the opaque source reference. In parallel mode `attempts` is the sum
of bounded HTTP opens across all ranges. The receipt never includes the
reference, HTTP URL, proxy, physical root, partial path, cookies, or response
body.

Failures emit one `carrack-download-error/v1` JSON object. Google Drive quota
pages use `source_quota_exceeded` and exit status 20. Transient source failures
are marked retryable, but every invocation still stops at its finite attempt
limit. Missing, revoked, or file-incomplete OAuth grants use
`source_access_denied` and exit status 24 rather than silently broadening the
requested scope.
