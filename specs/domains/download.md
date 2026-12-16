---
description: Read before changing finite object downloads, driver admission, resume state or local publication.
---

# Finite download runtime

### req-d40001: One explicit object, read-only drivers

The Go runtime accepts an opaque reference for one object; its compiled
registry contains only `google-drive` and `google-drive-api`. Drivers expose
stat/read/exact-range capabilities, not listing, mutation or lifecycle
authority. Register new adapters explicitly with a validated active descriptor.
Reference and physical root come from environment bindings, not CLI arguments.

- Verified-by: `test:runtimes/carrack-download/cmd/carrack-download/main_test.go::TestRunDriversEmitsValidatedCompiledCatalog`
- Verified-by: `test:runtimes/carrack-download/cmd/carrack-download/main_test.go::TestRunRejectsSourceReferenceOnArguments`

### req-d40002: Logical destination mapping

Map canonical `/carrack/<source>/{raw,derived}/<key>` paths beneath an
absolute configured root. Reject noncanonical paths, traversal, backslashes,
invalid source names and other dataset classes.

- Verified-by: `test:runtimes/carrack-download/internal/download/path_test.go::TestResolveDestinationRejectsUnsafePaths`

### req-d40003: Inspection is not body verification

Inspect opens offset zero with length one and reports the declared total and
descriptor/reference identities, not a body hash. Fetch requires independently
supplied positive expected bytes within the hard maximum and driver bounds.

- Verified-by: `test:runtimes/carrack-download/internal/drivers/googledrive/driver_test.go::TestInspectUsesOneByteRange`

### req-d40004: Bound resume identity

Serialize updates per logical path with private state and a lock.
An unfinished partial must match all of:

- driver kind, version, capability generation and descriptor SHA-256;
- SHA-256 of driver name, NUL, opaque reference;
- logical path, expected size and optional expected SHA-256.

Sequential state is v3 and parallel state v4; legacy v1/v2 can be decoded
but cannot match current resume identity.

- Verified-by: `test:runtimes/carrack-download/internal/download/engine_test.go::TestEngineRejectsPartialBoundToDifferentSource`

### req-d40005: Bounded sequential continuation

Rehash the existing private `.part` prefix before resume. Validate returned
offset, length and object total before appending; retry classified transient
failures within the attempt budget (1–20 per request) from persisted progress. Never accept
bytes beyond the pinned expected length.

- Verified-by: `test:runtimes/carrack-download/internal/download/engine_test.go::TestEngineResumesPartial`
- Verified-by: `test:runtimes/carrack-download/internal/download/engine_test.go::TestEngineRetriesFromDurableProgress`
- Verified-by: `test:runtimes/carrack-download/internal/download/engine_test.go::TestEngineRejectsChangedSourceBeforeWriting`

### req-d40006: Parallel range admission

| Parameter | Default | Bound |
| --- | --- | --- |
| Active ranges | up to 8 | 1–8 and driver concurrency limit |
| Range bytes | 32 MiB | 1 MiB–1 GiB and driver range limit |
| Parallel threshold | 64 MiB | positive |

The public confirmation-session driver is serial; API driver opts into
concurrent opens. A new transfer below threshold or with concurrency one
uses sequential mode, as does an object fitting in one range. Resumed
parallel state retains its original range size even when concurrency changes.

- Verified-by: `test:runtimes/carrack-download/internal/download/parallel_test.go::TestDriverMustOptIntoConcurrentRanges`
- Verified-by: `test:runtimes/carrack-download/internal/download/parallel_test.go::TestEngineFetchesBoundedParallelRanges`
- Verified-by: `test:runtimes/carrack-download/cmd/carrack-download/main_test.go::TestRunFetchRejectsOutOfBoundsRangeConcurrency`

### req-d40007: Range receipts are durable reuse evidence

Preallocate a private partial and write disjoint offsets. Sync the body
before publishing a range receipt; rehash each receipted range on restart.
Redownload corrupt ranges. A migrated sequential prefix retains its size
and digest and must pass revalidation before reuse.

- Verified-by: `test:runtimes/carrack-download/internal/download/parallel_test.go::TestEngineResumesVerifiedParallelRange`
- Verified-by: `test:runtimes/carrack-download/internal/download/parallel_test.go::TestEngineRedownloadsCorruptParallelRange`
- Verified-by: `test:runtimes/carrack-download/internal/download/parallel_test.go::TestEngineMigratesSequentialPrefixToParallelRanges`

### req-d40008: Full-body verification and immutable publication

Compute the complete SHA-256 and compare any supplied expected digest.
Sync before no-overwrite publication. Adopt an existing regular final only
after size and digest verification against the upstream hash or matching
completed state. Reject conflicts rather than replace the final.

- Verified-by: `test:runtimes/carrack-download/internal/download/engine_test.go::TestEngineFetchAndAdopt`
- Verified-by: `test:runtimes/carrack-download/internal/download/engine_test.go::TestEngineRemovesFullPartialWithWrongExpectedHash`
- Verified-by: `test:runtimes/carrack-download/internal/download/engine_test.go::TestEngineRequiresStateToAdoptWithoutUpstreamHash`
- Verified-by: `test:runtimes/carrack-download/internal/download/engine_test.go::TestEngineNeverOverwritesConflictingFinal`

### req-d40009: Google public confirmation stays within its session

Bound confirmation-form parsing, restrict actions and redirects to trusted
HTTPS Google hosts, and reuse the confirmed URL and cookies in memory.
Validate exact Content-Range and length; accept a full response only for
an exact whole-object request starting at zero. Cancel stalled body reads.

- Verified-by: `test:runtimes/carrack-download/internal/drivers/googledrive/driver_test.go::TestOpenConfirmsLargeFileAndRefreshesSession`
- Verified-by: `test:runtimes/carrack-download/internal/drivers/googledrive/driver_test.go::TestOpenRejectsUntrustedConfirmationAction`
- Verified-by: `test:runtimes/carrack-download/internal/drivers/googledrive/driver_test.go::TestOpenRejectsMismatchedContentRange`
- Verified-by: `test:runtimes/carrack-download/internal/drivers/googledrive/driver_test.go::TestOpenAcceptsExactFullResponseOnlyAtOffsetZero`

### req-d40010: Google authenticated access remains narrowly scoped

Explicit authorization uses Google Picker, PKCE, random state and loopback
callback with only the `drive.file` scope. Keep client and token files
owner-only; atomically persist refreshed tokens. Send the bearer only to
the pinned HTTPS API host and reject redirects. Fetch never initiates
interactive authorization.

- Verified-by: `test:runtimes/carrack-download/internal/drivers/googledrive/api_test.go::TestAuthorizeUsesPickerPKCEAndWritesPrivateToken`
- Verified-by: `test:runtimes/carrack-download/internal/drivers/googledrive/api_test.go::TestTokenResponseRejectsBroaderScope`
- Verified-by: `test:runtimes/carrack-download/internal/drivers/googledrive/api_test.go::TestOAuthClientRejectsGroupReadableFile`
- Verified-by: `test:runtimes/carrack-download/internal/drivers/googledrive/api_test.go::TestOAuthTokenManagerRefreshesAndPersistsToken`
- Verified-by: `test:runtimes/carrack-download/internal/drivers/googledrive/api_test.go::TestOAuthRoundTripperPinsHostAndAddsBearer`

### req-d40011: Route choice is driver-specific

Both Google drivers declare reviewed proxy environment routing, and their
HTTP transports explicitly use Go's environment proxy selection. Do not
reuse this route policy for direct R2; see the
[Hawk route contract](transfer/materialization-and-tuning.md#req-d42001-direct-hawk-payload-route).

### req-d40012: Redacted terminal evidence

Success emits `carrack-download-receipt/v2` with logical path, descriptor
identity, source digest, byte count, complete SHA-256 and attempt/resume
accounting. Errors use `carrack-download-error/v1` with classified code and
retryability, not raw causes or response bodies. Quota and access denial
remain distinct failures; authentication does not confer quota immunity.

- Verified-by: `test:runtimes/carrack-download/internal/download/errors_test.go::TestClassifiedErrorDoesNotRenderCause`
- Verified-by: `test:runtimes/carrack-download/internal/drivers/googledrive/api_test.go::TestAPIDriverClassifiesQuotaAndAccessWithoutBodyLeak`
- Verified-by: `test:runtimes/carrack-download/internal/drivers/googledrive/driver_test.go::TestOpenClassifiesQuotaHTMLWithoutLeakingBody`
