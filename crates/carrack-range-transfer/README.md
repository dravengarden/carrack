# carrack-range-transfer

Runtime-neutral download primitives with no HTTP, OAuth, storage or async
runtime dependencies. Rust 2024, MIT. The native blocking executor requires
Unix positional writes; the planning, accounting and framing kernel does not
perform I/O.

## Consumer boundary

- Validate a runtime-only `RangeEngineConfig`, not a serialized backup profile.
  The constrained preset budgets at most 32 MiB for active buffers, explicit
  stacks, error-body buffers, scheduler samples and idle connections; the
  caller's actual client pools and prepared request/source memory must respect
  these reservations. This bounds transfer-owned allocations, not unrelated
  application RSS. Choose 8–16 MiB for the minimum ranged size as appropriate.
- Implement `RangeObjectSource` per immutable object. Return its exact length
  and full SHA-256, range/attempt ceilings, and a fresh GET for every open
  (including retries/continuations/refreshes). Validate URLs, supply identity
  pins such as signed If-Match, and bound credential/URL preparation by the
  attempt's own deadline, stall interval and cancellation. A source classifies
  non-success status/headers and bounded error body state; only a clean complete
  body is usable as proof of a body-specific condition. The leaf never exchanges
  credentials or follows redirects.
- Supply a `BlockingRangeTransport` with independent HTTP/1.1 connection pools,
  no ambient proxy, transparent decoding, redirects, status-as-error or
  automatic retries. Preserve header occurrences and framed body EOF. Each
  open phase and every read must return within the smaller of the stall
  interval and remaining attempt deadline. Including DNS/connect/TLS is
  mandatory: a response-read timeout alone is insufficient. Observe the
  prepared request's cancellation token within the stall interval. Client
  errors must be reduced to secret-free typed classifications.
- Call `execute_blocking` with explicit `DownloadJob` values, a staging
  directory on the same filesystem as the caller's exact target paths,
  a fresh `CancelToken` and an optional run deadline. The executor reserves
  a sealed aggregate budget, uses at most the configured active range count
  of scoped worker threads, and schedules work lazily. A whole-object request
  does not consume a ranged-object slot. No target is exposed until exact
  length and full SHA-256 are checked; an existing target is never overwritten.
  Promotion is per object, not a multi-object transaction. Every worker drains
  before partial-file/directory cleanup, including on error.
- Async consumers instead use `RangePlan`, `AdmissionGate`,
  `RateLimitLimiter` (with a runtime wake callback), `RunBudget`,
  `RangeContinuationCursor`, `RangeRetryState`, `ErrorBodyReader`, strict
  framing helpers and `TelemetryCollector`. The caller owns waits, timeout
  racing, positional I/O and publication. The collector's exact-sample mode is
  for compatibility with Carrack v1; blocking metrics retain a bounded rolling
  timing window.

## Adapter conformance

The public `conformance::run_transport_conformance` accepts a factory for a
fresh instance of the downstream adapter, optionally with an `InjectedStall`
hook. Install that hook in the actual DNS or TCP connector path: its blocking
method simulates an unresponsive underlying dependency; its deadline-aware
method stalls to the supplied bound. The hook marks the phase entered and has
a finite test watchdog. Do not simulate conformance by returning a timeout
from the factory or bypassing the adapter. Other trials use real loopback TCP
peers, including a stalled TLS handshake, incomplete status/headers, and a
stalled body. Each stall tests the idle bound and the shorter absolute bound.
Cancellation runs the real executor, asserts a read was entered, cancels, and
checks scope drain and empty staging. The small explicit measurement tolerance
accounts for test scheduling, not a relaxed production timeout.

The leaf's own fixture transport self-tests the harness (including negative
adapters); downstream clients must pass the same suite against their real
resolver, connector, TLS and body-reader implementations. The leaf cannot
force an arbitrary blocking implementation to respect a deadline by spawning
an abandoned thread; the timeout/cancellation contract is mandatory.
