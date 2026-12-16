---
description: Read before changing browser rendering, session actions, PWA updates or live control state.
---

# Control web

### req-b30001: Public shell and private live state

The public TanStack Start route is prerendered into `dist/client`. It must
render the foundation entry before authentication, without preloading
authenticated control or OIDC login code. Hydration inspects the Carrack
session before opening the operator shell or requesting OIDC login.

- Verified-by: `check:web-check`
- Verified-by: `test:apps/control-web/src/App.test.tsx::uses OIDC only after the Carrack session check reports unauthenticated`

### req-b30002: Static assets and API boundary

Cloudflare serves the built client with SPA fallback and runs the Worker
first for `/api/*`, `/internal/*`, and `/healthz`. Hashed assets are immutable;
the HTML and stable root assets revalidate. The browser consumes the
control API; it is not a second control-state authority.

- Verified-by: `check:ops-check`

### req-b30003: Session credentials are host-scoped

Carrack issues host-only cookies with `Path=/`, `Secure` and bounded lifetime.

| Cookie | SameSite | HttpOnly |
| --- | --- | --- |
| `__Host-carrack_session` | Lax | Yes |
| `__Host-carrack_csrf` | Strict | No |

Session and CSRF credential verification is domain- and session-bound.
The client checks session status with same-origin credentials and no-store.

- Verified-by: `test:apps/control-worker/src/browser_session.rs::verifier_is_domain_and_session_bound`
- Verified-by: `test:apps/control-web/src/auth/session.test.ts::strictly inspects the Carrack session response`

### req-b30004: Browser mutations require CSRF and operator authority

Browser mutation admission requires same-origin browser headers, a valid
operator session and CSRF cookie/header verification against the session.
The UI forwards exactly one nonempty CSRF cookie, not ambiguous duplicates.
Logout uses POST and the browser-action header, and requires confirmation
that the session is unauthenticated.

- Verified-by: `test:apps/control-worker/src/browser_session.rs::same_origin_browser_headers_allow_pwa_webkit_and_reject_cross_site`
- Verified-by: `test:apps/control-web/src/auth/session.test.ts::accepts only one non-empty CSRF cookie`
- Verified-by: `test:apps/control-web/src/auth/session.test.ts::sends the CSRF credential when revoking the session`
- Verified-by: `test:apps/control-web/src/control-plane/browserSnapshot.test.tsx::does not forward ambiguous duplicate CSRF cookies`

### req-b30005: Live snapshot recovery

The UI validates a WebSocket baseline and accepts incremental changes.
If the first frame stalls, fetch the authenticated HTTPS snapshot after
two seconds and poll every 15 seconds until live; close a stale socket after
ten seconds. Retain the last in-memory state while reconnecting, rather than
treating an open socket as current evidence.

- Verified-by: `test:apps/control-web/src/control-plane/browserSnapshot.test.tsx::loads a validated WebSocket baseline`
- Verified-by: `test:apps/control-web/src/control-plane/browserSnapshot.test.tsx::falls back to HTTPS and reconnects when the first WebSocket frame stalls`
- Verified-by: `test:apps/control-web/src/control-plane/browserSnapshot.test.tsx::applies incremental deltas and retains state while reconnecting`

### req-b30006: Session loss differs from authorization failure

A revoked or expired session, including a mutation HTTP 401, returns the
user to session recovery. A forbidden operation does not discard an
otherwise valid session.

- Verified-by: `test:apps/control-web/src/control-plane/browserSnapshot.test.tsx::reports an expired or revoked browser session from the stream close code`
- Verified-by: `test:apps/control-web/src/control-plane/browserSnapshot.test.tsx::reports session loss immediately when a mutation returns HTTP 401`
- Verified-by: `test:apps/control-web/src/control-plane/browserSnapshot.test.tsx::keeps an authorization failure inside the active session`

### req-b30007: Offline shell is not offline control authority

The Vite build stamps the service worker with the digest of emitted client
assets and PWA artwork.

- Precache exact assets; fetch HTML with a generation-specific query and
  store under the stable navigation key before activating.
- Serve cached navigation shell immediately with background revalidation.
- Use cache-first hashed assets; retain one previous asset generation.
- Never intercept or cache API, internal or health responses.

- Verified-by: `check:web-check`
- Verified-by: `test:apps/control-web/src/serviceWorker.test.ts::fetches versioned HTML and stores it under the stable navigation key`

### req-b30008: Installed app update handoff

Check for service worker updates on startup, foreground and reconnect.
Reload once when a replacement worker claims an already controlled page;
do not reload on first installation or make service worker failure fatal.

- Verified-by: `test:apps/control-web/src/pwa.test.ts::checks for updates on startup and foreground and removes lifecycle listeners`
- Verified-by: `test:apps/control-web/src/pwa.test.ts::reloads an installed PWA once after a new worker takes control`
- Verified-by: `test:apps/control-web/src/pwa.test.ts::does not reload when the first worker claims an uncontrolled page`
- Verified-by: `test:apps/control-web/src/pwa.test.ts::does not make service worker failure fatal`

### req-b30009: Archive browser is metadata-only

Browse verified archive metadata through paged directory and generation
requests, not file bodies. Older generations use an exact keyset cursor;
partial cursor tuples are rejected.

- Verified-by: `test:apps/control-web/src/control-plane/BackupFiles.test.tsx::browses only paged verified file metadata`
- Verified-by: `test:apps/control-web/src/control-plane/BackupFiles.test.tsx::loads older generations through an exact keyset cursor`
- Verified-by: `test:apps/control-worker/src/backup_vfs_browser.rs::generation_cursor_requires_one_complete_keyset_tuple`
