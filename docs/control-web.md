---
description: "Consult the rendering and PWA contract before changing control-web routes, static assets or mobile behavior."
---

# Control web rendering and PWA contract

`apps/control-web` is a TanStack Start application served as Cloudflare static
assets beside the Rust control Worker. The public `/` route is prerendered at
build time. It contains the complete foundation entry in the first HTML
response, then hydrates in the browser, inspects the Carrack session, and opens
the live operator surface. Carrack does not run a per-request JavaScript server.

The build output is `apps/control-web/dist/client`. Cloudflare must serve that
directory with SPA fallback and run the Worker first for `/api/*`,
`/internal/*`, and `/healthz`. Hashed files below `/assets/` are immutable;
the HTML shell and stable root assets revalidate.

Cloudflare publishes the static assets and Rust Worker as one immutable Worker
version. A web release therefore must not use an unguarded `wrangler deploy`:
derive your private production Wrangler config from
`apps/control-worker/wrangler.production.example.jsonc`, validate it with
`ops/check-control-deploy-config <config>`, confirm and apply every reviewed
production D1 migration separately, and deploy from a clean committed checkout
using your deployment wrapper (passing `--keep-vars --containers-rollout=none`
when container images are unchanged). A database migration remains a separate,
explicit production operation and must never be applied implicitly.

## PWA lifecycle

The Vite build stamps `sw.js` with a digest of the exact client assets and PWA
artwork. Installation fetches the HTML through a generation-specific query,
normalizes it under the `/` navigation cache key, and precaches its exact
hashed chunks, manifest, and icons as one transaction. The versioned fetch
prevents a fronting CDN's stale stable-path response from reintroducing an old
application shell after deployment. A failed installation leaves the previous
generation active.

Navigations use the verified cached shell immediately and revalidate it in the
background. Hashed assets are cache-first. Control API and health requests are
never intercepted or stored by the service worker: offline Carrack may render
its application shell and last in-memory snapshot, but must not present cached
control-plane responses as current evidence.

The live WebSocket remains the incremental state path, but it is not allowed to
block the first usable screen. If no verified frame arrives within two seconds,
the shell loads the authenticated HTTPS snapshot and polls that endpoint every
15 seconds until the stream becomes live. An open socket that produces no frame
is closed after ten seconds so normal reconnect backoff can replace it.

An installed app checks for a new worker whenever it returns to the foreground
or reconnects. Existing installations reload once after the new worker claims
the page; a first installation does not reload. One prior asset generation is
retained during the claim-to-reload handoff so an old lazy import cannot fail.

## Mobile and installed mode

The document uses `viewport-fit=cover`. The foundation entry consumes every
safe-area inset. The operator shell consumes the top and side insets. The fixed
navigation surface is anchored to the layout viewport bottom with no additional
bottom padding. Standalone WebKit already places that viewport against one
native safe edge: adding `safe-area-inset-bottom` creates a second empty band,
while extending the action row below the viewport can clip its labels. The
document theme surface paints any native pixels excluded from the layout
viewport. Controls keep a 16px input font to prevent iOS focus zoom. Hover-only
elevation is gated to real hover-capable pointers, and tooltips are disabled on
touch-only devices. The layout supports portrait, landscape, browser, and
standalone display modes.
