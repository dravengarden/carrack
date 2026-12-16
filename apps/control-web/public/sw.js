// Carrack PWA service worker: an atomic offline application shell with live
// control-plane requests kept strictly network-owned. VERSION and SHELL_ASSETS
// are stamped from the exact emitted client bundle by vite.config.ts.
const VERSION = "carrack-dev";
const SHELL_ASSETS = [];
const SHELL_CACHE = `${VERSION}-shell`;
const ASSET_CACHE = `${VERSION}-assets`;
const SHELL = [
    "/",
    "/manifest.webmanifest",
    "/carrack-mark.svg",
    "/carrack-pwa-192.png",
    "/carrack-pwa-512.png",
    "/carrack-apple-touch-icon.png",
].concat(SHELL_ASSETS);

function freshShellRequest() {
    const url = new URL("/", self.location.origin);
    url.searchParams.set("__carrack_shell", VERSION);
    return new Request(url, {
        cache: "reload",
        credentials: "same-origin",
    });
}

async function fetchFreshShell() {
    const response = await fetch(freshShellRequest());
    if (!response.ok || response.type !== "basic") {
        throw new Error(`Carrack shell fetch failed: ${response.status}`);
    }
    return response;
}

self.addEventListener("install", (event) => {
    event.waitUntil(
        (async () => {
            const cache = await caches.open(SHELL_CACHE);
            await cache.addAll(SHELL.filter((path) => path !== "/"));
            // A fronting CDN may retain the stable `/` response beyond a
            // Worker deployment. Fetch through a generation-specific URL,
            // then normalize the verified response under the navigation key.
            await cache.put("/", await fetchFreshShell());
            await self.skipWaiting();
        })(),
    );
});

self.addEventListener("activate", (event) => {
    event.waitUntil(
        (async () => {
            const keys = await caches.keys();
            const carrackKeys = keys.filter((key) => key.startsWith("carrack-"));
            const previousVersionKeys = carrackKeys.filter(
                (key) => key !== SHELL_CACHE && key !== ASSET_CACHE,
            );

            // Keep one previous shell/asset pair during the claim → reload handoff.
            // An already-open tab can still ask for one old lazy chunk in that
            // window; deleting every old cache first would make that import fail.
            const previousPrefixes = [
                ...new Set(previousVersionKeys.map((key) => key.replace(/-(?:shell|assets)$/, ""))),
            ];
            const keepPrevious = previousPrefixes.at(-1);
            await Promise.all(
                previousVersionKeys
                    .filter((key) => keepPrevious === undefined || !key.startsWith(keepPrevious))
                    .map((key) => caches.delete(key)),
            );
            await self.clients.claim();
        })(),
    );
});

function isControlRequest(pathname) {
    return (
        pathname.startsWith("/api/") ||
        pathname.startsWith("/internal/") ||
        pathname === "/healthz"
    );
}

self.addEventListener("fetch", (event) => {
    const request = event.request;
    if (request.method !== "GET") return;

    const url = new URL(request.url);
    if (url.origin !== self.location.origin || isControlRequest(url.pathname)) return;

    if (request.mode === "navigate") {
        event.respondWith(
            caches.open(SHELL_CACHE).then(async (cache) => {
                const cached = await cache.match("/");
                const network = fetchFreshShell()
                    .then((response) => {
                        event.waitUntil(cache.put("/", response.clone()));
                        return response;
                    })
                    .catch(() => cached ?? Response.error());

                // Installed PWAs launch immediately from the verified shell.
                // Revalidation stays in flight so an ordinary browser visit or
                // the next worker generation still converges to the deployment.
                if (cached !== undefined) {
                    event.waitUntil(network.then(() => undefined));
                    return cached;
                }
                return network;
            }),
        );
        return;
    }

    if (url.pathname.startsWith("/assets/")) {
        event.respondWith(
            caches.open(ASSET_CACHE).then(async (cache) => {
                const cached = (await cache.match(request)) ?? (await caches.match(request));
                if (cached !== undefined) return cached;
                const response = await fetch(request);
                if (response.ok && response.type === "basic") {
                    event.waitUntil(cache.put(request, response.clone()));
                }
                return response;
            }),
        );
        return;
    }

    event.respondWith(
        fetch(request).catch(async () => (await caches.match(request)) ?? Response.error()),
    );
});
