import { createHash } from "node:crypto";
import { existsSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import react from "@vitejs/plugin-react";
import { tanstackStart } from "@tanstack/react-start/plugin/vite";
import { defineConfig, type Plugin } from "vite";

function stampServiceWorker(): Plugin {
    const clientDirectory = resolve(import.meta.dirname, "dist/client");

    return {
        name: "carrack-stamp-service-worker",
        apply: "build",
        closeBundle() {
            const serviceWorkerPath = resolve(clientDirectory, "sw.js");
            if (!existsSync(serviceWorkerPath)) return;

            const source = readFileSync(serviceWorkerPath, "utf8");
            if (!source.includes('const VERSION = "carrack-dev";')) return;

            const assetDirectory = resolve(clientDirectory, "assets");
            const assets = existsSync(assetDirectory)
                ? readdirSync(assetDirectory)
                      .filter((name) => statSync(resolve(assetDirectory, name)).isFile())
                      .map((name) => `/assets/${name}`)
                      .sort()
                : [];
            if (assets.length === 0) {
                throw new Error("Carrack PWA build did not emit any client assets");
            }

            const digest = createHash("sha256");
            for (const asset of assets) {
                digest.update(asset);
                digest.update(readFileSync(resolve(clientDirectory, asset.slice(1))));
            }
            for (const path of [
                "manifest.webmanifest",
                "carrack-mark.svg",
                "carrack-pwa-192.png",
                "carrack-pwa-512.png",
                "carrack-apple-touch-icon.png",
            ]) {
                digest.update(path);
                digest.update(readFileSync(resolve(clientDirectory, path)));
            }

            const version = `carrack-${digest.digest("hex").slice(0, 12)}`;
            const output = source
                .replace(
                    'const VERSION = "carrack-dev";',
                    `const VERSION = ${JSON.stringify(version)};`,
                )
                .replace(
                    "const SHELL_ASSETS = [];",
                    `const SHELL_ASSETS = ${JSON.stringify(assets)};`,
                );
            if (!output.includes(version) || !output.includes(JSON.stringify(assets))) {
                throw new Error("Carrack PWA service-worker placeholders were not replaced");
            }
            writeFileSync(serviceWorkerPath, output);
        },
    };
}

export default defineConfig({
    build: {
        emptyOutDir: true,
        target: "es2022",
    },
    plugins: [
        // Carrack has one public route. Prerender it so the complete foundation
        // entry is useful HTML on the first response while the authenticated
        // control plane continues to hydrate and fetch live state in-browser.
        tanstackStart({
            prerender: {
                enabled: true,
                autoStaticPathsDiscovery: false,
                crawlLinks: false,
            },
            pages: [{ path: "/", prerender: { enabled: true } }],
        }),
        react(),
        stampServiceWorker(),
    ],
});
