import { readFileSync } from "node:fs";
import vm from "node:vm";
import { resolve } from "node:path";
import { describe, expect, it, vi } from "vitest";

describe("Carrack service worker shell installation", () => {
    it("fetches versioned HTML and stores it under the stable navigation key", async () => {
        const source = readFileSync(resolve(import.meta.dirname, "../public/sw.js"), "utf8");
        const listeners = new Map<
            string,
            (event: { waitUntil(promise: Promise<void>): void }) => void
        >();
        const addAll = vi.fn().mockResolvedValue(undefined);
        const put = vi.fn().mockResolvedValue(undefined);
        const response = { ok: true, type: "basic", status: 200 };
        const fetch = vi.fn().mockResolvedValue(response);
        const skipWaiting = vi.fn().mockResolvedValue(undefined);

        vm.runInNewContext(source, {
            URL,
            Request,
            caches: { open: vi.fn().mockResolvedValue({ addAll, put }) },
            fetch,
            self: {
                location: { origin: "https://carrack.example" },
                addEventListener: (
                    type: string,
                    listener: (event: { waitUntil(promise: Promise<void>): void }) => void,
                ) => listeners.set(type, listener),
                skipWaiting,
            },
        });

        let installation: Promise<void> | undefined;
        listeners.get("install")?.({ waitUntil: (promise) => (installation = promise) });
        await installation;

        expect(addAll).toHaveBeenCalledWith(expect.not.arrayContaining(["/"]));
        const request = fetch.mock.calls[0]?.[0] as Request;
        expect(request.url).toBe("https://carrack.example/?__carrack_shell=carrack-dev");
        expect(request.cache).toBe("reload");
        expect(put).toHaveBeenCalledWith("/", response);
        expect(skipWaiting).toHaveBeenCalledOnce();
    });
});
