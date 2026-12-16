import { afterEach, describe, expect, it, vi } from "vitest";
import { browserCsrfCredential, inspectBrowserSession, logoutBrowserSession } from "./session";

afterEach(() => {
    vi.unstubAllGlobals();
});

describe("Carrack browser session", () => {
    it("accepts only one non-empty CSRF cookie", () => {
        vi.stubGlobal("document", {
            cookie: "other=value; __Host-carrack_csrf=credential",
        });
        expect(browserCsrfCredential()).toBe("credential");

        vi.stubGlobal("document", {
            cookie: "__Host-carrack_csrf=first; __Host-carrack_csrf=second",
        });
        expect(browserCsrfCredential()).toBeNull();
    });

    it("strictly inspects the Carrack session response", async () => {
        vi.stubGlobal(
            "fetch",
            vi.fn(async () => Response.json({ authenticated: true })),
        );
        expect(await inspectBrowserSession(new AbortController().signal)).toBe(true);
    });

    it("sends the CSRF credential when revoking the session", async () => {
        vi.stubGlobal("document", { cookie: "__Host-carrack_csrf=credential" });
        let request: RequestInit | undefined;
        vi.stubGlobal("fetch", async (_input: RequestInfo | URL, init?: RequestInit) => {
            request = init;
            return Response.json({ authenticated: false });
        });

        await logoutBrowserSession();

        expect(request?.method).toBe("POST");
        expect(request?.credentials).toBe("same-origin");
        const headers = new Headers(request?.headers);
        expect(headers.get("x-carrack-browser-action")).toBe("1");
        expect(headers.get("x-carrack-csrf")).toBe("credential");
    });
});
