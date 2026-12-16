import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { OidcLoginForm } from "./OidcLoginForm";
import { clearPendingPwaHandoff } from "./oidcPwaHandoff";

function mockPasskeySupport(): ReturnType<typeof vi.fn> {
    vi.stubGlobal("PublicKeyCredential", class MockPublicKeyCredential {});
    const get = vi.fn();
    Object.defineProperty(globalThis.navigator, "credentials", {
        value: { get },
        configurable: true,
    });
    return get;
}

describe("OidcLoginForm", () => {
    beforeEach(() => {
        vi.stubEnv("VITE_OIDC_PROVIDER_NAME", undefined);
        vi.stubEnv("VITE_OIDC_AUTH_PREFIX", undefined);
        vi.stubEnv("VITE_OIDC_ERROR_PARAM", undefined);
        vi.stubEnv("VITE_OIDC_PASSKEY_ENABLED", undefined);
        vi.stubEnv("VITE_OIDC_PWA_HANDOFF_ENABLED", undefined);
    });

    afterEach(() => {
        clearPendingPwaHandoff();
        window.history.replaceState(null, "", "/");
        vi.restoreAllMocks();
        vi.unstubAllGlobals();
        vi.unstubAllEnvs();
        Reflect.deleteProperty(window.navigator, "standalone");
        Reflect.deleteProperty(window.navigator, "credentials");
    });

    it("renders a single SSO action with no email or password inputs by default", () => {
        render(<OidcLoginForm />);

        const link = screen.getByRole("link", { name: "Continue with SSO" });
        expect(link).toHaveAttribute("href", "/api/v1/auth/oidc/start");
        expect(link).not.toHaveAttribute("target");
        expect(document.querySelector('[data-oidc-consumer-ui="v2"]')).not.toBeNull();
        expect(screen.queryByRole("textbox")).not.toBeInTheDocument();
        expect(screen.queryByLabelText(/email|password/i)).not.toBeInTheDocument();
    });

    it("does not prepare handoffs or request passkey options unless explicitly enabled", () => {
        Object.defineProperty(window.navigator, "standalone", {
            value: true,
            configurable: true,
        });
        const get = mockPasskeySupport();
        const fetchMock = vi.spyOn(globalThis, "fetch");

        render(<OidcLoginForm />);

        const link = screen.getByRole("link", { name: "Continue with SSO" });
        expect(link).toHaveAttribute("href", "/api/v1/auth/oidc/start");
        expect(link).not.toHaveAttribute("target");
        expect(screen.queryByRole("button", { name: /passkey/i })).not.toBeInTheDocument();
        expect(fetchMock).not.toHaveBeenCalled();
        expect(get).not.toHaveBeenCalled();
    });

    it("uses the configured provider's PKCE handoff in an installed standalone PWA when enabled", async () => {
        vi.stubEnv("VITE_OIDC_PROVIDER_NAME", "Example Identity");
        vi.stubEnv("VITE_OIDC_AUTH_PREFIX", "/api/v1/auth/example/");
        vi.stubEnv("VITE_OIDC_PWA_HANDOFF_ENABLED", "true");
        Object.defineProperty(window.navigator, "standalone", {
            value: true,
            configurable: true,
        });
        const fetchMock = vi
            .spyOn(globalThis, "fetch")
            .mockResolvedValue(Response.json({ status: "pending" }, { status: 202 }));

        render(<OidcLoginForm />);

        const link = await waitFor(() => {
            const candidate = screen.getByRole("link", { name: "Continue with Example Identity" });
            expect(candidate.getAttribute("href")).toMatch(
                /^\/api\/v1\/auth\/example\/start\?mode=pwa&handoff_challenge=[A-Za-z0-9_-]{43}&code_challenge=[A-Za-z0-9_-]{43}$/u,
            );
            return candidate;
        });
        expect(link).toHaveAttribute("target", "_blank");

        fireEvent.click(link);
        expect(screen.getByRole("alert")).toHaveTextContent(/return to Carrack/i);
        expect(screen.getByRole("alert")).toHaveTextContent(/Example Identity/);
        await waitFor(() => {
            expect(fetchMock).toHaveBeenCalledWith(
                "/api/v1/auth/example/handoff/exchange",
                expect.objectContaining({ method: "POST", credentials: "same-origin" }),
            );
        });
    });

    it("keeps ordinary same-window OIDC navigation when only the PWA extension is enabled", () => {
        vi.stubEnv("VITE_OIDC_PWA_HANDOFF_ENABLED", "true");

        render(<OidcLoginForm />);

        const link = screen.getByRole("link", { name: "Continue with SSO" });
        expect(link).toHaveAttribute("href", "/api/v1/auth/oidc/start");
        expect(link).not.toHaveAttribute("target");
    });

    it("shows a bounded alert for default callback errors and cleans the query string", () => {
        window.history.replaceState(null, "", "/?auth_error=denied");
        render(<OidcLoginForm />);

        expect(screen.getByRole("alert")).toHaveTextContent("The SSO sign-in was denied");
        expect(window.location.search).toBe("");
    });

    it("uses custom callback error parameters without removing unrelated URL state", () => {
        vi.stubEnv("VITE_OIDC_PROVIDER_NAME", "Example Identity");
        vi.stubEnv("VITE_OIDC_ERROR_PARAM", "example_error");
        window.history.replaceState(null, "", "/?example_error=cancelled&keep=1#section");
        render(<OidcLoginForm />);

        expect(screen.getByRole("alert")).toHaveTextContent(
            "The Example Identity sign-in was cancelled",
        );
        expect(window.location.search).toBe("?keep=1");
        expect(window.location.hash).toBe("#section");
    });

    it("prefetches passkey options from the configured provider only when enabled and supported", async () => {
        vi.stubEnv("VITE_OIDC_AUTH_PREFIX", "/api/v1/auth/example");
        vi.stubEnv("VITE_OIDC_PASSKEY_ENABLED", "true");
        mockPasskeySupport();
        const fetchMock = vi.spyOn(globalThis, "fetch").mockResolvedValue(
            Response.json(
                {
                    publicKey: {
                        challenge: "AQIDBA",
                        rpId: "example.com",
                        userVerification: "required",
                    },
                    expires_in: 300,
                },
                { status: 200 },
            ),
        );

        render(<OidcLoginForm />);
        await waitFor(() => {
            expect(fetchMock).toHaveBeenCalledWith(
                "/api/v1/auth/example/passkey/options",
                expect.objectContaining({ method: "POST", credentials: "same-origin" }),
            );
        });
        expect(
            screen.getByRole("button", { name: "Sign in with Face ID / Passkey" }),
        ).toBeInTheDocument();
    });
});
