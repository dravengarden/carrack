import { afterEach, describe, expect, it, vi } from "vitest";
import {
    oidcAuthPrefix,
    oidcErrorParam,
    oidcLoginEnabled,
    oidcPasskeyEnabled,
    oidcProviderName,
    oidcPwaHandoffEnabled,
} from "./mode";

describe("OIDC deployment configuration", () => {
    afterEach(() => vi.unstubAllEnvs());

    it("uses safe defaults and requires explicit true for every optional mode", () => {
        vi.stubEnv("VITE_OIDC_LOGIN_ENABLED", undefined);
        vi.stubEnv("VITE_OIDC_PASSKEY_ENABLED", undefined);
        vi.stubEnv("VITE_OIDC_PWA_HANDOFF_ENABLED", undefined);
        vi.stubEnv("VITE_OIDC_PROVIDER_NAME", undefined);
        vi.stubEnv("VITE_OIDC_AUTH_PREFIX", undefined);
        vi.stubEnv("VITE_OIDC_ERROR_PARAM", undefined);

        expect(oidcLoginEnabled()).toBe(false);
        expect(oidcPasskeyEnabled()).toBe(false);
        expect(oidcPwaHandoffEnabled()).toBe(false);
        expect(oidcProviderName()).toBe("SSO");
        expect(oidcAuthPrefix()).toBe("/api/v1/auth/oidc");
        expect(oidcErrorParam()).toBe("auth_error");

        vi.stubEnv("VITE_OIDC_LOGIN_ENABLED", "TRUE");
        vi.stubEnv("VITE_OIDC_PASSKEY_ENABLED", "1");
        vi.stubEnv("VITE_OIDC_PWA_HANDOFF_ENABLED", "false");
        expect(oidcLoginEnabled()).toBe(false);
        expect(oidcPasskeyEnabled()).toBe(false);
        expect(oidcPwaHandoffEnabled()).toBe(false);

        vi.stubEnv("VITE_OIDC_LOGIN_ENABLED", "true");
        vi.stubEnv("VITE_OIDC_PASSKEY_ENABLED", "true");
        vi.stubEnv("VITE_OIDC_PWA_HANDOFF_ENABLED", "true");
        expect(oidcLoginEnabled()).toBe(true);
        expect(oidcPasskeyEnabled()).toBe(true);
        expect(oidcPwaHandoffEnabled()).toBe(true);
    });

    it("supports a deployment-specific same-origin prefix", () => {
        vi.stubEnv("VITE_OIDC_AUTH_PREFIX", "/api/v1/auth/example/");
        expect(oidcAuthPrefix()).toBe("/api/v1/auth/example");
    });

    it.each(["https://example.org/auth", "//example.org/auth", "/auth/../other", "/auth?q=1"])(
        "uses the default route instead of an unsafe provider prefix (%s)",
        (prefix) => {
            vi.stubEnv("VITE_OIDC_AUTH_PREFIX", prefix);
            expect(oidcAuthPrefix()).toBe("/api/v1/auth/oidc");
        },
    );
});
