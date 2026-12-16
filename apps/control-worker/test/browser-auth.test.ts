import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { afterEach, describe, expect, it, vi } from "vitest";

import {
    authenticateBrowser,
    authenticateBrowserMutation,
    browserCanMutate,
} from "../src/browser-auth";
import type { Env } from "../src/types";

afterEach(() => vi.unstubAllGlobals());

async function signedToken(issuer: string, audience: string, payload: Record<string, unknown>) {
    const { privateKey, publicKey } = await generateKeyPair("RS256");
    const publicJwk = await exportJWK(publicKey);
    vi.stubGlobal(
        "fetch",
        vi.fn(async () =>
            Response.json({
                keys: [{ ...publicJwk, kid: "test-key", alg: "RS256", use: "sig" }],
            }),
        ),
    );
    return new SignJWT(payload)
        .setProtectedHeader({ alg: "RS256", kid: "test-key" })
        .setIssuer(issuer)
        .setAudience(audience)
        .setIssuedAt()
        .setExpirationTime("5m")
        .sign(privateKey);
}

function env(teamDomain?: string, audience?: string, operatorSubjects?: string): Env {
    return {
        CONTROL_DB: {} as D1Database,
        CONTROL_API_TOKEN: "unused",
        ENROLLMENT_DERIVATION_KEY: "unused",
        CARRACK_ENVIRONMENT: "test",
        ACCESS_TEAM_DOMAIN: teamDomain,
        ACCESS_POLICY_AUD: audience,
        ACCESS_OPERATOR_SUBJECTS: operatorSubjects,
    };
}

describe("browser authentication", () => {
    it("fails closed when Access configuration or assertion is absent", async () => {
        const request = new Request("https://control.example/api/v1/browser/snapshot");
        await expect(authenticateBrowser(request, env())).resolves.toBeNull();
        await expect(
            authenticateBrowser(request, env("https://team.cloudflareaccess.com", "aud-1")),
        ).resolves.toBeNull();
        await expect(
            authenticateBrowser(request, env("http://team.cloudflareaccess.com", "aud-1")),
        ).resolves.toBeNull();
        await expect(
            authenticateBrowser(request, env("https://identity.example.com", "aud-1")),
        ).resolves.toBeNull();
    });

    it("accepts one signed identity token for the exact issuer and audience", async () => {
        const issuer = "https://team-valid.cloudflareaccess.com";
        const token = await signedToken(issuer, "aud-valid", {
            type: "app",
            sub: "user-1",
            email: "operator@example.com",
        });
        const request = new Request("https://control.example/api/v1/browser/snapshot", {
            headers: { "cf-access-jwt-assertion": token },
        });
        await expect(authenticateBrowser(request, env(issuer, "aud-valid"))).resolves.toEqual({
            subject: "user-1",
            email: "operator@example.com",
        });
    });

    it("rejects service identities and audience drift", async () => {
        const issuer = "https://team-reject.cloudflareaccess.com";
        const token = await signedToken(issuer, "aud-valid", {
            type: "app",
            sub: "",
            common_name: "service-token.access",
        });
        const request = new Request("https://control.example/api/v1/browser/snapshot", {
            headers: { "cf-access-jwt-assertion": token },
        });
        await expect(authenticateBrowser(request, env(issuer, "aud-valid"))).resolves.toBeNull();
        await expect(authenticateBrowser(request, env(issuer, "aud-other"))).resolves.toBeNull();
    });

    it("requires same-origin JSON action intent for browser mutations", async () => {
        const issuer = "https://team.cloudflareaccess.com";
        const token = await signedToken(issuer, "aud-valid", {
            type: "app",
            sub: "subject-1",
            email: "operator@example.com",
        });
        const headers = {
            "cf-access-jwt-assertion": token,
            "content-type": "application/json",
            origin: "https://control.example",
            "sec-fetch-site": "same-origin",
            "x-carrack-browser-action": "1",
        };
        await expect(
            authenticateBrowserMutation(
                new Request("https://control.example/api/v1/browser/alerts/a:acknowledge", {
                    method: "POST",
                    headers,
                }),
                env(issuer, "aud-valid"),
            ),
        ).resolves.toEqual({ subject: "subject-1", email: "operator@example.com" });
        await expect(
            authenticateBrowserMutation(
                new Request("https://control.example/api/v1/browser/alerts/a:acknowledge", {
                    method: "POST",
                    headers: { ...headers, origin: "https://attacker.example" },
                }),
                env(issuer, "aud-valid"),
            ),
        ).resolves.toBeNull();
    });

    it("authorizes mutations only for an exact configured Access subject", () => {
        const identity = { subject: "subject-1", email: "operator@example.com" };
        expect(browserCanMutate(identity, env(undefined, undefined, "subject-1,subject-2"))).toBe(
            true,
        );
        expect(browserCanMutate(identity, env(undefined, undefined, "subject-10"))).toBe(false);
        expect(browserCanMutate(identity, env(undefined, undefined))).toBe(false);
        expect(browserCanMutate(identity, env(undefined, undefined, "subject-1, subject-2"))).toBe(
            false,
        );
    });
});
