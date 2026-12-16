import { createRemoteJWKSet, jwtVerify } from "jose";

import type { Env } from "./types";

export interface BrowserIdentity {
    readonly subject: string;
    readonly email: string;
}

const OPERATOR_SUBJECT = /^[^\s,]{1,256}$/;

const keySets = new Map<string, ReturnType<typeof createRemoteJWKSet>>();

function keySet(teamDomain: string) {
    const existing = keySets.get(teamDomain);
    if (existing !== undefined) return existing;
    const created = createRemoteJWKSet(new URL(`${teamDomain}/cdn-cgi/access/certs`));
    keySets.set(teamDomain, created);
    return created;
}

export async function authenticateBrowser(
    request: Request,
    env: Env,
): Promise<BrowserIdentity | null> {
    if (env.ACCESS_TEAM_DOMAIN === undefined || env.ACCESS_POLICY_AUD === undefined) return null;
    let teamDomain: string;
    try {
        const parsed = new URL(env.ACCESS_TEAM_DOMAIN);
        if (
            parsed.protocol !== "https:" ||
            !parsed.hostname.endsWith(".cloudflareaccess.com") ||
            parsed.username !== "" ||
            parsed.password !== "" ||
            parsed.port !== "" ||
            parsed.pathname !== "/" ||
            parsed.search !== "" ||
            parsed.hash !== ""
        )
            return null;
        teamDomain = parsed.origin;
    } catch {
        return null;
    }
    const token = request.headers.get("cf-access-jwt-assertion");
    if (token === null || token.length > 16 * 1024) return null;
    try {
        const { payload } = await jwtVerify(token, keySet(teamDomain), {
            issuer: teamDomain,
            audience: env.ACCESS_POLICY_AUD,
            algorithms: ["RS256"],
        });
        if (
            payload.type !== "app" ||
            typeof payload.sub !== "string" ||
            payload.sub.length < 1 ||
            typeof payload.email !== "string" ||
            payload.email.length < 3
        )
            return null;
        return { subject: payload.sub, email: payload.email };
    } catch {
        return null;
    }
}

export async function authenticateBrowserMutation(
    request: Request,
    env: Env,
): Promise<BrowserIdentity | null> {
    const origin = request.headers.get("origin");
    const fetchSite = request.headers.get("sec-fetch-site");
    if (
        origin === null ||
        origin !== new URL(request.url).origin ||
        (fetchSite !== null && fetchSite !== "same-origin") ||
        request.headers.get("x-carrack-browser-action") !== "1" ||
        request.headers.get("content-type")?.split(";", 1)[0]?.trim() !== "application/json"
    )
        return null;
    return authenticateBrowser(request, env);
}

export function browserCanMutate(identity: BrowserIdentity, env: Env): boolean {
    if (env.ACCESS_OPERATOR_SUBJECTS === undefined) return false;
    const subjects = env.ACCESS_OPERATOR_SUBJECTS.split(",");
    if (
        subjects.length < 1 ||
        subjects.length > 64 ||
        subjects.some((subject) => !OPERATOR_SUBJECT.test(subject))
    )
        return false;
    return subjects.includes(identity.subject);
}
