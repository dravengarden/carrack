import { oidcAuthPrefix } from "./mode";

export interface PreparedPwaHandoff {
    readonly handoffToken: string;
    readonly handoffChallenge: string;
    readonly codeVerifier: string;
    readonly codeChallenge: string;
}

export interface PendingPwaHandoff {
    readonly handoffToken: string;
    readonly codeVerifier: string;
    readonly startedAt: number;
    readonly expiresAt: number;
}

export type PwaHandoffExchangeResult =
    | { readonly status: "authenticated" }
    | { readonly status: "pending" }
    | { readonly status: "not_found" }
    | { readonly status: "failed" };

function storageKey(): string {
    return `carrack_oidc_pwa_handoff:${oidcAuthPrefix()}`;
}
const HANDOFF_LIFETIME_MS = 300_000;
const BASE64URL_43_RE = /^[A-Za-z0-9_-]{43}$/u;

function toBase64Url(bytes: Uint8Array): string {
    let binary = "";
    for (const byte of bytes) {
        binary += String.fromCodePoint(byte);
    }
    return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

async function sha256Base64Url(value: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return toBase64Url(new Uint8Array(digest));
}

function randomBase64Url32(): string {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    return toBase64Url(bytes);
}

export function clearPendingPwaHandoff(): void {
    try {
        window.sessionStorage?.removeItem(storageKey());
    } catch {
        // Ignore storage restrictions.
    }
}

export function isStandalonePwa(): boolean {
    if (typeof window === "undefined") {
        return false;
    }
    const nav = window.navigator as Navigator & { readonly standalone?: boolean };
    if (nav.standalone === true) {
        return true;
    }
    return typeof window.matchMedia === "function"
        ? window.matchMedia("(display-mode: standalone)").matches
        : false;
}

export async function preparePwaHandoff(): Promise<PreparedPwaHandoff> {
    const handoffToken = randomBase64Url32();
    const codeVerifier = randomBase64Url32();
    const [handoffChallenge, codeChallenge] = await Promise.all([
        sha256Base64Url(handoffToken),
        sha256Base64Url(codeVerifier),
    ]);
    return { handoffToken, handoffChallenge, codeVerifier, codeChallenge };
}

export function buildPwaStartUrl(prepared: PreparedPwaHandoff): string {
    const params = new URLSearchParams({
        mode: "pwa",
        handoff_challenge: prepared.handoffChallenge,
        code_challenge: prepared.codeChallenge,
    });
    return `${oidcAuthPrefix()}/start?${params.toString()}`;
}

export function savePendingPwaHandoff(prepared: PreparedPwaHandoff): PendingPwaHandoff {
    const now = Date.now();
    const pending: PendingPwaHandoff = {
        handoffToken: prepared.handoffToken,
        codeVerifier: prepared.codeVerifier,
        startedAt: now,
        expiresAt: now + HANDOFF_LIFETIME_MS,
    };
    try {
        window.sessionStorage?.setItem(storageKey(), JSON.stringify(pending));
    } catch {
        // Storage may be restricted; in-memory state still works.
    }
    return pending;
}

export function loadPendingPwaHandoff(): PendingPwaHandoff | null {
    try {
        const raw = window.sessionStorage?.getItem(storageKey());
        if (!raw) return null;
        const decoded: unknown = JSON.parse(raw);
        if (
            typeof decoded !== "object" ||
            decoded === null ||
            !("handoffToken" in decoded) ||
            !("codeVerifier" in decoded) ||
            !("startedAt" in decoded) ||
            !("expiresAt" in decoded)
        ) {
            clearPendingPwaHandoff();
            return null;
        }
        const { handoffToken, codeVerifier, startedAt, expiresAt } = decoded;
        if (
            typeof handoffToken !== "string" ||
            typeof codeVerifier !== "string" ||
            typeof startedAt !== "number" ||
            typeof expiresAt !== "number" ||
            !BASE64URL_43_RE.test(handoffToken) ||
            !BASE64URL_43_RE.test(codeVerifier) ||
            expiresAt <= Date.now()
        ) {
            clearPendingPwaHandoff();
            return null;
        }
        return { handoffToken, codeVerifier, startedAt, expiresAt };
    } catch {
        clearPendingPwaHandoff();
        return null;
    }
}

export async function exchangePwaHandoff(
    pending: PendingPwaHandoff,
    signal?: AbortSignal,
): Promise<PwaHandoffExchangeResult> {
    const response = await fetch(`${oidcAuthPrefix()}/handoff/exchange`, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
            handoff_token: pending.handoffToken,
            code_verifier: pending.codeVerifier,
        }),
        ...(signal === undefined ? {} : { signal }),
    });
    if (response.status === 200) return { status: "authenticated" };
    if (response.status === 202) return { status: "pending" };
    if (response.status === 404) return { status: "not_found" };
    return { status: "failed" };
}
