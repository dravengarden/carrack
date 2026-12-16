interface SessionStatus {
    readonly authenticated: boolean;
}

function parseSessionStatus(value: unknown): SessionStatus | null {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const authenticated = "authenticated" in value ? value.authenticated : null;
    return typeof authenticated === "boolean" ? { authenticated } : null;
}

export function browserCsrfCredential(): string | null {
    if (typeof document === "undefined") return null;
    const values = document.cookie
        .split(";")
        .map((part) => part.trim())
        .filter((part) => part.startsWith("__Host-carrack_csrf="))
        .map((part) => part.slice("__Host-carrack_csrf=".length));
    return values.length === 1 && values[0] !== "" ? values[0] : null;
}

export async function inspectBrowserSession(signal: AbortSignal): Promise<boolean> {
    const response = await fetch("/api/v1/auth/session", {
        cache: "no-store",
        credentials: "same-origin",
        headers: { Accept: "application/json" },
        signal,
    });
    if (!response.ok) return false;
    const status = parseSessionStatus(await response.json());
    return status?.authenticated === true;
}

export async function logoutBrowserSession(): Promise<void> {
    const csrf = browserCsrfCredential();
    const response = await fetch("/api/v1/auth/logout", {
        method: "POST",
        cache: "no-store",
        credentials: "same-origin",
        headers: {
            Accept: "application/json",
            "X-Carrack-Browser-Action": "1",
            ...(csrf === null ? {} : { "X-Carrack-CSRF": csrf }),
        },
    });
    const status = response.ok ? parseSessionStatus(await response.json()) : null;
    if (status?.authenticated !== false) {
        throw new Error("Carrack session logout failed");
    }
}
