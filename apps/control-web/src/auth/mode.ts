export function oidcLoginEnabled(): boolean {
    return import.meta.env.VITE_OIDC_LOGIN_ENABLED === "true";
}

export function oidcProviderName(): string {
    return import.meta.env.VITE_OIDC_PROVIDER_NAME?.trim() || "SSO";
}

export function oidcAuthPrefix(): string {
    const configured = import.meta.env.VITE_OIDC_AUTH_PREFIX?.trim().replace(/\/+$/u, "");
    // Keep all provider actions on the current origin, including requests
    // that carry a passkey assertion or a pending handoff verifier.
    return configured && /^\/[A-Za-z0-9_-]+(?:\/[A-Za-z0-9_-]+)*$/u.test(configured)
        ? configured
        : "/api/v1/auth/oidc";
}

export function oidcErrorParam(): string {
    return import.meta.env.VITE_OIDC_ERROR_PARAM?.trim() || "auth_error";
}

export function oidcPasskeyEnabled(): boolean {
    return import.meta.env.VITE_OIDC_PASSKEY_ENABLED === "true";
}

export function oidcPwaHandoffEnabled(): boolean {
    return import.meta.env.VITE_OIDC_PWA_HANDOFF_ENABLED === "true";
}
