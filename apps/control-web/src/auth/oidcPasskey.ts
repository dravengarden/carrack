// Dependency-free WebAuthn helpers for optional in-PWA passkey sign-in.

export interface SerializedPasskeyDescriptor {
    readonly type: "public-key";
    readonly id: string;
    readonly transports?: AuthenticatorTransport[];
}

export interface SerializedPasskeyRequestOptions {
    readonly challenge: string;
    readonly rpId?: string;
    readonly timeout?: number;
    readonly userVerification?: UserVerificationRequirement;
    readonly allowCredentials?: readonly SerializedPasskeyDescriptor[];
}

export interface PasskeyOptionsResponse {
    readonly publicKey: SerializedPasskeyRequestOptions;
    readonly expires_in: number;
}

export interface SerializedAssertionResponse {
    readonly id: string;
    readonly rawId: string;
    readonly type: "public-key";
    readonly authenticatorAttachment?: string;
    readonly response: {
        readonly authenticatorData: string;
        readonly clientDataJSON: string;
        readonly signature: string;
        readonly userHandle?: string;
    };
    readonly clientExtensionResults: AuthenticationExtensionsClientOutputs;
}

function base64urlToBytes(value: string): Uint8Array<ArrayBuffer> {
    const normalized = value.replaceAll("-", "+").replaceAll("_", "/");
    const padded = normalized + "=".repeat((4 - (normalized.length % 4)) % 4);
    const binary = globalThis.atob(padded);
    const buffer = new ArrayBuffer(binary.length);
    const bytes = new Uint8Array(buffer);
    for (let index = 0; index < binary.length; index += 1) {
        bytes[index] = binary.charCodeAt(index);
    }
    return bytes;
}

function bytesToBase64url(buffer: ArrayBuffer): string {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    for (const byte of bytes) {
        binary += String.fromCharCode(byte);
    }
    return globalThis.btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

export function preparePasskeyRequestOptions(
    input: SerializedPasskeyRequestOptions,
): PublicKeyCredentialRequestOptions {
    const options: PublicKeyCredentialRequestOptions = {
        challenge: base64urlToBytes(input.challenge),
        userVerification: input.userVerification ?? "required",
        timeout: input.timeout ?? 120_000,
    };
    if (input.rpId !== undefined && input.rpId !== "") {
        options.rpId = input.rpId;
    }
    if (Array.isArray(input.allowCredentials) && input.allowCredentials.length > 0) {
        options.allowCredentials = input.allowCredentials.map((cred) => ({
            type: "public-key",
            id: base64urlToBytes(cred.id),
            ...(cred.transports === undefined ? {} : { transports: cred.transports }),
        }));
    }
    return options;
}

export function serializePasskeyAssertion(
    credential: PublicKeyCredential,
): SerializedAssertionResponse {
    const assertion = credential.response as AuthenticatorAssertionResponse;
    const response: {
        authenticatorData: string;
        clientDataJSON: string;
        signature: string;
        userHandle?: string;
    } = {
        authenticatorData: bytesToBase64url(assertion.authenticatorData),
        clientDataJSON: bytesToBase64url(assertion.clientDataJSON),
        signature: bytesToBase64url(assertion.signature),
    };
    if (assertion.userHandle !== null) {
        response.userHandle = bytesToBase64url(assertion.userHandle);
    }
    return {
        id: credential.id,
        rawId: bytesToBase64url(credential.rawId),
        type: "public-key",
        ...(credential.authenticatorAttachment === null
            ? {}
            : { authenticatorAttachment: credential.authenticatorAttachment }),
        response,
        clientExtensionResults: credential.getClientExtensionResults(),
    };
}

export function browserSupportsPasskey(): boolean {
    return (
        typeof globalThis.window !== "undefined" &&
        typeof globalThis.PublicKeyCredential !== "undefined" &&
        typeof globalThis.navigator !== "undefined" &&
        typeof globalThis.navigator.credentials?.get === "function"
    );
}

export function formatPasskeyDiagnostic(err: unknown): {
    readonly name: string;
    readonly message: string;
    readonly summary: string;
} {
    const name = err instanceof Error ? err.name : "";
    const rawMessage = err instanceof Error ? err.message : "";
    const message = rawMessage
        .replace(/[^\w .:/-]/gu, " ")
        .replace(/\s+/gu, " ")
        .trim()
        .slice(0, 88);
    const summary = [name, message].filter(Boolean).join(": ");
    return { name, message, summary };
}
