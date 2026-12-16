const EXECUTOR_PATTERN = /^[a-z0-9][a-z0-9._:-]{2,127}$/;
const DIGEST_PATTERN = /^[0-9a-f]{64}$/;
const NONCE_PATTERN = /^[A-Za-z0-9_-]{22,86}$/;
const SIGNATURE_PATTERN = /^[A-Za-z0-9_-]{80,96}$/;
const MAX_BODY_BYTES = 64 * 1024;
const MAX_CLOCK_SKEW_MS = 5 * 60 * 1000;
const NONCE_TTL_MS = 10 * 60 * 1000;

interface ExecutorKeyRow {
    executor_id: string;
    executor_generation: number;
    public_key_spki_base64: string;
}

export interface AuthenticatedExecutorRequest {
    executor_id: string;
    executor_generation: number;
    body: string;
}

export type ExecutorAuthResult =
    | { authenticated: true; request: AuthenticatedExecutorRequest }
    | { authenticated: false; code: string };

function base64UrlBytes(value: string): Uint8Array | null {
    if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
    try {
        const normalized = value.replaceAll("-", "+").replaceAll("_", "/");
        const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
        return Uint8Array.from(atob(padded), (character) => character.charCodeAt(0));
    } catch {
        return null;
    }
}

function base64Bytes(value: string): Uint8Array | null {
    try {
        return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
    } catch {
        return null;
    }
}

async function sha256Hex(value: string): Promise<string> {
    const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
    return [...new Uint8Array(digest)].map((byte) => byte.toString(16).padStart(2, "0")).join("");
}

export function canonicalExecutorRequest(input: {
    method: string;
    path_and_query: string;
    executor_id: string;
    executor_generation: number;
    timestamp_ms: number;
    nonce: string;
    body_sha256_hex: string;
}): string {
    return [
        "carrack-executor-request-v1",
        input.method.toUpperCase(),
        input.path_and_query,
        input.executor_id,
        String(input.executor_generation),
        String(input.timestamp_ms),
        input.nonce,
        input.body_sha256_hex,
    ].join("\n");
}

export async function verifyExecutorSignature(
    publicKeySpkiBase64: string,
    signatureBase64Url: string,
    canonical: string,
): Promise<boolean> {
    const spki = base64Bytes(publicKeySpkiBase64);
    const signature = base64UrlBytes(signatureBase64Url);
    if (spki === null || signature === null) return false;
    try {
        const key = await crypto.subtle.importKey(
            "spki",
            spki,
            { name: "ECDSA", namedCurve: "P-256" },
            false,
            ["verify"],
        );
        return crypto.subtle.verify(
            { name: "ECDSA", hash: "SHA-256" },
            key,
            signature,
            new TextEncoder().encode(canonical),
        );
    } catch {
        return false;
    }
}

export async function verifyExecutorRequest(
    request: Request,
    db: D1Database,
    nowMs = Date.now(),
): Promise<ExecutorAuthResult> {
    const executorId = request.headers.get("carrack-executor-id") ?? "";
    const generationText = request.headers.get("carrack-executor-generation") ?? "";
    const timestampText = request.headers.get("carrack-timestamp") ?? "";
    const nonce = request.headers.get("carrack-nonce") ?? "";
    const claimedBodyHash = request.headers.get("carrack-body-sha256") ?? "";
    const signatureText = request.headers.get("carrack-signature") ?? "";
    const generation = Number(generationText);
    const timestamp = Number(timestampText);
    if (
        !EXECUTOR_PATTERN.test(executorId) ||
        !Number.isSafeInteger(generation) ||
        generation <= 0 ||
        !Number.isSafeInteger(timestamp) ||
        Math.abs(nowMs - timestamp) > MAX_CLOCK_SKEW_MS ||
        !NONCE_PATTERN.test(nonce) ||
        !DIGEST_PATTERN.test(claimedBodyHash) ||
        !SIGNATURE_PATTERN.test(signatureText)
    ) {
        return { authenticated: false, code: "invalid_executor_auth" };
    }
    const body = await request.text();
    if (new TextEncoder().encode(body).byteLength > MAX_BODY_BYTES) {
        return { authenticated: false, code: "executor_request_too_large" };
    }
    if ((await sha256Hex(body)) !== claimedBodyHash) {
        return { authenticated: false, code: "executor_body_digest_mismatch" };
    }
    const keyRow = await db
        .prepare(
            `SELECT k.executor_id, k.executor_generation, k.public_key_spki_base64
               FROM executor_keys k
               JOIN executors e ON e.executor_id = k.executor_id
              WHERE k.executor_id = ?1 AND k.executor_generation = ?2
                AND k.state = 'active' AND e.generation = ?2
                AND e.status IN ('ready', 'draining')`,
        )
        .bind(executorId, generation)
        .first<ExecutorKeyRow>();
    if (keyRow === null) return { authenticated: false, code: "invalid_executor_auth" };
    const url = new URL(request.url);
    const canonical = canonicalExecutorRequest({
        method: request.method,
        path_and_query: `${url.pathname}${url.search}`,
        executor_id: executorId,
        executor_generation: generation,
        timestamp_ms: timestamp,
        nonce,
        body_sha256_hex: claimedBodyHash,
    });
    const verified = await verifyExecutorSignature(
        keyRow.public_key_spki_base64,
        signatureText,
        canonical,
    );
    if (!verified) return { authenticated: false, code: "invalid_executor_auth" };

    const nonceHash = await sha256Hex(nonce);
    try {
        await db
            .prepare(
                `INSERT INTO executor_request_nonces
                    (executor_id, executor_generation, nonce_sha256_hex,
                     request_timestamp_ms, consumed_at_ms, expires_at_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)`,
            )
            .bind(executorId, generation, nonceHash, timestamp, nowMs, nowMs + NONCE_TTL_MS)
            .run();
    } catch {
        return { authenticated: false, code: "executor_request_replayed" };
    }
    return {
        authenticated: true,
        request: { executor_id: executorId, executor_generation: generation, body },
    };
}
