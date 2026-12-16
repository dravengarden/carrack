// Cloudflare lifecycle plumbing only. Catalog semantics remain in the Rust runner.
import { Container } from "@cloudflare/containers";

const REQUEST_LIMIT_BYTES = 384 * 1024;
const SAFE_ID = /^[a-z][a-z0-9._:-]{2,127}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const ACCEPTED_DISPATCH_KEY = "accepted_dispatch_id";

function exactCleanupEnvelope(value) {
    return typeof value === "object" &&
        value !== null &&
        !Array.isArray(value) &&
        Object.keys(value).length === 1 &&
        typeof value.dispatch_id === "string" &&
        SAFE_ID.test(value.dispatch_id)
        ? value
        : null;
}

function exactEnvelope(value) {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const keys = Object.keys(value);
    const expected = [
        "dispatch_id",
        "expires_at_ms",
        "callback_token",
        "callback_url",
        "r2_endpoint",
        "r2_credentials",
        "r2_region",
        "spec_json",
        "task_spec_sha256_hex",
    ];
    if (
        keys.length !== expected.length ||
        !keys.every((key) => expected.includes(key)) ||
        typeof value.dispatch_id !== "string" ||
        !SAFE_ID.test(value.dispatch_id) ||
        !Number.isSafeInteger(value.expires_at_ms) ||
        value.expires_at_ms <= Date.now() ||
        typeof value.callback_token !== "string" ||
        value.callback_token.length < 32 ||
        value.callback_token.length > 256 ||
        typeof value.callback_url !== "string" ||
        !value.callback_url.startsWith("https://") ||
        typeof value.r2_endpoint !== "string" ||
        !value.r2_endpoint.startsWith("https://") ||
        typeof value.r2_credentials !== "object" ||
        value.r2_credentials === null ||
        Array.isArray(value.r2_credentials) ||
        Object.keys(value.r2_credentials).length !== 4 ||
        typeof value.r2_credentials.access_key_id !== "string" ||
        value.r2_credentials.access_key_id.length === 0 ||
        typeof value.r2_credentials.secret_access_key !== "string" ||
        !SHA256.test(value.r2_credentials.secret_access_key) ||
        typeof value.r2_credentials.session_token !== "string" ||
        value.r2_credentials.session_token.length < 64 ||
        !Number.isSafeInteger(value.r2_credentials.expires_at_ms) ||
        value.r2_credentials.expires_at_ms <= Date.now() ||
        value.r2_credentials.expires_at_ms > value.expires_at_ms ||
        typeof value.r2_region !== "string" ||
        value.r2_region.length === 0 ||
        value.r2_region.length > 64 ||
        typeof value.spec_json !== "string" ||
        value.spec_json.length === 0 ||
        value.spec_json.length > 256 * 1024 ||
        typeof value.task_spec_sha256_hex !== "string" ||
        !SHA256.test(value.task_spec_sha256_hex)
    ) {
        return null;
    }
    return value;
}

function httpsOrigin(value) {
    try {
        const url = new URL(value);
        return url.protocol === "https:" && url.username === "" && url.password === ""
            ? url.origin
            : null;
    } catch {
        return null;
    }
}

async function boundedText(request) {
    const advertised = Number(request.headers.get("content-length") ?? "0");
    if (advertised > REQUEST_LIMIT_BYTES) throw new Error("request_too_large");
    const bytes = new Uint8Array(await request.arrayBuffer());
    if (bytes.byteLength > REQUEST_LIMIT_BYTES) throw new Error("request_too_large");
    return new TextDecoder().decode(bytes);
}

function secretEnvironment(env, credentials) {
    const values = {
        AWS_ACCESS_KEY_ID: credentials.access_key_id,
        AWS_SECRET_ACCESS_KEY: credentials.secret_access_key,
        AWS_SESSION_TOKEN: credentials.session_token,
        CARRACK_R2_ENDPOINT: env.CARRACK_R2_ENDPOINT,
    };
    for (const optional of [
        "CARRACK_SOURCE_ACCESS_KEY_ID",
        "CARRACK_SOURCE_SECRET_ACCESS_KEY",
        "CARRACK_SOURCE_SESSION_TOKEN",
    ]) {
        if (typeof env[optional] === "string" && env[optional].length > 0) {
            values[optional] = env[optional];
        }
    }
    return values;
}

async function drainProcessStream(stream, maximumBytes, onText) {
    if (stream === null) return;
    const reader = stream.getReader();
    const decoder = new TextDecoder();
    let remaining = maximumBytes;
    while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (remaining === 0) continue;
        const text = decoder.decode(value, { stream: true }).slice(0, remaining);
        remaining -= text.length;
        if (text.length > 0) onText(text);
    }
}

async function submitResult(envelope, body) {
    let delaySeconds = 1;
    while (true) {
        const response = await fetch(envelope.callback_url, {
            method: "POST",
            headers: {
                authorization: `Bearer ${envelope.callback_token}`,
                "content-type": "application/json",
            },
            body,
        }).catch(() => null);
        if (response !== null && response.ok) return;
        console.error("catalog result callback retry", {
            dispatchId: envelope.dispatch_id,
            status: response?.status ?? "transport_error",
            delaySeconds,
        });
        if (response !== null && response.status < 500) {
            throw new Error(`catalog callback rejected with ${response.status}`);
        }
        const delayMilliseconds = delaySeconds * 1000;
        if (Date.now() + delayMilliseconds >= envelope.expires_at_ms) {
            throw new Error("catalog callback remained unavailable until dispatch expiry");
        }
        await new Promise((resolve) => setTimeout(resolve, delayMilliseconds));
        delaySeconds = Math.min(delaySeconds * 2, 60);
    }
}

async function submitHeartbeats(envelope, signal) {
    const heartbeatUrl = envelope.callback_url.replace(/:result$/, ":heartbeat");
    while (!signal.aborted) {
        const response = await fetch(heartbeatUrl, {
            method: "POST",
            headers: {
                authorization: `Bearer ${envelope.callback_token}`,
            },
            signal,
        }).catch(() => null);
        if (!signal.aborted && (response === null || !response.ok)) {
            console.error("catalog dispatch heartbeat failed", {
                dispatchId: envelope.dispatch_id,
                status: response?.status ?? "transport_error",
            });
        }
        await new Promise((resolve) => {
            const timeout = setTimeout(resolve, 60_000);
            signal.addEventListener(
                "abort",
                () => {
                    clearTimeout(timeout);
                    resolve();
                },
                { once: true },
            );
        });
    }
}

async function observeProcess(process, envelope, clearAccepted, destroyContainer) {
    const dispatchId = envelope.dispatch_id;
    const heartbeatAbort = new AbortController();
    const heartbeat = submitHeartbeats(envelope, heartbeatAbort.signal);
    try {
        const stdout = [];
        const stderr = [];
        const [, , exitCode] = await Promise.all([
            drainProcessStream(process.stdout, 64 * 1024, (text) => stdout.push(text)),
            drainProcessStream(process.stderr, 2048, (text) => {
                stderr.push(text);
                console.error("catalog scan process stderr", { dispatchId, text });
            }),
            process.exitCode,
        ]);
        const result = stdout.join("").trim();
        if (result.length === 0) {
            throw new Error("catalog scan process produced no result");
        }
        const parsedResult = JSON.parse(result);
        console.log("catalog scan process result ready", {
            dispatchId,
            exitCode,
            schemaId: parsedResult.schema_id,
            status: parsedResult.status ?? "completed",
            errorCode: parsedResult.error_code,
            message: parsedResult.message,
        });
        await submitResult(envelope, result);
        if (exitCode === 0) {
            console.log("catalog scan process completed", {
                dispatchId,
                exitCode,
            });
        } else {
            console.error("catalog scan process failed", {
                dispatchId,
                exitCode,
                stderr: stderr.join(""),
            });
        }
    } catch (error) {
        console.error("catalog scan process observation failed", { dispatchId, error });
    } finally {
        heartbeatAbort.abort();
        await heartbeat;
        try {
            await clearAccepted();
        } catch (error) {
            console.error("catalog accepted dispatch marker cleanup failed", {
                dispatchId,
                error,
            });
        }
        try {
            await destroyContainer();
        } catch (error) {
            console.error("catalog container destroy after finite scan failed", {
                dispatchId,
                error,
            });
        }
    }
}

class CatalogScanContainerBase extends Container {
    // Batch scans may legitimately use their full one-hour runtime limit.
    // Activity expiry is based on Durable Object requests, not child-process
    // progress, so it must not terminate a healthy finite scan mid-run.
    sleepAfter = "2h";
    entrypoint = ["/usr/local/bin/carrack-container-idle"];

    constructor(ctx, env) {
        super(ctx, env);
        this.runtimeEnv = env;
    }

    async fetch(request) {
        const url = new URL(request.url);
        if (request.method === "POST" && url.pathname === "/internal/v1/catalog-scan:cleanup") {
            let envelope;
            try {
                envelope = exactCleanupEnvelope(JSON.parse(await boundedText(request)));
            } catch {
                return new Response("invalid cleanup envelope", { status: 400 });
            }
            if (envelope === null) {
                return new Response("invalid cleanup envelope", { status: 400 });
            }
            const acceptedDispatch = await this.ctx.storage.get(ACCEPTED_DISPATCH_KEY);
            if (typeof acceptedDispatch === "string" && acceptedDispatch !== envelope.dispatch_id) {
                return new Response("catalog cleanup identity conflict", { status: 409 });
            }
            if (this.ctx.container.running) {
                await this.destroy();
            }
            await this.ctx.storage.delete(ACCEPTED_DISPATCH_KEY);
            return Response.json({
                dispatch_id: envelope.dispatch_id,
                state: "destroyed",
            });
        }
        if (request.method !== "POST" || url.pathname !== "/internal/v1/catalog-scan:run") {
            return new Response("not found", { status: 404 });
        }
        let envelope;
        try {
            envelope = exactEnvelope(JSON.parse(await boundedText(request)));
        } catch {
            return new Response("invalid dispatch envelope", { status: 400 });
        }
        if (envelope === null) {
            return new Response("invalid dispatch envelope", { status: 400 });
        }
        const callbackOrigin = httpsOrigin(envelope.callback_url);
        const artifactProxyUrl = `${callbackOrigin}/internal/v1/catalog-container-dispatches/${envelope.dispatch_id}:artifact`;
        if (
            callbackOrigin !== this.runtimeEnv.CARRACK_CONTROL_CALLBACK_ORIGIN ||
            envelope.r2_endpoint !== this.runtimeEnv.CARRACK_R2_ENDPOINT
        ) {
            return new Response("dispatch runtime binding mismatch", { status: 409 });
        }
        const acceptedDispatch = await this.ctx.storage.get(ACCEPTED_DISPATCH_KEY);
        if (typeof acceptedDispatch === "string") {
            if (acceptedDispatch === envelope.dispatch_id) {
                return Response.json(
                    { dispatch_id: envelope.dispatch_id, state: "accepted" },
                    { status: 202 },
                );
            }
            return new Response("catalog dispatch identity conflict", { status: 409 });
        }
        const workDirectory = `/var/lib/carrack/${envelope.dispatch_id}`;
        const resultOutput = `/var/lib/carrack/results/${envelope.dispatch_id}.json`;
        try {
            if (!this.ctx.container.running) {
                await this.start({ enableInternet: true });
            }
            const process = await this.ctx.container.exec(
                [
                    "/usr/local/bin/carrack-catalog-run",
                    "--spec-env",
                    "CARRACK_TASK_SPEC_JSON",
                    "--expected-spec-sha256-hex",
                    envelope.task_spec_sha256_hex,
                    "--r2-endpoint",
                    envelope.r2_endpoint,
                    "--r2-region",
                    envelope.r2_region,
                    "--work-directory",
                    workDirectory,
                    "--result-output",
                    resultOutput,
                    "--artifact-proxy-url",
                    artifactProxyUrl,
                ],
                {
                    cwd: "/var/lib/carrack",
                    env: {
                        ...secretEnvironment(this.runtimeEnv, envelope.r2_credentials),
                        CARRACK_TASK_SPEC_JSON: envelope.spec_json,
                        CARRACK_ARTIFACT_PROXY_TOKEN: envelope.callback_token,
                    },
                },
            );
            await this.ctx.storage.put(ACCEPTED_DISPATCH_KEY, envelope.dispatch_id);
            this.ctx.waitUntil(
                observeProcess(
                    process,
                    envelope,
                    () => this.ctx.storage.delete(ACCEPTED_DISPATCH_KEY),
                    () => this.destroy(),
                ),
            );
        } catch (error) {
            await this.ctx.storage.delete(ACCEPTED_DISPATCH_KEY);
            throw error;
        }
        return Response.json(
            { dispatch_id: envelope.dispatch_id, state: "starting" },
            { status: 202 },
        );
    }

    onStart() {
        console.log("catalog container idle process started");
    }

    onStop({ exitCode, reason }) {
        console.log("catalog container process stopped", { exitCode, reason });
    }

    onError(error) {
        console.error("catalog container process failed to start", error);
        throw error;
    }
}

export class CatalogScanApacContainer extends CatalogScanContainerBase {}

export class CatalogScanEnamContainer extends CatalogScanContainerBase {}
