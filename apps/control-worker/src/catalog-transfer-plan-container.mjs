// Cloudflare lifecycle plumbing only. Planning semantics and callbacks are Rust-owned.
import { Container } from "@cloudflare/containers";

const REQUEST_LIMIT_BYTES = 16 * 1024;
const SAFE_ID = /^[a-z][a-z0-9_-]{2,127}$/;
const SHA256 = /^[a-f0-9]{64}$/;
const ACCEPTED_ATTEMPT_KEY = "accepted_planning_attempt_id";
// RFC 5737 TEST-NET-1 avoids DNS and is not publicly routable. The Worker
// intercepts this exact address; if interception is absent, the sandbox cannot
// leak the callback token to a real origin.
const CONTROL_INTERCEPT_ORIGIN = "http://192.0.2.1";
const PLANNING_PATH_PREFIX = "/internal/v1/catalog-raw-transfer-planning-attempts/";

function positiveSafeInteger(value) {
    return Number.isSafeInteger(value) && value > 0;
}

function exactEnvelope(value) {
    if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
    const expected = [
        "planning_attempt_id",
        "artifact_kind",
        "control_origin",
        "callback_token",
        "planner_release_sha256_hex",
        "expires_at_ms",
        "maximum_batch_objects",
        "maximum_batch_source_bytes",
        "maximum_batch_manifest_bytes",
        "maximum_input_records",
        "maximum_plan_source_bytes",
    ];
    const keys = Object.keys(value);
    if (
        keys.length !== expected.length ||
        !keys.every((key) => expected.includes(key)) ||
        typeof value.planning_attempt_id !== "string" ||
        !SAFE_ID.test(value.planning_attempt_id) ||
        (value.artifact_kind !== "snapshot" && value.artifact_kind !== "delta") ||
        typeof value.control_origin !== "string" ||
        typeof value.callback_token !== "string" ||
        value.callback_token.length < 32 ||
        value.callback_token.length > 256 ||
        typeof value.planner_release_sha256_hex !== "string" ||
        !SHA256.test(value.planner_release_sha256_hex) ||
        !positiveSafeInteger(value.expires_at_ms) ||
        value.expires_at_ms <= Date.now() ||
        !positiveSafeInteger(value.maximum_batch_objects) ||
        !positiveSafeInteger(value.maximum_batch_source_bytes) ||
        !positiveSafeInteger(value.maximum_batch_manifest_bytes) ||
        !positiveSafeInteger(value.maximum_input_records) ||
        !positiveSafeInteger(value.maximum_plan_source_bytes)
    ) {
        return null;
    }
    try {
        const origin = new URL(value.control_origin);
        if (
            origin.protocol !== "https:" ||
            origin.origin !== value.control_origin ||
            origin.username !== "" ||
            origin.password !== ""
        ) {
            return null;
        }
    } catch {
        return null;
    }
    return value;
}

function exactCleanupEnvelope(value) {
    if (
        typeof value !== "object" ||
        value === null ||
        Array.isArray(value) ||
        Object.keys(value).length !== 1 ||
        typeof value.planning_attempt_id !== "string" ||
        !SAFE_ID.test(value.planning_attempt_id)
    ) {
        return null;
    }
    return value;
}

async function boundedJson(request) {
    const advertised = Number(request.headers.get("content-length") ?? "0");
    if (advertised > REQUEST_LIMIT_BYTES) throw new Error("request_too_large");
    const bytes = new Uint8Array(await request.arrayBuffer());
    if (bytes.byteLength === 0 || bytes.byteLength > REQUEST_LIMIT_BYTES) {
        throw new Error("request_too_large");
    }
    return JSON.parse(new TextDecoder().decode(bytes));
}

async function drain(stream, maximumBytes, attemptId) {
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
        if (text.length > 0) {
            console.log("catalog planning process output", { attemptId, text });
        }
    }
}

async function observeProcess(process, attemptId, clearAccepted, stopContainer) {
    try {
        const [, , exitCode] = await Promise.all([
            drain(process.stdout, 2048, attemptId),
            drain(process.stderr, 8192, attemptId),
            process.exitCode,
        ]);
        console.log("catalog planning process exited", { attemptId, exitCode });
    } catch (error) {
        console.error("catalog planning process observation failed", {
            attemptId,
            error,
        });
    } finally {
        try {
            await clearAccepted();
        } catch (error) {
            console.error("catalog planning accepted marker cleanup failed", {
                attemptId,
                error,
            });
        }
        try {
            await stopContainer();
        } catch (error) {
            console.error("catalog planning Container stop failed", {
                attemptId,
                error,
            });
        }
    }
}

async function forwardPlanningControlRequest(request, env) {
    const source = new URL(request.url);
    const controlOrigin = new URL(env.CARRACK_CONTROL_CALLBACK_ORIGIN);
    if (
        source.protocol !== "http:" ||
        source.origin !== CONTROL_INTERCEPT_ORIGIN ||
        !source.pathname.startsWith(PLANNING_PATH_PREFIX) ||
        source.search !== "" ||
        source.hash !== "" ||
        controlOrigin.origin !== env.CARRACK_CONTROL_CALLBACK_ORIGIN
    ) {
        return new Response("planning control target rejected", { status: 403 });
    }
    const destination = new URL(controlOrigin);
    destination.pathname = source.pathname;
    return fetch(new Request(destination, request));
}

class CatalogTransferPlanContainerBase extends Container {
    sleepAfter = "2h";
    entrypoint = ["/usr/local/bin/carrack-container-idle"];
    enableInternet = false;

    constructor(ctx, env) {
        super(ctx, env);
        this.runtimeEnv = env;
    }

    async fetch(request) {
        const url = new URL(request.url);
        if (
            request.method === "POST" &&
            url.pathname === "/internal/v1/catalog-transfer-plan:cleanup"
        ) {
            let envelope;
            try {
                envelope = exactCleanupEnvelope(await boundedJson(request));
            } catch {
                return new Response("invalid planning cleanup envelope", { status: 400 });
            }
            if (envelope === null) {
                return new Response("invalid planning cleanup envelope", { status: 400 });
            }
            const accepted = await this.ctx.storage.get(ACCEPTED_ATTEMPT_KEY);
            if (typeof accepted === "string" && accepted !== envelope.planning_attempt_id) {
                return new Response("planning cleanup identity conflict", { status: 409 });
            }
            if (this.ctx.container.running) {
                await this.destroy();
            }
            await this.ctx.storage.delete(ACCEPTED_ATTEMPT_KEY);
            return Response.json({
                planning_attempt_id: envelope.planning_attempt_id,
                state: "stopped",
            });
        }
        if (
            request.method !== "POST" ||
            url.pathname !== "/internal/v1/catalog-transfer-plan:run"
        ) {
            return new Response("not found", { status: 404 });
        }
        let envelope;
        try {
            envelope = exactEnvelope(await boundedJson(request));
        } catch {
            return new Response("invalid planning envelope", { status: 400 });
        }
        if (
            envelope === null ||
            envelope.control_origin !== this.runtimeEnv.CARRACK_CONTROL_CALLBACK_ORIGIN
        ) {
            return new Response("planning runtime binding mismatch", { status: 409 });
        }
        const accepted = await this.ctx.storage.get(ACCEPTED_ATTEMPT_KEY);
        if (typeof accepted === "string") {
            if (accepted === envelope.planning_attempt_id && this.ctx.container.running) {
                return Response.json(
                    { planning_attempt_id: accepted, state: "accepted" },
                    { status: 202 },
                );
            }
            if (accepted !== envelope.planning_attempt_id) {
                return new Response("planning attempt identity conflict", {
                    status: 409,
                });
            }
            await this.ctx.storage.delete(ACCEPTED_ATTEMPT_KEY);
        }
        try {
            if (!this.ctx.container.running) {
                await this.start({ enableInternet: false });
            }
            // Instance egress policy must be applied only after start: the
            // library refreshes a live Container and persists the exact
            // override. Applying it before start waits for an instance that
            // does not exist. Reapplying here also replaces stale policy left
            // by an interrupted Worker deployment.
            await this.setAllowedHosts(["192.0.2.1"]);
            await this.setOutboundByHost("192.0.2.1", "planningControl");
            const process = await this.ctx.container.exec(
                [
                    "/usr/local/bin/carrack-catalog-transfer-run",
                    "--control-origin",
                    CONTROL_INTERCEPT_ORIGIN,
                    "--planning-attempt-id",
                    envelope.planning_attempt_id,
                    "--artifact-kind",
                    envelope.artifact_kind,
                    "--work-directory",
                    `/var/lib/carrack/${envelope.planning_attempt_id}`,
                    "--expected-planner-sha256-hex",
                    envelope.planner_release_sha256_hex,
                    "--expires-at-ms",
                    String(envelope.expires_at_ms),
                    "--maximum-objects",
                    String(envelope.maximum_batch_objects),
                    "--maximum-source-bytes",
                    String(envelope.maximum_batch_source_bytes),
                    "--maximum-manifest-bytes",
                    String(envelope.maximum_batch_manifest_bytes),
                    "--maximum-input-records",
                    String(envelope.maximum_input_records),
                    "--maximum-plan-source-bytes",
                    String(envelope.maximum_plan_source_bytes),
                ],
                {
                    cwd: "/var/lib/carrack",
                    env: {
                        CARRACK_PLANNING_CALLBACK_TOKEN: envelope.callback_token,
                    },
                },
            );
            await this.ctx.storage.put(ACCEPTED_ATTEMPT_KEY, envelope.planning_attempt_id);
            this.ctx.waitUntil(
                observeProcess(
                    process,
                    envelope.planning_attempt_id,
                    () => this.ctx.storage.delete(ACCEPTED_ATTEMPT_KEY),
                    () => this.destroy(),
                ),
            );
        } catch (error) {
            await this.ctx.storage.delete(ACCEPTED_ATTEMPT_KEY);
            console.error("catalog planning process launch failed", {
                attemptId: envelope.planning_attempt_id,
            });
            // The authenticated caller redacts and bounds this lifecycle error
            // before persisting operator-visible diagnostics.
            return Response.json({ launch_error: String(error) }, { status: 503 });
        }
        return Response.json(
            { planning_attempt_id: envelope.planning_attempt_id, state: "starting" },
            { status: 202 },
        );
    }

    onStart() {
        console.log("catalog planning Container idle process started");
    }

    onStop({ exitCode, reason }) {
        console.log("catalog planning Container stopped", { exitCode, reason });
    }

    onError(error) {
        console.error("catalog planning Container failed to start", error);
        throw error;
    }
}

export class CatalogTransferPlanApacContainer extends CatalogTransferPlanContainerBase {}

export class CatalogTransferPlanEnamContainer extends CatalogTransferPlanContainerBase {}

CatalogTransferPlanApacContainer.outboundHandlers = {
    planningControl: forwardPlanningControlRequest,
};
CatalogTransferPlanEnamContainer.outboundHandlers = {
    planningControl: forwardPlanningControlRequest,
};
