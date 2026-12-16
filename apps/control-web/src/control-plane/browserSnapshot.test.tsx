import { act, renderHook, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import snapshot from "../../../control-worker/testdata/browser-snapshot-parity.json";
import { parseBrowserSnapshot, updateBrowserPolicy, useBrowserSnapshot } from "./browserSnapshot";
import { createBrowserStreamMock } from "./testBrowserStream";

afterEach(() => {
    vi.useRealTimers();
    vi.unstubAllGlobals();
});

describe("browser snapshot refresh", () => {
    it("preserves a Cardea subject when no display email exists", () => {
        const cardeaSnapshot = {
            ...snapshot,
            actor: { ...snapshot.actor, email: null },
        };

        expect(parseBrowserSnapshot(cardeaSnapshot)?.actor).toEqual({
            subject: "subject-1",
            email: null,
        });
    });

    it("rejects an unbounded browser actor projection", () => {
        const malformedSnapshot = {
            ...snapshot,
            actor: { ...snapshot.actor, subject: "x".repeat(257) },
        };

        expect(parseBrowserSnapshot(malformedSnapshot)).toBeNull();
    });

    it("accepts every intent kind emitted by the Rust control plane", () => {
        const intentKinds = [
            "executor.register_hawk",
            "catalog.bootstrap",
            "catalog.object_set_import",
            "catalog.policy_update",
            "catalog.raw_transfer_policy",
            "test.sample_campaign",
            "release.deploy",
        ];
        const intentSnapshot = {
            ...snapshot,
            operator_intents: intentKinds.map((intent_kind, index) => ({
                operator_intent_id: `intent-${index}`,
                intent_kind,
                intent_schema: 1,
                state: "applied",
                submitted_by: "subject-1",
                audit_reason: "Contract compatibility test",
                created_at_ms: 1_800_000_000_000 + index,
                decided_at_ms: 1_800_000_000_100 + index,
            })),
        };

        expect(
            parseBrowserSnapshot(intentSnapshot)?.operatorIntents.map(
                (intent) => intent.intentKind,
            ),
        ).toEqual(intentKinds);
    });

    it("accepts adopted executor operations emitted by production", () => {
        const adoptedSnapshot = {
            ...snapshot,
            provider_operations: [
                {
                    operation_id: "operation-adopted",
                    operation_class: "executor_provider",
                    provider_id: "aws-lightsail",
                    operation_kind: "adopt",
                    target_id: "executor-adopted",
                    target_generation: 1,
                    estimated_maximum_cost_microusd: 0,
                    plan_state: "succeeded",
                    created_at_ms: 1_800_000_000_000,
                    plan_expires_at_ms: 1_800_000_300_000,
                    approved_maximum_cost_microusd: 0,
                    approval_expires_at_ms: 1_800_000_300_000,
                    claimed_by: "hawk",
                    dispatch_lease_expires_at_ms: 1_800_000_200_000,
                    dispatch_state: "succeeded",
                    completed_at_ms: 1_800_000_100_000,
                },
            ],
        };

        expect(parseBrowserSnapshot(adoptedSnapshot)?.providerOperations[0]?.operationKind).toBe(
            "adopt",
        );
    });

    it("accepts every alert resource kind emitted by the control sweep", () => {
        const resourceKinds = [
            "executor_lifecycle",
            "executor_health",
            "executor_retirement",
            "executor_retirement_recovery",
            "raw_transfer_task",
            "executor_telemetry",
            "executor_pool",
        ];
        const alertSnapshot = {
            ...snapshot,
            alerts: resourceKinds.map((resource_kind, index) => ({
                alert_id: `alert-${index}`,
                alert_kind: `condition-${index}`,
                severity: "critical",
                resource_kind,
                resource_id: `resource-${index}`,
                resource_generation: 1,
                resource_revision: 1,
                state: "open",
                first_observed_at_ms: 1_800_000_000_000,
                last_observed_at_ms: 1_800_000_060_000,
            })),
        };

        expect(
            parseBrowserSnapshot(alertSnapshot)?.alerts.map((alert) => alert.resourceKind),
        ).toEqual(resourceKinds);
    });

    it("parses the source-scoped Hyperliquid control projection", () => {
        const hyperliquidSnapshot = {
            ...snapshot,
            hyperliquid: {
                catalog: {
                    source_id: "hyperliquid",
                    source_name: "hyperliquid",
                    provider_kind: "s3-compatible",
                    source_status: "active",
                    dataset_id: "hyperliquid-archive",
                    dataset_name: "hyperliquid-archive",
                    source_region: "aws:us-east-1",
                    policy_generation: 5,
                    dataset_status: "active",
                    catalog_id: "hyperliquid-archive",
                    source_bucket: "hyperliquid-archive",
                    active_generation: 7,
                    committed_sequence: 12,
                    catalog_state: "active",
                    catalog_updated_at_ms: 1_800_000_060_000,
                    latest_discovery_state: "committed",
                    latest_listed_objects: 100,
                    latest_listed_source_bytes: 200,
                    latest_discovery_started_at_ms: 1_800_000_059_000,
                    latest_discovery_completed_at_ms: 1_800_000_060_000,
                    latest_version_state: "committed",
                    latest_version_object_count: 100,
                    latest_version_total_source_bytes: 200,
                    latest_version_added_count: 2,
                    latest_version_updated_count: 1,
                    latest_version_deleted_count: 0,
                    latest_version_observed_at_ms: 1_800_000_060_000,
                    latest_delta_state: "dispatchable",
                    latest_delta_members: 2,
                    latest_delta_bytes: 50,
                    latest_delta_created_at_ms: 1_800_000_060_000,
                },
                task_states: [
                    {
                        state: "blocked",
                        task_count: 2,
                        member_count: 4,
                        source_bytes: 500,
                        network_bytes_limit: 1_000,
                        latest_updated_at_ms: 1_800_000_060_000,
                    },
                ],
                executor_pools: [
                    {
                        executor_pool_id: "pool-historical",
                        name: "Virginia historical",
                        role: "historical-transfer",
                        desired_count: 2,
                        state: "active",
                        planned_members: 0,
                        active_members: 2,
                        draining_members: 0,
                        ready_members: 1,
                        healthy_members: 1,
                        latest_observed_at_ms: 1_800_000_060_000,
                        updated_at_ms: 1_800_000_060_000,
                    },
                ],
                allowance_pools: [],
            },
        };

        const parsed = parseBrowserSnapshot(hyperliquidSnapshot);
        expect(parsed?.hyperliquid?.catalog?.committedSequence).toBe(12);
        expect(parsed?.hyperliquid?.taskStates[0]?.state).toBe("blocked");
        expect(parsed?.hyperliquid?.executorPools[0]?.healthyMembers).toBe(1);
        const source = {
            ...hyperliquidSnapshot.hyperliquid,
            catalog: { ...hyperliquidSnapshot.hyperliquid.catalog, source_id: "example-stream" },
        };
        expect(parseBrowserSnapshot({ ...snapshot, source })?.source?.catalog?.sourceId).toBe(
            "example-stream",
        );
    });

    it("loads a validated WebSocket baseline", async () => {
        const stream = createBrowserStreamMock(snapshot);
        vi.stubGlobal("WebSocket", stream.WebSocket);
        const { result, unmount } = renderHook(() => useBrowserSnapshot());
        await waitFor(() => expect(result.current.snapshot?.authenticated).toBe(true));
        expect(result.current.snapshot?.actor).toEqual({
            subject: "subject-1",
            email: "operator@example.com",
        });
        expect(result.current.connectionState).toBe("live");
        expect(result.current.refreshError).toBeUndefined();
        expect(result.current.lastSuccessAtMs).toBeTypeOf("number");
        expect(stream.instances[0]?.sent).toEqual([
            JSON.stringify({ wire_version: 1, kind: "sync" }),
        ]);
        act(() => result.current.refresh());
        expect(stream.instances[0]?.sent).toEqual([
            JSON.stringify({ wire_version: 1, kind: "sync" }),
            JSON.stringify({ wire_version: 1, kind: "sync" }),
        ]);
        unmount();
    });

    it("requests and accepts a baseline after the WebSocket opens", async () => {
        const stream = createBrowserStreamMock();
        vi.stubGlobal("WebSocket", stream.WebSocket);
        const { result, unmount } = renderHook(() => useBrowserSnapshot());

        await waitFor(() =>
            expect(stream.instances[0]?.sent).toEqual([
                JSON.stringify({ wire_version: 1, kind: "sync" }),
            ]),
        );
        expect(result.current.snapshot).toBeUndefined();
        act(() => stream.instances[0]?.emitSnapshot(snapshot));
        await waitFor(() => expect(result.current.connectionState).toBe("live"));
        expect(result.current.snapshot?.actor?.subject).toBe("subject-1");
        unmount();
    });

    it("falls back to HTTPS and reconnects when the first WebSocket frame stalls", async () => {
        vi.useFakeTimers();
        const stream = createBrowserStreamMock();
        vi.stubGlobal("WebSocket", stream.WebSocket);
        const fetch = vi.fn(
            async () =>
                new Response(JSON.stringify(snapshot), {
                    headers: { "Content-Type": "application/json" },
                    status: 200,
                }),
        );
        vi.stubGlobal("fetch", fetch);
        const { result, unmount } = renderHook(() => useBrowserSnapshot());

        await act(async () => vi.advanceTimersByTimeAsync(2_000));
        expect(fetch).toHaveBeenCalledWith(
            "/api/v1/browser/snapshot",
            expect.objectContaining({ credentials: "include" }),
        );
        expect(result.current.snapshot?.actor?.subject).toBe("subject-1");
        expect(result.current.connectionState).toBe("connecting");

        await act(async () => vi.advanceTimersByTimeAsync(9_000));
        expect(stream.instances.length).toBeGreaterThan(1);
        unmount();
    });

    it("applies incremental deltas and retains state while reconnecting", async () => {
        const stream = createBrowserStreamMock(snapshot);
        vi.stubGlobal("WebSocket", stream.WebSocket);
        const { result, unmount } = renderHook(() => useBrowserSnapshot());
        await waitFor(() => expect(result.current.snapshot?.observedAtMs).toBe(1_800_000_060_000));
        act(() => {
            stream.instances[0]?.emitDelta({ observed_at_ms: 1_800_000_062_000 });
        });
        await waitFor(() => expect(result.current.snapshot?.observedAtMs).toBe(1_800_000_062_000));
        act(() => stream.instances[0]?.emitHeartbeat(3));
        expect(result.current.connectionState).toBe("live");
        expect(result.current.snapshot?.observedAtMs).toBe(1_800_000_062_000);
        act(() => stream.instances[0]?.disconnect());
        await waitFor(() => expect(result.current.connectionState).toBe("reconnecting"));
        expect(result.current.snapshot?.observedAtMs).toBe(1_800_000_062_000);
        expect(result.current.refreshError).toBe("State stream disconnected");
        unmount();
    });

    it("reports an expired or revoked browser session from the stream close code", async () => {
        const stream = createBrowserStreamMock();
        vi.stubGlobal("WebSocket", stream.WebSocket);
        const onAuthenticationLost = vi.fn();
        const { result, unmount } = renderHook(() => useBrowserSnapshot(onAuthenticationLost));

        await waitFor(() => expect(stream.instances).toHaveLength(1));
        act(() => stream.instances[0]?.disconnect(4401));
        await waitFor(() => expect(onAuthenticationLost).toHaveBeenCalledOnce());
        expect(result.current.snapshot).toBeUndefined();
        expect(result.current.refreshError).toBeUndefined();
        unmount();
    });
});

describe("browser mutation CSRF binding", () => {
    it("copies the single Carrack CSRF cookie into the request header", async () => {
        vi.stubGlobal("document", {
            cookie: "other=value; __Host-carrack_csrf=session-csrf",
        });
        let request: RequestInit | undefined;
        const fetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
            request = init;
            return new Response(null, { status: 204 });
        });
        vi.stubGlobal("fetch", fetch);

        await updateBrowserPolicy(
            { warningBeforeMs: 21_600_000, criticalBeforeMs: 3_600_000, revision: 1 },
            "Test session CSRF forwarding",
        );

        expect(new Headers(request?.headers).get("x-carrack-csrf")).toBe("session-csrf");
        expect(request?.credentials).toBe("include");
    });

    it("does not forward ambiguous duplicate CSRF cookies", async () => {
        vi.stubGlobal("document", {
            cookie: "__Host-carrack_csrf=first; __Host-carrack_csrf=second",
        });
        let request: RequestInit | undefined;
        const fetch = vi.fn(async (_input: RequestInfo | URL, init?: RequestInit) => {
            request = init;
            return new Response(null, { status: 204 });
        });
        vi.stubGlobal("fetch", fetch);

        await updateBrowserPolicy(
            { warningBeforeMs: 21_600_000, criticalBeforeMs: 3_600_000, revision: 1 },
            "Test duplicate CSRF rejection",
        );

        expect(new Headers(request?.headers).has("x-carrack-csrf")).toBe(false);
    });

    it("reports session loss immediately when a mutation returns HTTP 401", async () => {
        vi.stubGlobal(
            "fetch",
            vi.fn(async () =>
                Response.json(
                    { error: { message: "Carrack browser session is no longer valid" } },
                    { status: 401 },
                ),
            ),
        );
        const onAuthenticationLost = vi.fn();

        await expect(
            updateBrowserPolicy(
                { warningBeforeMs: 21_600_000, criticalBeforeMs: 3_600_000, revision: 1 },
                "Test expired mutation session",
                onAuthenticationLost,
            ),
        ).rejects.toThrow("Carrack browser session is no longer valid");
        expect(onAuthenticationLost).toHaveBeenCalledOnce();
    });

    it("keeps an authorization failure inside the active session", async () => {
        vi.stubGlobal(
            "fetch",
            vi.fn(async () =>
                Response.json(
                    { error: { message: "Browser operator capability is required" } },
                    { status: 403 },
                ),
            ),
        );
        const onAuthenticationLost = vi.fn();

        await expect(
            updateBrowserPolicy(
                { warningBeforeMs: 21_600_000, criticalBeforeMs: 3_600_000, revision: 1 },
                "Test viewer mutation rejection",
                onAuthenticationLost,
            ),
        ).rejects.toThrow("Browser operator capability is required");
        expect(onAuthenticationLost).not.toHaveBeenCalled();
    });
});
