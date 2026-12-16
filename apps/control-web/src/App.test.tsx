import { act, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, describe, expect, it, vi } from "vitest";
import snapshot from "../../control-worker/testdata/browser-snapshot-parity.json";
import { App } from "./App";
import { createBrowserStreamMock } from "./control-plane/testBrowserStream";

describe("Carrack control plane foundation", () => {
    afterEach(() => {
        vi.unstubAllEnvs();
        vi.unstubAllGlobals();
    });

    it("presents the Carrack brand without claiming authentication", () => {
        render(<App />);

        expect(screen.getByRole("img", { name: "Carrack" })).toBeInTheDocument();
        expect(screen.getByText("Bring data safely ashore.")).toBeInTheDocument();
        expect(screen.getByText(/Authentication remains disabled/)).toBeInTheDocument();
        expect(screen.queryByLabelText(/password/i)).not.toBeInTheDocument();
    });

    it("opens the Carrack domain shell", async () => {
        const stream = createBrowserStreamMock({
            ...snapshot,
            data_catalogs: [
                {
                    source_id: "example-rainfall",
                    source_name: "Rain gauges",
                    provider_kind: "aws-s3",
                    source_status: "active",
                    dataset_id: "dataset-1",
                    dataset_name: "Dataset one",
                    source_region: "aws:us-east-1",
                    policy_generation: 1,
                    dataset_status: "active",
                    catalog_id: "catalog-1",
                    source_bucket: "bucket-1",
                    active_generation: 1,
                    committed_sequence: 3,
                    catalog_state: "active",
                    catalog_updated_at_ms: 1_800_000_000_000,
                    latest_discovery_state: "committed",
                    latest_listed_objects: 100,
                    latest_delta_state: "dispatched",
                    latest_delta_members: 4,
                    latest_delta_bytes: 1024,
                },
            ],
        });
        vi.stubGlobal("WebSocket", stream.WebSocket);
        const user = userEvent.setup();
        render(<App />);

        await user.click(screen.getByRole("button", { name: "Open foundation preview" }));

        expect(
            await screen.findByRole(
                "heading",
                { name: /All systems connected|open alert/ },
                { timeout: 3000 },
            ),
        ).toBeInTheDocument();
        expect(await screen.findByText("Rain gauges")).toBeInTheDocument();
        expect(screen.getByRole("heading", { name: "Pipeline at a glance" })).toBeInTheDocument();
        expect(screen.getByRole("navigation", { name: "Primary mobile" })).toHaveStyle({
            position: "fixed",
            bottom: "0px",
            paddingTop: "2px",
            paddingBottom: "var(--carrack-bottom-clearance, env(safe-area-inset-bottom, 0px))",
            borderRadius: "0px",
            paddingLeft: "max(8px, env(safe-area-inset-left))",
            paddingRight: "max(8px, env(safe-area-inset-right))",
            backgroundColor: "rgb(255, 255, 255)",
            backdropFilter: "none",
        });
        expect(
            screen.getByRole("navigation", { name: "Primary mobile" }).firstElementChild,
        ).toHaveStyle({ height: "56px" });
        expect(screen.getByRole("banner")).toHaveStyle({
            paddingTop: "var(--carrack-top-clearance, env(safe-area-inset-top, 0px))",
            backgroundColor: "rgb(255, 255, 255)",
            backdropFilter: "none",
        });
        vi.stubGlobal(
            "matchMedia",
            vi.fn(() => ({ matches: false })),
        );
        const { carrackDarkPalette, carrackTheme } = await import("./theme");
        expect(carrackDarkPalette.background).toMatchObject({
            default: "#071219",
            paper: "#0d1c25",
        });
        expect(carrackTheme.components?.MuiCssBaseline?.styleOverrides).toMatchObject({
            ":root": {
                "--carrack-top-clearance": "env(safe-area-inset-top, 0px)",
                "--carrack-bottom-clearance": "env(safe-area-inset-bottom, 0px)",
                "--carrack-min-height": "100dvh",
            },
            "@media (display-mode: standalone) and (any-pointer: coarse)": {
                ":root": {
                    "--carrack-top-clearance": "calc(env(safe-area-inset-top, 0px) + 16px)",
                    "--carrack-bottom-clearance": "max(env(safe-area-inset-bottom, 0px), 22px)",
                    "--carrack-min-height":
                        "calc(100dvh + max(env(safe-area-inset-top, 0px), 64px))",
                },
            },
            'html[data-carrack-standalone="true"]': {
                "--carrack-top-clearance": "calc(env(safe-area-inset-top, 0px) + 16px)",
                "--carrack-bottom-clearance": "max(env(safe-area-inset-bottom, 0px), 22px)",
                "--carrack-min-height": "calc(100dvh + max(env(safe-area-inset-top, 0px), 64px))",
            },
            html: {
                backgroundColor: "var(--mui-palette-background-paper)",
                overflowX: "clip",
            },
            body: {
                backgroundColor: "var(--mui-palette-background-paper)",
                overflowX: "clip",
            },
            "#root": {
                backgroundColor: "var(--mui-palette-background-paper)",
                overflowX: "clip",
            },
        });
        expect(screen.getByTestId("control-plane-shell")).toHaveStyle({
            maxWidth: "100vw",
            overflowX: "clip",
        });

        await user.click(screen.getAllByRole("button", { name: "Pipelines" })[0]);
        expect(screen.getByRole("heading", { name: "Pipelines", level: 1 })).toBeInTheDocument();
        expect(screen.getByRole("button", { name: /example-rainfall/ })).toBeInTheDocument();

        await user.click(screen.getAllByRole("button", { name: "Data" })[0]);
        expect(screen.getByTestId("section-stack")).toHaveStyle({
            width: "100%",
            display: "grid",
            gridTemplateColumns: "minmax(0, 1fr)",
            gap: "10px",
        });
        await user.click(screen.getByRole("tab", { name: /Catalogs/ }));
        expect(screen.getByRole("heading", { name: "Data catalogs" })).toBeInTheDocument();
        expect(screen.queryByRole("heading", { name: "Task queue" })).not.toBeInTheDocument();

        document.documentElement.scrollLeft = 48;
        document.body.scrollLeft = 48;
        await user.click(screen.getAllByRole("button", { name: "More" })[0]);
        expect(document.documentElement.scrollLeft).toBe(0);
        expect(document.body.scrollLeft).toBe(0);
        expect(screen.getByRole("heading", { name: "Lifecycle & alerts" })).toBeInTheDocument();

        await user.click(screen.getByRole("tab", { name: /Activity/ }));
        expect(screen.getByRole("heading", { name: "Task queue" })).toBeInTheDocument();

        await user.click(screen.getByRole("tab", { name: /Settings/ }));
        expect(screen.getByRole("heading", { name: "Appearance" })).toBeInTheDocument();
        expect(screen.getByRole("group", { name: "Appearance mode" })).toBeInTheDocument();

        await user.click(screen.getByRole("tab", { name: /Alerts/ }));
        expect(screen.getByRole("heading", { name: "Lifecycle & alerts" })).toBeInTheDocument();

        act(() => stream.instances[0]?.disconnect());
        expect(
            await screen.findByRole("button", { name: "Reconnecting state stream" }),
        ).toBeInTheDocument();
        expect(screen.queryByRole("alert")).not.toBeInTheDocument();
        expect(screen.getByRole("heading", { name: "Lifecycle & alerts" })).toBeInTheDocument();
    });

    it("uses OIDC only after the Carrack session check reports unauthenticated", async () => {
        vi.stubEnv("VITE_OIDC_LOGIN_ENABLED", "true");
        vi.stubEnv("VITE_OIDC_PROVIDER_NAME", "Example Identity");
        vi.stubEnv("VITE_OIDC_AUTH_PREFIX", "/api/v1/auth/example");
        vi.stubGlobal(
            "fetch",
            vi.fn().mockResolvedValue(
                new Response(JSON.stringify({ authenticated: false }), {
                    headers: { "Content-Type": "application/json" },
                    status: 200,
                }),
            ),
        );

        render(<App />);

        expect(screen.getByText("Checking Carrack operator session…")).toBeInTheDocument();
        expect(
            await screen.findByRole("heading", { name: "Enter the control plane" }),
        ).toBeInTheDocument();
        await waitFor(() =>
            expect(document.querySelector('[data-oidc-consumer-ui="v2"]')).not.toBeNull(),
        );
        expect(
            screen.getByRole("link", { name: "Continue with Example Identity" }),
        ).toHaveAttribute("href", "/api/v1/auth/example/start");
        expect(screen.getByText(/Example Identity verifies your identity/)).toBeInTheDocument();
        expect(
            screen.queryByRole("button", { name: "Open foundation preview" }),
        ).not.toBeInTheDocument();
    });

    it("revokes the Carrack session before returning to OIDC login", async () => {
        vi.stubEnv("VITE_OIDC_LOGIN_ENABLED", "true");
        const stream = createBrowserStreamMock(snapshot);
        vi.stubGlobal("WebSocket", stream.WebSocket);
        const fetch = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
            const path =
                typeof input === "string"
                    ? input
                    : input instanceof URL
                      ? input.pathname
                      : new URL(input.url).pathname;
            if (path === "/api/v1/auth/session") {
                return Response.json({ authenticated: true });
            }
            if (path === "/api/v1/auth/logout" && init?.method === "POST") {
                return Response.json({ authenticated: false });
            }
            return new Response(null, { status: 404 });
        });
        vi.stubGlobal("fetch", fetch);
        const user = userEvent.setup();

        render(<App />);
        const signOut = await screen.findByRole("button", { name: "Sign out" });
        expect(await screen.findByText("operator@example.com")).toBeInTheDocument();
        expect(
            screen.getByRole("button", { name: "Live state stream connected" }),
        ).toBeInTheDocument();
        await user.click(signOut);

        expect(
            await screen.findByRole("heading", { name: "Enter the control plane" }),
        ).toBeInTheDocument();
        await waitFor(() =>
            expect(fetch).toHaveBeenCalledWith(
                "/api/v1/auth/logout",
                expect.objectContaining({ method: "POST" }),
            ),
        );
    });

    it("returns to OIDC login when the active session is no longer valid", async () => {
        vi.stubEnv("VITE_OIDC_LOGIN_ENABLED", "true");
        const stream = createBrowserStreamMock();
        vi.stubGlobal("WebSocket", stream.WebSocket);
        const fetch = vi.fn(async (input: RequestInfo | URL) => {
            const path =
                typeof input === "string"
                    ? input
                    : input instanceof URL
                      ? input.pathname
                      : new URL(input.url).pathname;
            if (path === "/api/v1/auth/session") {
                return Response.json({ authenticated: true });
            }
            return new Response(null, { status: 404 });
        });
        vi.stubGlobal("fetch", fetch);

        render(<App />);

        await waitFor(() => expect(stream.instances).toHaveLength(1));
        act(() => stream.instances[0]?.disconnect(4401));

        expect(
            await screen.findByRole("heading", { name: "Enter the control plane" }),
        ).toBeInTheDocument();
    });

    it("uses only the header indicator while reconnecting before the first snapshot", async () => {
        vi.stubEnv("VITE_OIDC_LOGIN_ENABLED", "true");
        const stream = createBrowserStreamMock();
        vi.stubGlobal("WebSocket", stream.WebSocket);
        const fetch = vi.fn(async (input: RequestInfo | URL) => {
            const path =
                typeof input === "string"
                    ? input
                    : input instanceof URL
                      ? input.pathname
                      : new URL(input.url).pathname;
            if (path === "/api/v1/auth/session") {
                return Response.json({ authenticated: true });
            }
            return new Response(null, { status: 404 });
        });
        vi.stubGlobal("fetch", fetch);
        render(<App />);
        await waitFor(() => expect(stream.instances).toHaveLength(1));
        act(() => stream.instances[0]?.disconnect());
        expect(
            await screen.findByRole("button", { name: "Reconnecting state stream" }),
        ).toBeInTheDocument();
        expect(
            screen.getByRole("status", { name: "Loading live control-plane state" }),
        ).toBeInTheDocument();
        expect(screen.queryByRole("alert")).not.toBeInTheDocument();
        expect(screen.queryByText("0/0")).not.toBeInTheDocument();
        expect(
            screen.queryByText(/Authenticate to load current source projections/),
        ).not.toBeInTheDocument();
    });
});
