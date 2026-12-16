import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import snapshot from "../../../control-worker/testdata/browser-snapshot-parity.json";
import { DataPipelines } from "./DataPipelines";
import { parseBrowserSnapshot } from "./browserSnapshot";
import type { DataCatalogSummary } from "./LifecycleOperations";

function catalog(sourceId: string): DataCatalogSummary {
    return {
        sourceId,
        sourceName: sourceId,
        providerKind: "s3-compatible",
        sourceStatus: "active",
        datasetId: `${sourceId}-dataset`,
        datasetName: sourceId,
        sourceRegion: "global",
        policyGeneration: 1,
        datasetStatus: "active",
        catalogId: sourceId,
        sourceBucket: sourceId,
        activeGeneration: 1,
        committedSequence: 1,
        catalogState: "active",
        catalogUpdatedAtMs: 1,
        latestDiscoveryState: "committed",
        latestListedObjects: 1,
        latestDeltaState: "dispatched",
        latestDeltaMembers: 1,
        latestDeltaBytes: 1,
    };
}

describe("DataPipelines", () => {
    it.each(["source", "hyperliquid"])("renders %s status without a catalog", async (field) => {
        const user = userEvent.setup();
        const parsed = parseBrowserSnapshot({
            ...snapshot,
            [field]: {
                ...snapshot.hyperliquid,
                ...(field === "source" ? { source_id: "example-feed" } : {}),
                task_states: [
                    {
                        state: "blocked",
                        task_count: 2,
                        member_count: 4,
                        source_bytes: 500,
                        network_bytes_limit: 1000,
                        latest_updated_at_ms: 1,
                    },
                ],
            },
        });
        if (!parsed) throw new Error("expected snapshot");
        render(<DataPipelines snapshot={parsed} observedAtMs={1} authenticated />);
        expect(screen.getByText("1 pipeline")).toBeInTheDocument();
        await user.click(
            screen.getByRole("button", {
                name: field === "source" ? /example-feed/ : /hyperliquid/,
            }),
        );
        expect(screen.getByText("Source status")).toBeInTheDocument();
        expect(screen.getByText("blocked 2")).toBeInTheDocument();
    });

    it("groups multiple datasets by exact registered source and handles snapshot removal", async () => {
        const user = userEvent.setup();
        const parsed = parseBrowserSnapshot({ ...snapshot, hyperliquid: null });
        if (!parsed) throw new Error("expected snapshot");
        const first = {
            ...catalog("example-river"),
            sourceName: "River gauges",
            datasetName: "Daily level",
        };
        const dataCatalogs = [
            first,
            {
                ...first,
                datasetId: "monthly",
                datasetName: "Monthly level",
                catalogId: null,
                catalogState: null,
            },
            catalog("example-river-west"),
            catalog("example.weather"),
        ];
        const { rerender } = render(
            <DataPipelines snapshot={{ ...parsed, dataCatalogs }} observedAtMs={1} authenticated />,
        );
        expect(screen.getByText("3 pipelines")).toBeInTheDocument();
        expect(screen.getByRole("button", { name: /example-river-west/ })).toBeInTheDocument();
        expect(screen.getByRole("button", { name: /example.weather/ })).toBeInTheDocument();
        await user.click(screen.getByRole("button", { name: /River gauges/ }));
        expect(screen.getByText("Daily level")).toBeInTheDocument();
        expect(screen.getByText("Monthly level")).toBeInTheDocument();
        expect(screen.getByText("R2 staging")).toBeInTheDocument();
        expect(screen.getByText("Hawk")).toBeInTheDocument();
        expect(screen.getByText("Cloud backup")).toBeInTheDocument();
        expect(screen.queryByText("Source status")).not.toBeInTheDocument();
        rerender(<DataPipelines snapshot={parsed} observedAtMs={2} authenticated />);
        expect(screen.getByText("No sources in this snapshot.")).toBeInTheDocument();
    });
});
