import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { SourceStatus } from "./SourceStatus";
import type { SourceStatusSummary } from "./LifecycleOperations";

describe("SourceStatus", () => {
    it("shows source-scoped progress and makes a missing recorder pool visible", () => {
        const status: SourceStatusSummary = {
            catalog: {
                sourceId: "example-feed",
                sourceName: "example-feed",
                providerKind: "s3-compatible",
                sourceStatus: "active",
                datasetId: "example-feed-archive",
                datasetName: "example-feed-archive",
                sourceRegion: "aws:us-east-1",
                policyGeneration: 5,
                datasetStatus: "active",
                catalogId: "example-feed-archive",
                sourceBucket: "example-feed-archive",
                activeGeneration: 7,
                committedSequence: 12,
                catalogState: "active",
                catalogUpdatedAtMs: Date.now(),
                latestDiscoveryState: "committed",
                latestListedObjects: 100,
                latestListedSourceBytes: 200,
                latestDiscoveryStartedAtMs: Date.now(),
                latestDiscoveryCompletedAtMs: Date.now(),
                latestVersionState: "committed",
                latestVersionObjectCount: 100,
                latestVersionTotalSourceBytes: 200,
                latestVersionAddedCount: 2,
                latestVersionUpdatedCount: 1,
                latestVersionDeletedCount: 0,
                latestVersionObservedAtMs: Date.now(),
                latestDeltaState: "dispatchable",
                latestDeltaMembers: 2,
                latestDeltaBytes: 50,
                latestDeltaCreatedAtMs: Date.now(),
            },
            taskStates: [
                {
                    state: "blocked",
                    taskCount: 2,
                    memberCount: 4,
                    sourceBytes: 500,
                    networkBytesLimit: 1_000,
                    latestUpdatedAtMs: Date.now(),
                },
                {
                    state: "verified",
                    taskCount: 3,
                    memberCount: 6,
                    sourceBytes: 700,
                    networkBytesLimit: 1_400,
                    latestUpdatedAtMs: Date.now(),
                },
            ],
            executorPools: [
                {
                    executorPoolId: "pool-historical",
                    name: "Virginia historical",
                    role: "historical-transfer",
                    desiredCount: 2,
                    state: "active",
                    plannedMembers: 0,
                    activeMembers: 2,
                    drainingMembers: 0,
                    readyMembers: 1,
                    healthyMembers: 1,
                    latestObservedAtMs: Date.now(),
                    updatedAtMs: Date.now(),
                },
            ],
            allowancePools: [],
        };

        render(<SourceStatus status={status} observedAtMs={Date.now()} authenticated />);

        expect(screen.getByText("LIVE")).toBeInTheDocument();
        expect(screen.getByText("Source archive")).toBeInTheDocument();
        expect(screen.getByText("blocked 2")).toBeInTheDocument();
        expect(screen.getByText(/Realtime recorder: no pool/)).toBeInTheDocument();
        expect(screen.getByText(/Virginia historical/)).toBeInTheDocument();
    });
});
