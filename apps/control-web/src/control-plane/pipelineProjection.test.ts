import { describe, expect, it } from "vitest";
import { projectPipelines, executorPipelineIds } from "./pipelineProjection";
import type { TaskSummary } from "./LifecycleOperations";

const task: TaskSummary = {
    taskId: "task-a",
    taskKind: "transfer",
    source: "example.ocean",
    dataset: "waves",
    sourceRegion: "global",
    memberCount: 1,
    sourceBytes: 10,
    state: "running",
    selectedExecutorId: "node-a",
    selectedExecutorGeneration: 1,
    notBeforeMs: 1,
    deadlineMs: 10,
    leaseExpiresAtMs: 5,
    attemptCount: 1,
    updatedAtMs: 2,
};

describe("pipeline presentation projection", () => {
    it("keeps task-only sources separate and links only observed assignments", () => {
        const tasks = [
            task,
            { ...task, taskId: "task-b" },
            { ...task, source: "example.ocean-2", selectedExecutorId: "node-b" },
        ];
        const pipelines = projectPipelines({ dataCatalogs: [], tasks });
        expect(pipelines.map((p) => [p.id, p.tasks.length])).toEqual([
            ["example.ocean", 2],
            ["example.ocean-2", 1],
        ]);
        expect(executorPipelineIds({ executorId: "node-a" }, tasks)).toEqual(["example.ocean"]);
    });

    it("does not invent a pipeline for the empty legacy summary", () => {
        expect(
            projectPipelines({
                dataCatalogs: [],
                tasks: [],
                hyperliquid: {
                    catalog: null,
                    taskStates: [],
                    executorPools: [],
                    allowancePools: [],
                },
            }),
        ).toEqual([]);
    });
});
