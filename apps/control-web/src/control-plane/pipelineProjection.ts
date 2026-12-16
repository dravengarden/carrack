import type {
    DataCatalogSummary,
    ExecutorSummary,
    LifecycleOperationsSnapshot,
    SourceStatusSummary,
    TaskSummary,
} from "./LifecycleOperations";

export interface Pipeline {
    readonly id: string;
    readonly label: string;
    readonly catalogs: readonly DataCatalogSummary[];
    readonly tasks: readonly TaskSummary[];
    readonly activeCatalogs: number;
    readonly status?: SourceStatusSummary;
}

export function projectPipelines(
    snapshot: Pick<
        LifecycleOperationsSnapshot,
        "dataCatalogs" | "tasks" | "source" | "hyperliquid"
    >,
): Pipeline[] {
    const groups = new Map<
        string,
        { catalogs: DataCatalogSummary[]; tasks: TaskSummary[]; status?: SourceStatusSummary }
    >();
    function group(id: string) {
        let entry = groups.get(id);
        if (!entry) {
            entry = { catalogs: [], tasks: [] };
            groups.set(id, entry);
        }
        return entry;
    }
    for (const catalog of snapshot.dataCatalogs) group(catalog.sourceId).catalogs.push(catalog);
    for (const task of snapshot.tasks) group(task.source).tasks.push(task);
    // The worker also emits an empty legacy projection on installations without this source.
    for (const [status, fallbackId] of [
        [snapshot.hyperliquid, "hyperliquid"],
        [snapshot.source, undefined],
    ] as const) {
        if (!status) continue;
        const catalog = status.catalog;
        const id = catalog?.sourceId ?? status.sourceId ?? fallbackId;
        if (
            !id ||
            (!catalog &&
                !status.taskStates.length &&
                !status.executorPools.length &&
                !status.allowancePools.length)
        )
            continue;
        const entry = group(id);
        entry.status = status;
        if (
            catalog &&
            !entry.catalogs.some(
                (row) => row.datasetId === catalog.datasetId && row.catalogId === catalog.catalogId,
            )
        ) {
            entry.catalogs.push(catalog);
        }
    }
    return Array.from(groups, ([id, entry]) => ({
        ...entry,
        id,
        label: entry.catalogs[0]?.sourceName || id,
        activeCatalogs: entry.catalogs.filter(
            (row) =>
                row.sourceStatus === "active" &&
                row.datasetStatus === "active" &&
                row.catalogState === "active",
        ).length,
    }));
}

export function executorPipelineIds(
    executor: Pick<ExecutorSummary, "executorId">,
    tasks: readonly TaskSummary[],
): string[] {
    return [
        ...new Set(
            tasks
                .filter((task) => task.selectedExecutorId === executor.executorId)
                .map((task) => task.source),
        ),
    ];
}

export function isCurrentMachine(executor: ExecutorSummary): boolean {
    return (
        executor.status === "ready" ||
        executor.status === "draining" ||
        executor.status === "offline"
    );
}
