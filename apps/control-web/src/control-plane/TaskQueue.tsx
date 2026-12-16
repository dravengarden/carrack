import TaskAltRoundedIcon from "@mui/icons-material/TaskAltRounded";
import { Box, Chip, Stack, Typography } from "@mui/material";
import { useState } from "react";
import type { TaskSummary } from "./LifecycleOperations";
import { FilterPills, ItemCard, SectionCard, StatCell } from "./mobileUi";

function byteLabel(bytes: number) {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GiB`;
}

function stateColor(state: TaskSummary["state"]) {
    if (["failed", "blocked", "quarantined"].includes(state)) return "error" as const;
    if (["running", "leased"].includes(state)) return "primary" as const;
    if (["verified", "committed"].includes(state)) return "success" as const;
    if (state === "retry_wait") return "warning" as const;
    return "default" as const;
}

type TaskFilter = "all" | "active" | "attention" | "done";

export function TaskQueue({
    tasks,
    stateCounts,
    observedAtMs,
    authenticated,
}: {
    readonly tasks: readonly TaskSummary[];
    readonly stateCounts: Readonly<Record<TaskSummary["state"], number>>;
    readonly observedAtMs: number;
    readonly authenticated: boolean;
}) {
    const [filter, setFilter] = useState<TaskFilter>("all");
    const nonzeroCounts = Object.entries(stateCounts).filter(([, count]) => count > 0);
    const totalTasks = Object.values(stateCounts).reduce((total, count) => total + count, 0);
    const filtered = tasks.filter((task) => {
        if (filter === "active")
            return ["pending", "leased", "running", "output_uploaded"].includes(task.state);
        if (filter === "attention")
            return ["blocked", "failed", "quarantined", "retry_wait"].includes(task.state);
        if (filter === "done") return ["verified", "committed"].includes(task.state);
        return true;
    });

    return (
        <SectionCard
            icon={<TaskAltRoundedIcon />}
            overline="DURABLE SCHEDULER"
            title="Task queue"
            subtitle="D1 task authority ordered by actionable state, then latest update."
            badge={totalTasks}
        >
            {nonzeroCounts.length > 0 && (
                <Stack
                    direction="row"
                    spacing={1}
                    useFlexGap
                    aria-label="Task state totals"
                    sx={{ mb: 1.75, flexWrap: "wrap" }}
                >
                    {nonzeroCounts.map(([state, count]) => (
                        <Chip
                            key={state}
                            label={`${state} ${count}`}
                            color={stateColor(state as TaskSummary["state"])}
                            size="small"
                            variant="outlined"
                        />
                    ))}
                </Stack>
            )}
            {tasks.length > 8 && (
                <FilterPills
                    ariaLabel="Filter tasks"
                    value={filter}
                    onChange={setFilter}
                    options={[
                        { id: "all", label: `Recent (${tasks.length})` },
                        { id: "active", label: "Active" },
                        { id: "attention", label: "Attention" },
                        { id: "done", label: "Verified" },
                    ]}
                />
            )}
            {filtered.length === 0 ? (
                <Typography color="text.secondary" variant="body2">
                    {authenticated
                        ? tasks.length === 0
                            ? "No durable tasks."
                            : "No tasks in this filter."
                        : "No authenticated task snapshot loaded."}
                </Typography>
            ) : (
                <Box
                    sx={{
                        display: "grid",
                        gridTemplateColumns: { xs: "1fr", md: "repeat(2, minmax(0, 1fr))" },
                        gap: 1.25,
                    }}
                >
                    {filtered.map((task) => {
                        const deadlineElapsed = task.deadlineMs <= observedAtMs;
                        const scheduled = task.notBeforeMs > observedAtMs;
                        const leaseExpired =
                            task.leaseExpiresAtMs !== null &&
                            task.leaseExpiresAtMs <= observedAtMs &&
                            ["leased", "running"].includes(task.state);
                        return (
                            <ItemCard
                                key={task.taskId}
                                tone={
                                    ["failed", "blocked", "quarantined"].includes(task.state)
                                        ? "error"
                                        : "default"
                                }
                            >
                                <Stack
                                    direction="row"
                                    spacing={1}
                                    sx={{
                                        alignItems: "flex-start",
                                        justifyContent: "space-between",
                                    }}
                                >
                                    <Box sx={{ minWidth: 0, flex: 1 }}>
                                        <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                            {task.taskKind}
                                        </Typography>
                                        <Typography
                                            variant="caption"
                                            color="text.secondary"
                                            sx={{ display: "block", overflowWrap: "anywhere" }}
                                        >
                                            {task.taskId}
                                        </Typography>
                                    </Box>
                                    <Chip
                                        label={task.state}
                                        color={stateColor(task.state)}
                                        size="small"
                                    />
                                </Stack>
                                {(scheduled || deadlineElapsed || leaseExpired) && (
                                    <Stack
                                        direction="row"
                                        spacing={0.5}
                                        useFlexGap
                                        sx={{ mt: 1, flexWrap: "wrap" }}
                                    >
                                        {scheduled && (
                                            <Chip
                                                label="not before"
                                                size="small"
                                                variant="outlined"
                                            />
                                        )}
                                        {deadlineElapsed && (
                                            <Chip
                                                label="deadline elapsed"
                                                size="small"
                                                color="error"
                                            />
                                        )}
                                        {leaseExpired && (
                                            <Chip
                                                label="lease expired"
                                                size="small"
                                                color="error"
                                            />
                                        )}
                                    </Stack>
                                )}
                                <Box
                                    sx={{
                                        mt: 1.25,
                                        pt: 1.25,
                                        borderTop: "1px solid",
                                        borderColor: "divider",
                                        display: "grid",
                                        gridTemplateColumns: "repeat(2, minmax(0, 1fr))",
                                        gap: 1.25,
                                    }}
                                >
                                    <StatCell
                                        label="Dataset"
                                        value={task.dataset}
                                        detail={`${task.source} · ${task.sourceRegion}`}
                                    />
                                    <StatCell
                                        label="Executor"
                                        value={
                                            task.selectedExecutorId === null
                                                ? "unplaced"
                                                : task.selectedExecutorId
                                        }
                                        detail={
                                            task.selectedExecutorGeneration === null
                                                ? undefined
                                                : `generation ${task.selectedExecutorGeneration}`
                                        }
                                    />
                                    <Box sx={{ gridColumn: "1 / -1" }}>
                                        <StatCell
                                            label="Workload"
                                            value={`${task.memberCount} objects · ${byteLabel(task.sourceBytes)}`}
                                            detail={`attempts ${task.attemptCount} · deadline ${new Date(task.deadlineMs).toISOString()}`}
                                        />
                                    </Box>
                                </Box>
                            </ItemCard>
                        );
                    })}
                </Box>
            )}
        </SectionCard>
    );
}
