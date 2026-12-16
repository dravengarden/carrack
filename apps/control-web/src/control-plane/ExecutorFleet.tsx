import DnsOutlinedIcon from "@mui/icons-material/DnsOutlined";
import ExpandMoreRoundedIcon from "@mui/icons-material/ExpandMoreRounded";
import {
    Accordion,
    AccordionDetails,
    AccordionSummary,
    Box,
    Chip,
    Stack,
    Typography,
} from "@mui/material";
import type { ExecutorSummary, TaskSummary } from "./LifecycleOperations";
import { ItemCard, SectionCard } from "./mobileUi";
import { executorPipelineIds, isCurrentMachine } from "./pipelineProjection";

function statusColor(status: ExecutorSummary["status"]) {
    if (status === "ready") return "success" as const;
    if (status === "enrolling" || status === "draining") return "warning" as const;
    if (status === "offline" || status === "revoked") return "error" as const;
    return "default" as const;
}

function ageLabel(ageMs: number) {
    const minutes = Math.floor(ageMs / 60_000);
    if (minutes < 60) return `${minutes}m ago`;
    const hours = Math.floor(minutes / 60);
    if (hours < 48) return `${hours}h ago`;
    return `${Math.floor(hours / 24)}d ago`;
}

function MachineRow({
    executor,
    tasks,
    observedAtMs,
}: {
    readonly executor: ExecutorSummary;
    readonly tasks: readonly TaskSummary[];
    readonly observedAtMs: number;
}) {
    const pipelines = executorPipelineIds(executor, tasks);
    return (
        <ItemCard tone={executor.status === "offline" ? "error" : "default"}>
            <Stack
                direction="row"
                spacing={1}
                sx={{ alignItems: "flex-start", justifyContent: "space-between" }}
            >
                <Box sx={{ minWidth: 0, flex: 1 }}>
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                        {executor.name}
                    </Typography>
                    <Typography
                        variant="caption"
                        color="text.secondary"
                        sx={{ display: "block", overflowWrap: "anywhere" }}
                    >
                        {executor.provider} · {executor.kind} · {executor.sourceRegion}
                    </Typography>
                </Box>
                <Chip label={executor.status} color={statusColor(executor.status)} size="small" />
            </Stack>
            <Stack direction="row" spacing={0.5} useFlexGap sx={{ mt: 1.25, flexWrap: "wrap" }}>
                {pipelines.length === 0 ? (
                    <Chip label="No observed pipeline" size="small" variant="outlined" />
                ) : (
                    pipelines.map((id) => (
                        <Chip key={id} label={id} color="primary" size="small" variant="outlined" />
                    ))
                )}
            </Stack>
            <Typography
                variant="caption"
                color="text.secondary"
                sx={{
                    display: "block",
                    mt: 1.25,
                    pt: 1,
                    borderTop: "1px solid",
                    borderColor: "divider",
                    fontVariantNumeric: "tabular-nums",
                }}
            >
                {executor.lastObservedAtMs === null
                    ? "Never observed"
                    : `Observed ${ageLabel(Math.max(0, observedAtMs - executor.lastObservedAtMs))}`}{" "}
                · executor generation {executor.generation}
            </Typography>
        </ItemCard>
    );
}

export function ExecutorFleet({
    executors,
    tasks = [],
    observedAtMs,
    authenticated,
}: {
    readonly executors: readonly ExecutorSummary[];
    readonly tasks?: readonly TaskSummary[];
    readonly observedAtMs: number;
    readonly authenticated: boolean;
}) {
    const current = executors.filter(isCurrentMachine);
    const history = executors.filter((executor) => !isCurrentMachine(executor));
    return (
        <Stack spacing={2}>
            <SectionCard
                icon={<DnsOutlinedIcon />}
                overline="COMPUTE"
                title="Machines"
                subtitle="Machines are the operator-facing compute view. “Executor” remains the durable control-plane identity shown in each machine’s technical details."
                badge={`${current.length} current`}
            >
                {current.length === 0 ? (
                    <Typography color="text.secondary" variant="body2">
                        {authenticated
                            ? "No current machines."
                            : "No authenticated machine snapshot loaded."}
                    </Typography>
                ) : (
                    <Box
                        sx={{
                            display: "grid",
                            gridTemplateColumns: { xs: "1fr", md: "repeat(2, minmax(0, 1fr))" },
                            gap: 1.25,
                        }}
                    >
                        {current.map((executor) => (
                            <MachineRow
                                key={executor.executorId}
                                executor={executor}
                                tasks={tasks}
                                observedAtMs={observedAtMs}
                            />
                        ))}
                    </Box>
                )}
            </SectionCard>
            {history.length > 0 && (
                <Accordion
                    disableGutters
                    elevation={0}
                    sx={{
                        border: "1px solid",
                        borderColor: "divider",
                        borderRadius: "12px !important",
                        overflow: "hidden",
                        bgcolor: "background.paper",
                        "&::before": { display: "none" },
                    }}
                >
                    <AccordionSummary expandIcon={<ExpandMoreRoundedIcon />}>
                        <Box sx={{ flex: 1, minWidth: 0 }}>
                            <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                Retained machine history
                            </Typography>
                            <Typography variant="caption" color="text.secondary">
                                Revoked identities and enrollments that never became current
                            </Typography>
                        </Box>
                        <Chip label={history.length} size="small" sx={{ mr: 1 }} />
                    </AccordionSummary>
                    <AccordionDetails>
                        <Box
                            sx={{
                                display: "grid",
                                gridTemplateColumns: { xs: "1fr", md: "repeat(2, minmax(0, 1fr))" },
                                gap: 1.25,
                            }}
                        >
                            {history.map((executor) => (
                                <MachineRow
                                    key={executor.executorId}
                                    executor={executor}
                                    tasks={tasks}
                                    observedAtMs={observedAtMs}
                                />
                            ))}
                        </Box>
                    </AccordionDetails>
                </Accordion>
            )}
        </Stack>
    );
}
