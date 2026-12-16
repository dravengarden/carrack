import AccountTreeOutlinedIcon from "@mui/icons-material/AccountTreeOutlined";
import ArrowBackRoundedIcon from "@mui/icons-material/ArrowBackRounded";
import BackupOutlinedIcon from "@mui/icons-material/BackupOutlined";
import CloudDoneOutlinedIcon from "@mui/icons-material/CloudDoneOutlined";
import DnsOutlinedIcon from "@mui/icons-material/DnsOutlined";
import StorageOutlinedIcon from "@mui/icons-material/StorageOutlined";
import {
    Accordion,
    AccordionDetails,
    AccordionSummary,
    Alert,
    Box,
    Button,
    Chip,
    Divider,
    Paper,
    Stack,
    Typography,
} from "@mui/material";
import ExpandMoreRoundedIcon from "@mui/icons-material/ExpandMoreRounded";
import { useState } from "react";
import type {
    DataCatalogSummary,
    LifecycleOperationsSnapshot,
    RetentionEvidenceSummary,
    TaskSummary,
} from "./LifecycleOperations";
import { projectPipelines, type Pipeline } from "./pipelineProjection";
import { SourceStatus } from "./SourceStatus";

const activeTaskStates = new Set(["pending", "leased", "running", "output_uploaded", "retry_wait"]);
const attentionTaskStates = new Set(["blocked", "failed", "quarantined"]);
const acceptedTaskStates = new Set(["verified", "committed"]);

function compactNumber(value: number): string {
    return new Intl.NumberFormat(undefined, {
        notation: "compact",
        maximumFractionDigits: 1,
    }).format(value);
}

function byteLabel(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    const units = ["KiB", "MiB", "GiB", "TiB"];
    let value = bytes;
    let unit = "B";
    for (const candidate of units) {
        value /= 1024;
        unit = candidate;
        if (value < 1024 || candidate === units.at(-1)) break;
    }
    return `${value.toFixed(value >= 100 ? 0 : 1)} ${unit}`;
}

function currentTasks(tasks: readonly TaskSummary[]): readonly TaskSummary[] {
    return tasks.filter((task) => activeTaskStates.has(task.state));
}

function statusFor(catalogs: readonly DataCatalogSummary[], unavailable: boolean) {
    if (unavailable) return { label: "Unavailable", color: "warning" as const };
    if (
        catalogs.some(
            (catalog) => catalog.datasetStatus === "blocked" || catalog.catalogState === "blocked",
        )
    ) {
        return { label: "Needs attention", color: "error" as const };
    }
    if (
        catalogs.some(
            (catalog) =>
                catalog.datasetStatus === "active" &&
                catalog.sourceStatus === "active" &&
                (catalog.catalogState === "active" || catalog.catalogState === null),
        )
    ) {
        return { label: "Active", color: "success" as const };
    }
    return { label: catalogs.length ? "Inactive" : "No catalog", color: "default" as const };
}

function PipelineCard({
    definition,
    unavailable,
    onOpen,
}: {
    readonly definition: Pipeline;
    readonly unavailable: boolean;
    readonly onOpen: () => void;
}) {
    const { catalogs, tasks } = definition;
    const status = statusFor(catalogs, unavailable);
    const active = currentTasks(tasks).length;
    const accepted = tasks.filter((task) => acceptedTaskStates.has(task.state)).length;
    return (
        <Paper
            component="button"
            type="button"
            onClick={onOpen}
            variant="outlined"
            sx={{
                appearance: "none",
                fontFamily: "inherit",
                color: "inherit",
                width: "100%",
                p: { xs: 1.5, sm: 2 },
                textAlign: "left",
                cursor: "pointer",
                borderColor: "divider",
                transition: "transform 140ms ease, box-shadow 140ms ease",
                "&:active": { transform: "scale(.99)" },
                "&:hover": { boxShadow: "0 12px 30px rgba(7,45,66,.08)" },
                "&:focus-visible": { outline: "3px solid rgba(8,127,166,.35)", outlineOffset: 2 },
            }}
        >
            <Stack direction="row" spacing={1.25} sx={{ alignItems: "flex-start" }}>
                <Box
                    sx={{
                        width: 38,
                        height: 38,
                        flex: "0 0 auto",
                        display: "grid",
                        placeItems: "center",
                        borderRadius: "8px",
                        color: "primary.main",
                        bgcolor: "action.selected",
                        "& svg": { fontSize: 20 },
                    }}
                >
                    <AccountTreeOutlinedIcon />
                </Box>
                <Box sx={{ minWidth: 0, flex: 1 }}>
                    <Typography
                        variant="overline"
                        sx={{ color: "text.secondary", display: "block", lineHeight: 1.15 }}
                    >
                        DATA SOURCE
                    </Typography>
                    <Typography variant="h4" component="h2">
                        {definition.label}
                    </Typography>
                </Box>
                <Chip label={status.label} color={status.color} size="small" />
            </Stack>
            <Typography
                variant="body2"
                color="text.secondary"
                sx={{ mt: 1, minHeight: { sm: 38 } }}
            >
                {definition.id}
            </Typography>
            <Typography
                variant="caption"
                sx={{ display: "block", mt: 1, color: "primary.main", fontWeight: 600 }}
            >
                {definition.catalogs[0]?.providerKind ?? "Source"} → R2 → Hawk → cloud backup
            </Typography>
            <Divider sx={{ my: 1.5 }} />
            <Box
                sx={{
                    display: "grid",
                    gridTemplateColumns: "repeat(3, minmax(0, 1fr))",
                    gap: 1.25,
                }}
            >
                <Metric
                    label="Datasets"
                    value={String(new Set(catalogs.map((row) => row.datasetId)).size)}
                    detail={`${definition.activeCatalogs} active catalogs`}
                />
                <Metric
                    label="Current work"
                    value={compactNumber(active)}
                    detail="pending or running"
                />
                <Metric
                    label="Accepted"
                    value={compactNumber(accepted)}
                    detail="retained evidence"
                />
            </Box>
        </Paper>
    );
}

function Metric({
    label,
    value,
    detail,
}: {
    readonly label: string;
    readonly value: string;
    readonly detail: string;
}) {
    return (
        <Box sx={{ minWidth: 0 }}>
            <Typography variant="caption" color="text.secondary" sx={{ display: "block" }}>
                {label}
            </Typography>
            <Typography
                sx={{
                    mt: 0.15,
                    fontSize: "1.1rem",
                    fontWeight: 600,
                    lineHeight: 1.25,
                    fontVariantNumeric: "tabular-nums",
                }}
            >
                {value}
            </Typography>
            <Typography variant="caption" color="text.secondary" sx={{ display: "block" }}>
                {detail}
            </Typography>
        </Box>
    );
}

function SourceCard({ catalog }: { readonly catalog: DataCatalogSummary }) {
    return (
        <Paper variant="outlined" sx={{ p: 1.5 }}>
            <Stack direction="row" spacing={1} sx={{ alignItems: "flex-start" }}>
                <StorageOutlinedIcon fontSize="small" color="primary" sx={{ mt: 0.15 }} />
                <Box sx={{ minWidth: 0, flex: 1 }}>
                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                        {catalog.datasetName}
                    </Typography>
                    <Typography
                        variant="caption"
                        color="text.secondary"
                        sx={{ display: "block", overflowWrap: "anywhere" }}
                    >
                        {catalog.datasetId} · {catalog.sourceRegion}
                    </Typography>
                </Box>
                <Chip
                    label={catalog.datasetStatus}
                    color={catalog.datasetStatus === "active" ? "success" : "warning"}
                    size="small"
                />
            </Stack>
            <Typography variant="body2" sx={{ mt: 1, fontWeight: 600 }}>
                {catalog.catalogId ?? "No catalog"} · {catalog.providerKind}
            </Typography>
            <Typography variant="caption" color="text.secondary">
                {catalog.catalogState ?? "catalog pending"} · sequence{" "}
                {catalog.committedSequence ?? "—"}
                {catalog.latestDeltaMembers === null
                    ? ""
                    : ` · ${compactNumber(catalog.latestDeltaMembers)} latest members`}
            </Typography>
        </Paper>
    );
}

function Lifecycle({
    catalogs,
    evidence,
    snapshot,
}: {
    readonly catalogs: readonly DataCatalogSummary[];
    readonly evidence: readonly RetentionEvidenceSummary[];
    readonly snapshot: LifecycleOperationsSnapshot;
}) {
    const verifiedR2 = evidence.filter((item) => item.verificationState === "verified").length;
    const hawkAccepted = evidence.filter((item) => item.hawkReceiptAccepted).length;
    const backedUp = evidence.filter((item) => item.verifiedBackupReplicas > 0).length;
    const hawkMachines = snapshot.executors.filter(
        (executor) => executor.kind === "hawk" && executor.status === "ready",
    ).length;
    const stages = [
        {
            icon: <CloudDoneOutlinedIcon />,
            label: "Source capture",
            value: `${catalogs.length} rows`,
            detail: "dataset and catalog records",
        },
        {
            icon: <StorageOutlinedIcon />,
            label: "R2 staging",
            value: `${verifiedR2} verified`,
            detail: "immutable staged copies",
        },
        {
            icon: <DnsOutlinedIcon />,
            label: "Hawk",
            value: `${hawkAccepted} accepted`,
            detail: `${hawkMachines} ready machines`,
        },
        {
            icon: <BackupOutlinedIcon />,
            label: "Cloud backup",
            value: `${backedUp} protected`,
            detail: "verified replica evidence",
        },
    ];
    return (
        <Box
            sx={{
                display: "grid",
                gridTemplateColumns: { xs: "1fr 1fr", md: "repeat(4, 1fr)" },
                gap: 1,
            }}
        >
            {stages.map((stage, index) => (
                <Paper
                    key={stage.label}
                    variant="outlined"
                    sx={{ p: { xs: 1.25, sm: 1.5 }, position: "relative" }}
                >
                    <Stack
                        direction="row"
                        spacing={0.75}
                        sx={{
                            alignItems: "center",
                            color: "primary.main",
                            "& svg": { fontSize: 16 },
                        }}
                    >
                        {stage.icon}
                        <Typography variant="caption" sx={{ fontWeight: 600 }}>
                            0{index + 1}
                        </Typography>
                    </Stack>
                    <Typography
                        variant="caption"
                        color="text.secondary"
                        sx={{ display: "block", mt: 0.75, fontWeight: 600 }}
                    >
                        {stage.label}
                    </Typography>
                    <Typography
                        sx={{
                            mt: 0.15,
                            fontSize: "0.95rem",
                            fontWeight: 600,
                            lineHeight: 1.25,
                            fontVariantNumeric: "tabular-nums",
                        }}
                    >
                        {stage.value}
                    </Typography>
                    <Typography
                        variant="caption"
                        color="text.secondary"
                        sx={{ display: "block", mt: 0.15 }}
                    >
                        {stage.detail}
                    </Typography>
                </Paper>
            ))}
        </Box>
    );
}

function PipelineDetail({
    definition,
    snapshot,
}: {
    readonly definition: Pipeline;
    readonly snapshot: LifecycleOperationsSnapshot;
}) {
    const { catalogs, tasks } = definition;
    const active = currentTasks(tasks);
    const datasetIds = new Set(catalogs.map((catalog) => catalog.datasetId));
    const evidence = snapshot.retentionEvidence.filter((item) => datasetIds.has(item.datasetId));
    const historyAttention = tasks.filter((task) => attentionTaskStates.has(task.state)).length;
    const historyAccepted = tasks.filter((task) => acceptedTaskStates.has(task.state)).length;
    return (
        <Stack spacing={1.5} sx={{ overflowWrap: "anywhere" }}>
            {definition.status && (
                <SourceStatus
                    status={definition.status}
                    authenticated={snapshot.authenticated}
                    observedAtMs={snapshot.observedAtMs}
                />
            )}
            <Lifecycle catalogs={catalogs} evidence={evidence} snapshot={snapshot} />
            <Paper variant="outlined" sx={{ p: { xs: 1.5, sm: 2 } }}>
                <Stack direction="row" spacing={1.25} sx={{ alignItems: "center" }}>
                    <StorageOutlinedIcon color="primary" />
                    <Box sx={{ flex: 1 }}>
                        <Typography
                            variant="overline"
                            sx={{ color: "text.secondary", fontWeight: 600 }}
                        >
                            REGISTERED INPUTS
                        </Typography>
                        <Typography variant="h5">Datasets and catalogs</Typography>
                    </Box>
                    <Chip label={catalogs.length} size="small" />
                </Stack>
                <Divider sx={{ my: 1.5 }} />
                <Box
                    sx={{
                        display: "grid",
                        gridTemplateColumns: { xs: "1fr", md: "repeat(2, minmax(0, 1fr))" },
                        gap: 1.5,
                    }}
                >
                    {catalogs.map((catalog) => (
                        <SourceCard
                            key={JSON.stringify([catalog.datasetId, catalog.catalogId])}
                            catalog={catalog}
                        />
                    ))}
                </Box>
            </Paper>
            <Paper variant="outlined" sx={{ p: { xs: 1.5, sm: 2 } }}>
                <Typography variant="overline" sx={{ color: "text.secondary", fontWeight: 600 }}>
                    CURRENT WORK
                </Typography>
                <Typography variant="h5">Actionable now</Typography>
                <Divider sx={{ my: 1.5 }} />
                {active.length === 0 ? (
                    <Alert severity="success">
                        No pipeline work is currently pending or running.
                    </Alert>
                ) : (
                    <Stack spacing={1}>
                        {active.map((task) => (
                            <Stack
                                key={task.taskId}
                                direction="row"
                                spacing={1}
                                sx={{ alignItems: "center" }}
                            >
                                <Box sx={{ minWidth: 0, flex: 1 }}>
                                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                        {task.dataset}
                                    </Typography>
                                    <Typography variant="caption" color="text.secondary">
                                        {task.taskKind} · {task.memberCount} members ·{" "}
                                        {byteLabel(task.sourceBytes)}
                                    </Typography>
                                </Box>
                                <Chip label={task.state} color="primary" size="small" />
                            </Stack>
                        ))}
                    </Stack>
                )}
            </Paper>
            {tasks.length > active.length && (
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
                        <Box sx={{ flex: 1 }}>
                            <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                Retained history
                            </Typography>
                            <Typography variant="caption" color="text.secondary">
                                Preserved evidence, hidden from current health
                            </Typography>
                        </Box>
                    </AccordionSummary>
                    <AccordionDetails>
                        <Alert severity="info" sx={{ mb: 2 }}>
                            Nothing here is deleted. Historical trials and terminal task evidence
                            remain available for audit.
                        </Alert>
                        <Stack
                            direction="row"
                            spacing={1}
                            useFlexGap
                            sx={{ flexWrap: "wrap", mb: 2 }}
                        >
                            <Chip
                                label={`${historyAccepted} accepted tasks`}
                                size="small"
                                color="success"
                            />
                            <Chip
                                label={`${historyAttention} failed or blocked tasks`}
                                size="small"
                            />
                        </Stack>
                    </AccordionDetails>
                </Accordion>
            )}
        </Stack>
    );
}

export function DataPipelines({
    snapshot,
    authenticated,
    snapshotUnavailable = false,
}: {
    readonly snapshot: LifecycleOperationsSnapshot | undefined;
    readonly observedAtMs: number;
    readonly authenticated: boolean;
    readonly snapshotUnavailable?: boolean;
}) {
    const [selectedPipelineId, setSelectedPipelineId] = useState<string | null>(null);
    const pipelines = snapshot ? projectPipelines(snapshot) : [];
    const definition = pipelines.find((item) => item.id === selectedPipelineId);
    if (definition && snapshot) {
        return (
            <Stack spacing={1.5} sx={{ overflowWrap: "anywhere" }}>
                <Stack
                    direction={{ xs: "column", sm: "row" }}
                    spacing={1.5}
                    sx={{ alignItems: { xs: "flex-start", sm: "center" } }}
                >
                    <Button
                        size="small"
                        startIcon={<ArrowBackRoundedIcon />}
                        onClick={() => setSelectedPipelineId(null)}
                    >
                        All pipelines
                    </Button>
                    <Box sx={{ flex: 1 }}>
                        <Typography
                            variant="overline"
                            sx={{ color: "text.secondary", display: "block", lineHeight: 1.15 }}
                        >
                            DATA SOURCE
                        </Typography>
                        <Typography variant="h4" component="h1">
                            {definition.label}
                        </Typography>
                        <Typography variant="caption" color="text.secondary">
                            {definition.catalogs[0]?.providerKind ?? "Source"} → R2 → Hawk → cloud
                            backup
                        </Typography>
                    </Box>
                    <Chip size="small" {...statusFor(definition.catalogs, snapshotUnavailable)} />
                </Stack>
                <PipelineDetail definition={definition} snapshot={snapshot} />
            </Stack>
        );
    }
    return (
        <Stack spacing={1.5} sx={{ overflowWrap: "anywhere" }}>
            <Paper
                elevation={0}
                sx={{
                    p: { xs: 1.5, sm: 2 },
                    color: "#eafaff",
                    background: "linear-gradient(135deg, #062b42 0%, #084d68 58%, #087fa6 100%)",
                }}
            >
                <Stack direction="row" spacing={1.25} sx={{ alignItems: "center" }}>
                    <Box
                        sx={{
                            width: 38,
                            height: 38,
                            display: "grid",
                            placeItems: "center",
                            borderRadius: "8px",
                            bgcolor: "rgba(108,226,244,.14)",
                        }}
                    >
                        <AccountTreeOutlinedIcon sx={{ fontSize: 20, color: "#69e0f4" }} />
                    </Box>
                    <Box sx={{ flex: 1 }}>
                        <Typography
                            variant="overline"
                            sx={{ color: "#a9cfda", display: "block", lineHeight: 1.15 }}
                        >
                            DATA SOURCES
                        </Typography>
                        <Typography variant="h4" component="h1">
                            Pipelines
                        </Typography>
                    </Box>
                    <Chip
                        label={`${pipelines.length} ${pipelines.length === 1 ? "pipeline" : "pipelines"}`}
                        size="small"
                        sx={{ bgcolor: "rgba(255,255,255,.13)", color: "white" }}
                    />
                </Stack>
                <Typography
                    variant="body2"
                    sx={{ mt: 1.5, maxWidth: 720, color: "#c6e0e7", lineHeight: 1.5 }}
                >
                    Explore datasets, transfer stages and recent work by source.
                </Typography>
            </Paper>
            {snapshotUnavailable ? (
                <Alert severity="warning">
                    Current pipeline state is unavailable while Carrack retries.
                </Alert>
            ) : !authenticated ? (
                <Alert severity="warning">Authenticate to load current pipeline state.</Alert>
            ) : snapshot && pipelines.length === 0 ? (
                <Alert severity="info">No sources in this snapshot.</Alert>
            ) : null}
            <Box
                sx={{
                    display: "grid",
                    gridTemplateColumns: { xs: "1fr", md: "repeat(2, minmax(0, 1fr))" },
                    gap: 2,
                }}
            >
                {pipelines.map((pipeline) => (
                    <PipelineCard
                        key={pipeline.id}
                        definition={pipeline}
                        unavailable={snapshotUnavailable}
                        onOpen={() => setSelectedPipelineId(pipeline.id)}
                    />
                ))}
            </Box>
        </Stack>
    );
}
