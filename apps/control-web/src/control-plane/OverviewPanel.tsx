import ChevronRightRoundedIcon from "@mui/icons-material/ChevronRightRounded";
import SensorsOutlinedIcon from "@mui/icons-material/SensorsOutlined";
import StorageOutlinedIcon from "@mui/icons-material/StorageOutlined";
import { Box, ButtonBase, Chip, Divider, Paper, Stack, Typography } from "@mui/material";
import type { LifecycleOperationsSnapshot, TaskSummary } from "./LifecycleOperations";
import { projectPipelines, isCurrentMachine } from "./pipelineProjection";

function compactNumber(value: number): string {
    return new Intl.NumberFormat(undefined, {
        notation: "compact",
        maximumFractionDigits: 1,
    }).format(value);
}

function KpiCell({
    label,
    value,
    detail,
    dotColor,
    onClick,
    sx,
}: {
    readonly label: string;
    readonly value: string;
    readonly detail: string;
    readonly dotColor?: string;
    readonly onClick: () => void;
    readonly sx?: object;
}) {
    return (
        <ButtonBase
            onClick={onClick}
            sx={{
                width: "100%",
                minWidth: 0,
                px: { xs: 1.5, sm: 2 },
                py: { xs: 1.25, sm: 1.5 },
                textAlign: "left",
                display: "flex",
                flexDirection: "column",
                alignItems: "flex-start",
                justifyContent: "flex-start",
                transition: "background-color 120ms ease",
                "&:active": { bgcolor: "action.hover" },
                "@media (hover: hover)": {
                    "&:hover": { bgcolor: "action.hover" },
                },
                ...sx,
            }}
        >
            <Stack
                direction="row"
                sx={{ alignItems: "center", justifyContent: "space-between", width: "100%" }}
            >
                <Typography
                    variant="caption"
                    sx={{
                        color: "text.secondary",
                        fontSize: "0.7rem",
                        fontWeight: 500,
                    }}
                >
                    {label}
                </Typography>
                {dotColor !== undefined && (
                    <Box
                        sx={{
                            width: 6,
                            height: 6,
                            borderRadius: "50%",
                            bgcolor: dotColor,
                            flexShrink: 0,
                        }}
                    />
                )}
            </Stack>
            <Typography
                sx={{
                    mt: 0.25,
                    fontSize: { xs: "1.2rem", sm: "1.35rem" },
                    fontWeight: 600,
                    lineHeight: 1.2,
                    fontVariantNumeric: "tabular-nums",
                    letterSpacing: "-0.02em",
                }}
            >
                {value}
            </Typography>
            <Typography
                variant="caption"
                color="text.secondary"
                noWrap
                sx={{
                    mt: 0.2,
                    width: "100%",
                    fontSize: "0.68rem",
                    fontVariantNumeric: "tabular-nums",
                }}
            >
                {detail}
            </Typography>
        </ButtonBase>
    );
}

export function OverviewPanel({
    snapshot,
    taskCounts,
    updatedLabel,
    onOpenPipelines,
    onOpenMachines,
    onOpenActivity,
    onOpenAlerts,
    onOpenStorage,
    onOpenTelemetry,
}: {
    readonly snapshot: LifecycleOperationsSnapshot;
    readonly taskCounts: Readonly<Record<TaskSummary["state"], number>>;
    readonly updatedLabel: string;
    readonly onOpenPipelines: () => void;
    readonly onOpenMachines: () => void;
    readonly onOpenActivity: () => void;
    readonly onOpenAlerts: () => void;
    readonly onOpenStorage: () => void;
    readonly onOpenTelemetry: () => void;
}) {
    const currentMachines = snapshot.executors.filter(isCurrentMachine);
    const readyMachines = currentMachines.filter((executor) => executor.status === "ready").length;
    const totalTasks = Object.values(taskCounts).reduce((sum, n) => sum + n, 0);
    const activeTasks = taskCounts.pending + taskCounts.leased + taskCounts.running;
    const attentionTasks =
        taskCounts.failed + taskCounts.blocked + taskCounts.quarantined + taskCounts.retry_wait;
    const openAlertsList = snapshot.alerts.filter((alert) => alert.state === "open");
    const openAlerts = openAlertsList.length;
    const pendingTelemetry = snapshot.telemetryDeliveries.reduce(
        (sum, item) => sum + item.pendingBatches,
        0,
    );
    const pipelines = projectPipelines(snapshot);
    const headline =
        openAlerts > 0
            ? `${openAlerts} open ${openAlerts === 1 ? "alert" : "alerts"}`
            : "All systems connected";

    return (
        <Stack spacing={1.25}>
            {/* Compact Status Line */}
            <Stack
                direction="row"
                spacing={1}
                sx={{
                    alignItems: "center",
                    justifyContent: "space-between",
                    px: 0.5,
                    minHeight: 24,
                }}
            >
                <Stack direction="row" spacing={0.85} sx={{ alignItems: "center", minWidth: 0 }}>
                    <Box
                        sx={{
                            width: 7,
                            height: 7,
                            borderRadius: "50%",
                            bgcolor: openAlerts > 0 ? "#ef4444" : "#22c55e",
                            flexShrink: 0,
                        }}
                    />
                    <Typography
                        variant="subtitle1"
                        component="h1"
                        noWrap
                        sx={{ fontSize: "0.86rem", fontWeight: 600 }}
                    >
                        {headline}
                    </Typography>
                </Stack>
                <Typography
                    variant="caption"
                    color="text.secondary"
                    noWrap
                    sx={{ fontSize: "0.68rem", fontVariantNumeric: "tabular-nums", flexShrink: 0 }}
                >
                    {snapshot.activeAutomationPreset !== null
                        ? `r${snapshot.activeAutomationPreset.revision} · `
                        : ""}
                    {updatedLabel}
                </Typography>
            </Stack>

            {/* Unified 2x2 KPI Summary Card (Stormbird-style high density) */}
            <Paper
                variant="outlined"
                sx={{
                    borderRadius: "12px",
                    overflow: "hidden",
                    bgcolor: "background.paper",
                }}
            >
                <Box
                    sx={{
                        display: "grid",
                        gridTemplateColumns: {
                            xs: "repeat(2, minmax(0, 1fr))",
                            md: "repeat(4, minmax(0, 1fr))",
                        },
                    }}
                >
                    <KpiCell
                        label="Pipelines"
                        value={String(pipelines.length)}
                        detail={`${pipelines.reduce((sum, pipeline) => sum + pipeline.activeCatalogs, 0)} active catalogs`}
                        dotColor="#22c55e"
                        onClick={onOpenPipelines}
                        sx={{
                            borderRight: "1px solid",
                            borderBottom: { xs: "1px solid", md: "none" },
                            borderColor: "divider",
                        }}
                    />
                    <KpiCell
                        label="Machines"
                        value={`${readyMachines}/${currentMachines.length}`}
                        detail="Ready current fleet"
                        dotColor={
                            currentMachines.length > 0 && readyMachines === currentMachines.length
                                ? "#22c55e"
                                : "#f59e0b"
                        }
                        onClick={onOpenMachines}
                        sx={{
                            borderRight: { xs: "none", md: "1px solid" },
                            borderBottom: { xs: "1px solid", md: "none" },
                            borderColor: "divider",
                        }}
                    />
                    <KpiCell
                        label="Tasks"
                        value={compactNumber(totalTasks)}
                        detail={
                            activeTasks > 0
                                ? `${compactNumber(activeTasks)} active`
                                : attentionTasks > 0
                                  ? `${compactNumber(attentionTasks)} need review`
                                  : "Queue idle"
                        }
                        dotColor={attentionTasks > 0 ? "#f59e0b" : "#58c9e8"}
                        onClick={onOpenActivity}
                        sx={{
                            borderRight: "1px solid",
                            borderColor: "divider",
                        }}
                    />
                    <KpiCell
                        label="Alerts"
                        value={String(openAlerts)}
                        detail={openAlerts === 0 ? "No open alerts" : "Open conditions"}
                        dotColor={openAlerts > 0 ? "#ef4444" : "#22c55e"}
                        onClick={onOpenAlerts}
                    />
                </Box>
            </Paper>

            {/* Compact Open Alerts Strip (soft tint, zero neon red border spam) */}
            {openAlerts > 0 && (
                <Paper
                    variant="outlined"
                    sx={{
                        borderRadius: "12px",
                        overflow: "hidden",
                        borderColor: "rgba(239, 68, 68, 0.24)",
                        bgcolor: (theme) =>
                            theme.palette.mode === "dark"
                                ? "rgba(239, 68, 68, 0.06)"
                                : "rgba(220, 38, 38, 0.035)",
                    }}
                >
                    <Stack
                        direction="row"
                        sx={{
                            alignItems: "center",
                            justifyContent: "space-between",
                            px: 1.5,
                            py: 0.9,
                            borderBottom: "1px solid",
                            borderColor: "rgba(239, 68, 68, 0.14)",
                        }}
                    >
                        <Typography
                            variant="caption"
                            sx={{
                                fontSize: "0.7rem",
                                fontWeight: 600,
                                color: (theme) =>
                                    theme.palette.mode === "dark" ? "#fca5a5" : "#b91c1c",
                            }}
                        >
                            Needs attention
                        </Typography>
                        <ButtonBase
                            onClick={onOpenAlerts}
                            sx={{
                                display: "inline-flex",
                                alignItems: "center",
                                gap: 0.25,
                                px: 0.5,
                                py: 0.25,
                                borderRadius: "6px",
                                color: (theme) =>
                                    theme.palette.mode === "dark" ? "#fca5a5" : "#b91c1c",
                            }}
                        >
                            <Typography sx={{ fontSize: "0.72rem", fontWeight: 600 }}>
                                Manage
                            </Typography>
                            <ChevronRightRoundedIcon sx={{ fontSize: 15 }} />
                        </ButtonBase>
                    </Stack>
                    {openAlertsList.slice(0, 3).map((alert, index) => (
                        <ButtonBase
                            key={alert.alertId}
                            onClick={onOpenAlerts}
                            sx={{
                                width: "100%",
                                px: 1.5,
                                py: 1,
                                textAlign: "left",
                                display: "flex",
                                alignItems: "center",
                                justifyContent: "space-between",
                                gap: 1,
                                borderTop: index === 0 ? "none" : "1px solid",
                                borderColor: "rgba(239, 68, 68, 0.12)",
                            }}
                        >
                            <Box sx={{ minWidth: 0 }}>
                                <Typography variant="body2" sx={{ fontWeight: 600 }} noWrap>
                                    {alert.kind.replaceAll("_", " ")}
                                </Typography>
                                <Typography
                                    variant="caption"
                                    color="text.secondary"
                                    sx={{ display: "block", fontSize: "0.69rem" }}
                                    noWrap
                                >
                                    {alert.resourceId} · {alert.resourceKind}
                                </Typography>
                            </Box>
                            <Chip
                                label={alert.severity}
                                size="small"
                                color={alert.severity === "critical" ? "error" : "warning"}
                            />
                        </ButtonBase>
                    ))}
                </Paper>
            )}

            {/* Pipelines at a glance — compact hairline-divided rows */}
            <Paper
                variant="outlined"
                sx={{ borderRadius: "12px", overflow: "hidden", bgcolor: "background.paper" }}
            >
                <Stack
                    direction="row"
                    sx={{
                        alignItems: "center",
                        justifyContent: "space-between",
                        px: 1.5,
                        py: 1,
                        borderBottom: "1px solid",
                        borderColor: "divider",
                    }}
                >
                    <Typography variant="subtitle2" component="h2" sx={{ fontSize: "0.78rem" }}>
                        Pipeline at a glance
                    </Typography>
                    <ButtonBase
                        onClick={onOpenPipelines}
                        sx={{
                            display: "inline-flex",
                            alignItems: "center",
                            gap: 0.2,
                            px: 0.5,
                            py: 0.25,
                            borderRadius: "6px",
                            color: "primary.main",
                        }}
                    >
                        <Typography sx={{ fontSize: "0.72rem", fontWeight: 600 }}>All</Typography>
                        <ChevronRightRoundedIcon sx={{ fontSize: 15 }} />
                    </ButtonBase>
                </Stack>
                {pipelines.map((item, idx) => (
                    <Box key={item.id}>
                        {idx > 0 && <Divider />}
                        <ButtonBase
                            onClick={onOpenPipelines}
                            sx={{
                                width: "100%",
                                px: 1.5,
                                py: 1.15,
                                textAlign: "left",
                                display: "flex",
                                alignItems: "center",
                                justifyContent: "space-between",
                                gap: 1,
                                "&:active": { bgcolor: "action.hover" },
                            }}
                        >
                            <Box sx={{ minWidth: 0 }}>
                                <Stack direction="row" spacing={0.75} sx={{ alignItems: "center" }}>
                                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                        {item.label}
                                    </Typography>
                                    <Chip
                                        label={`${item.activeCatalogs} active`}
                                        size="small"
                                        color={item.activeCatalogs > 0 ? "success" : "default"}
                                    />
                                </Stack>
                                <Typography
                                    variant="caption"
                                    color="text.secondary"
                                    sx={{ display: "block", mt: 0.2, fontSize: "0.69rem" }}
                                    noWrap
                                >
                                    {item.id}
                                </Typography>
                            </Box>
                            <ChevronRightRoundedIcon
                                sx={{ fontSize: 17, color: "text.secondary" }}
                            />
                        </ButtonBase>
                    </Box>
                ))}
            </Paper>

            {/* Infrastructure Quick Links — unified compact card */}
            <Paper
                variant="outlined"
                sx={{ borderRadius: "12px", overflow: "hidden", bgcolor: "background.paper" }}
            >
                <ButtonBase
                    onClick={onOpenStorage}
                    sx={{
                        width: "100%",
                        px: 1.5,
                        py: 1.15,
                        textAlign: "left",
                        display: "flex",
                        alignItems: "center",
                        gap: 1.25,
                        "&:active": { bgcolor: "action.hover" },
                    }}
                >
                    <StorageOutlinedIcon
                        sx={{ fontSize: 18, color: "primary.main", flexShrink: 0 }}
                    />
                    <Box sx={{ minWidth: 0, flex: 1 }}>
                        <Typography variant="body2" sx={{ fontWeight: 600 }}>
                            Staging & Backups
                        </Typography>
                        <Typography
                            variant="caption"
                            color="text.secondary"
                            sx={{ display: "block", fontSize: "0.69rem" }}
                        >
                            {snapshot.storagePools.length} R2 pools · {snapshot.dataCatalogs.length}{" "}
                            catalogs
                        </Typography>
                    </Box>
                    <ChevronRightRoundedIcon sx={{ fontSize: 17, color: "text.secondary" }} />
                </ButtonBase>
                <Divider />
                <ButtonBase
                    onClick={onOpenTelemetry}
                    sx={{
                        width: "100%",
                        px: 1.5,
                        py: 1.15,
                        textAlign: "left",
                        display: "flex",
                        alignItems: "center",
                        gap: 1.25,
                        "&:active": { bgcolor: "action.hover" },
                    }}
                >
                    <SensorsOutlinedIcon
                        sx={{ fontSize: 18, color: "primary.main", flexShrink: 0 }}
                    />
                    <Box sx={{ minWidth: 0, flex: 1 }}>
                        <Typography variant="body2" sx={{ fontWeight: 600 }}>
                            Telemetry Delivery
                        </Typography>
                        <Typography
                            variant="caption"
                            color="text.secondary"
                            sx={{ display: "block", fontSize: "0.69rem" }}
                        >
                            {snapshot.telemetryDeliveries.length} streams · {pendingTelemetry}{" "}
                            pending
                        </Typography>
                    </Box>
                    <ChevronRightRoundedIcon sx={{ fontSize: 17, color: "text.secondary" }} />
                </ButtonBase>
            </Paper>
        </Stack>
    );
}
