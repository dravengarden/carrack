import AccountTreeOutlinedIcon from "@mui/icons-material/AccountTreeOutlined";
import CloseRoundedIcon from "@mui/icons-material/CloseRounded";
import CloudOffOutlinedIcon from "@mui/icons-material/CloudOffOutlined";
import DatasetOutlinedIcon from "@mui/icons-material/DatasetOutlined";
import DnsOutlinedIcon from "@mui/icons-material/DnsOutlined";
import LogoutRoundedIcon from "@mui/icons-material/LogoutRounded";
import MoreHorizRoundedIcon from "@mui/icons-material/MoreHorizRounded";
import PersonOutlineRoundedIcon from "@mui/icons-material/PersonOutlineRounded";
import RefreshRoundedIcon from "@mui/icons-material/RefreshRounded";
import SpaceDashboardRoundedIcon from "@mui/icons-material/SpaceDashboardRounded";
import SyncRoundedIcon from "@mui/icons-material/SyncRounded";
import {
    Alert,
    AppBar,
    Avatar,
    Badge,
    Box,
    Button,
    ButtonBase,
    Container,
    Divider,
    Drawer,
    IconButton,
    List,
    ListItemButton,
    ListItemIcon,
    ListItemText,
    Paper,
    Skeleton,
    Stack,
    Toolbar,
    Tooltip,
    Typography,
} from "@mui/material";
import { useState, type ReactNode } from "react";
import { CarrackMark } from "../brand/CarrackLogo";
import { AllowancePools } from "./AllowancePools";
import { AppearanceSettings } from "./AppearanceSettings";
import { BackupFiles } from "./BackupFiles";
import { CredentialHealth } from "./CredentialHealth";
import { DataCatalogs } from "./DataCatalogs";
import { DataPipelines } from "./DataPipelines";
import { ExecutorFleet } from "./ExecutorFleet";
import { ExecutorIdentities } from "./ExecutorIdentities";
import { ExecutorPools } from "./ExecutorPools";
import { LifecycleOperations } from "./LifecycleOperations";
import { OperatorIntents } from "./OperatorIntents";
import { OverviewPanel } from "./OverviewPanel";
import { ProviderOperations } from "./ProviderOperations";
import { RetentionEvidence } from "./RetentionEvidence";
import { StoragePools } from "./StoragePools";
import { TaskQueue } from "./TaskQueue";
import { TelemetryDeliveries } from "./TelemetryDeliveries";
import {
    acknowledgeBrowserAlert,
    type BrowserStreamConnectionState,
    updateBrowserHealthPolicy,
    updateBrowserPolicy,
    useBrowserSnapshot,
} from "./browserSnapshot";
import { SubViewTabs } from "./mobileUi";
import { isCurrentMachine } from "./pipelineProjection";

interface ControlPlaneShellProps {
    readonly browserSessionAuthenticated: boolean;
    readonly onExit: () => Promise<void>;
    readonly onAuthenticationLost: () => void;
    readonly exiting: boolean;
    readonly exitError: string | undefined;
}

type ViewId = "overview" | "pipelines" | "data" | "fleet" | "more";
type DataTabId = "backups" | "catalogs" | "storage" | "allowances";
type FleetTabId = "machines" | "pools" | "identity";
type MoreTabId = "alerts" | "activity" | "telemetry" | "settings";

const navigation: readonly {
    readonly id: ViewId;
    readonly label: string;
    readonly icon: ReactNode;
}[] = [
    { id: "overview", label: "Overview", icon: <SpaceDashboardRoundedIcon /> },
    { id: "pipelines", label: "Pipelines", icon: <AccountTreeOutlinedIcon /> },
    { id: "data", label: "Data", icon: <DatasetOutlinedIcon /> },
    { id: "fleet", label: "Machines", icon: <DnsOutlinedIcon /> },
    { id: "more", label: "More", icon: <MoreHorizRoundedIcon /> },
];

const emptyTaskCounts = {
    pending: 0,
    leased: 0,
    running: 0,
    output_uploaded: 0,
    verified: 0,
    committed: 0,
    retry_wait: 0,
    failed: 0,
    cancelled: 0,
    blocked: 0,
    quarantined: 0,
} as const;

function ageLabel(timestampMs: number | undefined): string {
    if (timestampMs === undefined) return "Connecting…";
    const seconds = Math.max(0, Math.floor((Date.now() - timestampMs) / 1000));
    if (seconds < 10) return "Updated just now";
    if (seconds < 60) return `Updated ${seconds}s ago`;
    if (seconds < 3600) return `Updated ${Math.floor(seconds / 60)}m ago`;
    return `Updated ${Math.floor(seconds / 3600)}h ago`;
}

function SectionStack({ children }: { readonly children: ReactNode }) {
    return (
        <Box
            data-testid="section-stack"
            sx={{
                width: "100%",
                minWidth: 0,
                maxWidth: "100%",
                display: "grid",
                gridTemplateColumns: "minmax(0, 1fr)",
                gap: 1.25,
                "& > *": { minWidth: 0, maxWidth: "100%", mt: "0 !important" },
                "& .MuiPaper-root": { borderColor: "divider" },
            }}
        >
            {children}
        </Box>
    );
}

function SnapshotLoading({
    connectionState,
    refreshError,
    refreshing,
    onRetry,
}: {
    readonly connectionState: BrowserStreamConnectionState;
    readonly refreshError: string | undefined;
    readonly refreshing: boolean;
    readonly onRetry: () => void;
}) {
    const showRecovery =
        connectionState === "offline" ||
        (refreshError !== undefined && refreshError !== "State stream disconnected");
    return (
        <Stack spacing={2}>
            <Paper
                role="status"
                aria-label="Loading live control-plane state"
                variant="outlined"
                sx={{ p: { xs: 2, sm: 2.75 }, borderRadius: "12px", bgcolor: "background.paper" }}
            >
                <Stack direction="row" spacing={1.25} sx={{ alignItems: "center" }}>
                    <Box
                        sx={{
                            width: 10,
                            height: 10,
                            borderRadius: "50%",
                            bgcolor: connectionState === "offline" ? "error.main" : "warning.main",
                            flexShrink: 0,
                        }}
                    />
                    <Typography variant="overline" color="text.secondary">
                        {connectionState === "offline" ? "OFFLINE" : "LIVE STATE"}
                    </Typography>
                </Stack>
                <Typography variant="h5" sx={{ mt: 0.75 }}>
                    {connectionState === "offline"
                        ? "Network connection offline"
                        : "Connecting to the control plane"}
                </Typography>
                <Typography variant="body2" color="text.secondary" sx={{ mt: 0.65, maxWidth: 520 }}>
                    {showRecovery && refreshError !== undefined
                        ? refreshError
                        : "Syncing live pipeline, machine, and alert state from Carrack."}
                </Typography>
                {showRecovery && (
                    <Button
                        variant="outlined"
                        size="small"
                        startIcon={<RefreshRoundedIcon />}
                        onClick={onRetry}
                        disabled={refreshing}
                        sx={{ mt: 1.75 }}
                    >
                        {refreshing ? "Retrying…" : "Retry now"}
                    </Button>
                )}
            </Paper>
            <Box
                aria-hidden="true"
                sx={{
                    display: "grid",
                    gridTemplateColumns: { xs: "repeat(2, minmax(0, 1fr))", md: "repeat(4, 1fr)" },
                    gap: 1.5,
                }}
            >
                {[0, 1, 2, 3].map((item) => (
                    <Skeleton
                        key={item}
                        variant="rounded"
                        height={82}
                        sx={{ borderRadius: "12px" }}
                    />
                ))}
            </Box>
        </Stack>
    );
}

export function ControlPlaneShell({
    browserSessionAuthenticated,
    onExit,
    onAuthenticationLost,
    exiting,
    exitError,
}: ControlPlaneShellProps) {
    const [view, setView] = useState<ViewId>("overview");
    const [dataTab, setDataTab] = useState<DataTabId>("backups");
    const [fleetTab, setFleetTab] = useState<FleetTabId>("machines");
    const [moreTab, setMoreTab] = useState<MoreTabId>("alerts");
    const [accountSheetOpen, setAccountSheetOpen] = useState(false);

    const { snapshot, refresh, refreshing, lastSuccessAtMs, refreshError, connectionState } =
        useBrowserSnapshot(onAuthenticationLost);
    const authenticated = snapshot?.authenticated ?? browserSessionAuthenticated;
    const observedAtMs = snapshot?.observedAtMs ?? 0;
    const taskCounts = snapshot?.taskStateCounts ?? emptyTaskCounts;

    const currentMachines = (snapshot?.executors ?? []).filter(isCurrentMachine);
    const activeTasks = taskCounts.pending + taskCounts.leased + taskCounts.running;
    const openAlerts = (snapshot?.alerts ?? []).filter((alert) => alert.state === "open").length;
    const pendingTelemetry = (snapshot?.telemetryDeliveries ?? []).reduce(
        (sum, item) => sum + item.pendingBatches,
        0,
    );

    const resolvedActor = snapshot?.actor?.email ?? snapshot?.actor?.subject;
    const actorLabel = resolvedActor ?? "Operator";
    const actorInitial =
        resolvedActor !== undefined ? resolvedActor.slice(0, 1).toUpperCase() : null;
    const currentLabel = navigation.find((item) => item.id === view)?.label ?? "Overview";

    const streamStatus = {
        live: { label: "Live state stream connected", short: "Live", dot: "#22c55e" },
        connecting: { label: "Connecting state stream", short: "Syncing", dot: "#f59e0b" },
        reconnecting: { label: "Reconnecting state stream", short: "Retry", dot: "#f59e0b" },
        offline: { label: "State stream offline", short: "Offline", dot: "#ef4444" },
    }[connectionState];

    const scrollToTop = () => {
        if (typeof window !== "undefined") {
            window.scrollTo?.({ top: 0, left: 0 });
        }
        document.documentElement.scrollTop = 0;
        document.documentElement.scrollLeft = 0;
        document.body.scrollTop = 0;
        document.body.scrollLeft = 0;
    };

    const selectView = (next: ViewId): void => {
        setView(next);
        scrollToTop();
    };

    const openMoreSubTab = (tab: MoreTabId): void => {
        setMoreTab(tab);
        selectView("more");
    };

    const openDataSubTab = (tab: DataTabId): void => {
        setDataTab(tab);
        selectView("data");
    };

    const openFleetSubTab = (tab: FleetTabId): void => {
        setFleetTab(tab);
        selectView("fleet");
    };

    const acknowledge = async (alertId: string, reason: string) => {
        await acknowledgeBrowserAlert(alertId, reason, onAuthenticationLost);
        refresh();
    };

    const updateHealthPolicy = async (
        policy: {
            observationWarningMs: number;
            observationCriticalMs: number;
            spoolWarningPercent: number;
            spoolCriticalPercent: number;
            receiptWarningAgeMs: number;
            receiptCriticalAgeMs: number;
            revision: number;
        },
        reason: string,
    ) => {
        await updateBrowserHealthPolicy(policy, reason, onAuthenticationLost);
        refresh();
    };

    const updatePolicy = async (
        policy: { warningBeforeMs: number; criticalBeforeMs: number; revision: number },
        reason: string,
    ) => {
        await updateBrowserPolicy(policy, reason, onAuthenticationLost);
        refresh();
    };

    const content = (() => {
        if (snapshot === undefined) {
            return (
                <SnapshotLoading
                    connectionState={connectionState}
                    refreshError={refreshError}
                    refreshing={refreshing}
                    onRetry={refresh}
                />
            );
        }

        if (view === "pipelines") {
            return (
                <DataPipelines
                    snapshot={snapshot}
                    observedAtMs={observedAtMs}
                    authenticated={authenticated}
                    snapshotUnavailable={false}
                />
            );
        }

        if (view === "data") {
            return (
                <SectionStack>
                    <SubViewTabs
                        ariaLabel="Data views"
                        value={dataTab}
                        onChange={(next) => {
                            setDataTab(next);
                            scrollToTop();
                        }}
                        options={[
                            { id: "backups", label: "Backups" },
                            {
                                id: "catalogs",
                                label: "Catalogs",
                                badge: snapshot.dataCatalogs.length,
                            },
                            {
                                id: "storage",
                                label: "Storage",
                                badge: snapshot.storagePools.length,
                            },
                            {
                                id: "allowances",
                                label: "Budget",
                                badge: snapshot.allowancePools.length,
                            },
                        ]}
                    />
                    {dataTab === "backups" && (
                        <BackupFiles
                            authenticated={authenticated}
                            onAuthenticationLost={onAuthenticationLost}
                        />
                    )}
                    {dataTab === "catalogs" && (
                        <DataCatalogs
                            catalogs={snapshot.dataCatalogs}
                            authenticated={authenticated}
                        />
                    )}
                    {dataTab === "storage" && (
                        <>
                            <StoragePools
                                pools={snapshot.storagePools}
                                authenticated={authenticated}
                            />
                            <RetentionEvidence
                                evidence={snapshot.retentionEvidence}
                                authenticated={authenticated}
                            />
                        </>
                    )}
                    {dataTab === "allowances" && (
                        <AllowancePools
                            pools={snapshot.allowancePools}
                            authenticated={authenticated}
                        />
                    )}
                </SectionStack>
            );
        }

        if (view === "fleet") {
            return (
                <SectionStack>
                    <SubViewTabs
                        ariaLabel="Machine views"
                        value={fleetTab}
                        onChange={(next) => {
                            setFleetTab(next);
                            scrollToTop();
                        }}
                        options={[
                            { id: "machines", label: "Machines", badge: currentMachines.length },
                            { id: "pools", label: "Pools", badge: snapshot.executorPools.length },
                            {
                                id: "identity",
                                label: "Identity",
                                badge: snapshot.credentialHealth.length,
                            },
                        ]}
                    />
                    {fleetTab === "machines" && (
                        <ExecutorFleet
                            executors={snapshot.executors}
                            tasks={snapshot.tasks}
                            observedAtMs={observedAtMs}
                            authenticated={authenticated}
                        />
                    )}
                    {fleetTab === "pools" && (
                        <ExecutorPools
                            pools={snapshot.executorPools}
                            authenticated={authenticated}
                        />
                    )}
                    {fleetTab === "identity" && (
                        <>
                            <CredentialHealth
                                health={snapshot.credentialHealth}
                                observedAtMs={observedAtMs}
                                authenticated={authenticated}
                            />
                            <ExecutorIdentities
                                identities={snapshot.executorIdentities}
                                observedAtMs={observedAtMs}
                                authenticated={authenticated}
                            />
                        </>
                    )}
                </SectionStack>
            );
        }

        if (view === "more") {
            return (
                <SectionStack>
                    <SubViewTabs
                        ariaLabel="Operations and settings"
                        value={moreTab}
                        onChange={(next) => {
                            setMoreTab(next);
                            scrollToTop();
                        }}
                        options={[
                            {
                                id: "alerts",
                                label: "Alerts",
                                badge: openAlerts,
                                badgeTone: openAlerts > 0 ? "error" : "default",
                            },
                            { id: "activity", label: "Activity", badge: activeTasks },
                            {
                                id: "telemetry",
                                label: "Telemetry",
                                badge: pendingTelemetry > 0 ? pendingTelemetry : undefined,
                            },
                            { id: "settings", label: "Settings" },
                        ]}
                    />
                    {moreTab === "alerts" && (
                        <LifecycleOperations
                            snapshot={snapshot}
                            snapshotUnavailable={false}
                            onAcknowledge={acknowledge}
                            onUpdatePolicy={updatePolicy}
                            onUpdateHealthPolicy={updateHealthPolicy}
                        />
                    )}
                    {moreTab === "activity" && (
                        <>
                            <TaskQueue
                                tasks={snapshot.tasks}
                                stateCounts={taskCounts}
                                observedAtMs={observedAtMs}
                                authenticated={authenticated}
                            />
                            <ProviderOperations
                                operations={snapshot.providerOperations}
                                observedAtMs={observedAtMs}
                                authenticated={authenticated}
                            />
                            <OperatorIntents
                                intents={snapshot.operatorIntents}
                                activePreset={snapshot.activeAutomationPreset}
                                scheduleCursors={snapshot.scheduleCursors}
                                automationRuns={snapshot.automationRuns}
                                authenticated={authenticated}
                            />
                        </>
                    )}
                    {moreTab === "telemetry" && (
                        <TelemetryDeliveries
                            deliveries={snapshot.telemetryDeliveries}
                            observedAtMs={observedAtMs}
                            authenticated={authenticated}
                        />
                    )}
                    {moreTab === "settings" && (
                        <>
                            <AppearanceSettings />
                            <Paper
                                variant="outlined"
                                sx={{ p: { xs: 1.5, sm: 2 }, borderRadius: "12px" }}
                            >
                                <Stack
                                    direction="row"
                                    spacing={1.25}
                                    sx={{
                                        alignItems: "center",
                                        justifyContent: "space-between",
                                        flexWrap: "wrap",
                                        gap: 1.25,
                                    }}
                                >
                                    <Stack
                                        direction="row"
                                        spacing={1.25}
                                        sx={{ alignItems: "center", minWidth: 0 }}
                                    >
                                        <Avatar
                                            sx={{
                                                width: 34,
                                                height: 34,
                                                bgcolor: "primary.main",
                                                color: "primary.contrastText",
                                                fontSize: "0.85rem",
                                                fontWeight: 600,
                                            }}
                                        >
                                            {actorInitial ?? <PersonOutlineRoundedIcon />}
                                        </Avatar>
                                        <Box sx={{ minWidth: 0 }}>
                                            <Typography
                                                variant="body1"
                                                noWrap
                                                sx={{ fontWeight: 600 }}
                                            >
                                                {actorLabel}
                                            </Typography>
                                            <Typography variant="caption" color="text.secondary">
                                                {snapshot.canMutate
                                                    ? "Operator session"
                                                    : "Read-only session"}
                                            </Typography>
                                        </Box>
                                    </Stack>
                                    <Button
                                        size="small"
                                        variant="outlined"
                                        color="inherit"
                                        startIcon={<LogoutRoundedIcon />}
                                        onClick={() => void onExit()}
                                        disabled={exiting}
                                    >
                                        {exiting ? "Signing out…" : "Sign out"}
                                    </Button>
                                </Stack>
                            </Paper>
                        </>
                    )}
                </SectionStack>
            );
        }

        return (
            <OverviewPanel
                snapshot={snapshot}
                taskCounts={taskCounts}
                updatedLabel={ageLabel(lastSuccessAtMs)}
                onOpenPipelines={() => selectView("pipelines")}
                onOpenMachines={() => openFleetSubTab("machines")}
                onOpenActivity={() => openMoreSubTab("activity")}
                onOpenAlerts={() => openMoreSubTab("alerts")}
                onOpenStorage={() => openDataSubTab("storage")}
                onOpenTelemetry={() => openMoreSubTab("telemetry")}
            />
        );
    })();

    return (
        <Box
            data-testid="control-plane-shell"
            sx={{
                minHeight: "100vh",
                "@supports (height: 100dvh)": {
                    minHeight: "var(--carrack-min-height, 100dvh)",
                },
                width: "100%",
                maxWidth: "100vw",
                overflowX: "clip",
                bgcolor: "background.default",
                display: "flex",
            }}
        >
            <Box
                component="nav"
                aria-label="Primary"
                sx={{
                    display: { xs: "none", md: "flex" },
                    position: "fixed",
                    inset: "0 auto 0 0",
                    width: 244,
                    p: 2,
                    flexDirection: "column",
                    bgcolor: "background.paper",
                    borderRight: "1px solid",
                    borderColor: "divider",
                    zIndex: 1200,
                }}
            >
                <Stack direction="row" spacing={1.25} sx={{ alignItems: "center", px: 1, py: 1 }}>
                    <CarrackMark width={34} height={34} title="Carrack" />
                    <Box>
                        <Typography
                            sx={{
                                fontWeight: 600,
                                letterSpacing: "0.08em",
                                fontSize: "0.95rem",
                                lineHeight: 1.1,
                            }}
                        >
                            CARRACK
                        </Typography>
                        <Typography variant="caption" color="text.secondary">
                            Control plane
                        </Typography>
                    </Box>
                </Stack>
                <List sx={{ mt: 2 }}>
                    {navigation.map((item) => (
                        <ListItemButton
                            key={item.id}
                            selected={view === item.id}
                            onClick={() => selectView(item.id)}
                            sx={{
                                mb: 0.5,
                                borderRadius: "8px",
                                minHeight: 40,
                                "&.Mui-selected": {
                                    bgcolor: (theme) =>
                                        theme.palette.mode === "dark"
                                            ? "rgba(88, 201, 232, 0.14)"
                                            : "rgba(8, 127, 166, 0.1)",
                                    color: "primary.main",
                                },
                            }}
                        >
                            <ListItemIcon
                                sx={{ minWidth: 34, color: "inherit", "& svg": { fontSize: 19 } }}
                            >
                                {item.id === "more" && openAlerts > 0 ? (
                                    <Badge badgeContent={openAlerts} color="error">
                                        {item.icon}
                                    </Badge>
                                ) : (
                                    item.icon
                                )}
                            </ListItemIcon>
                            <ListItemText
                                primary={item.label}
                                slotProps={{
                                    primary: {
                                        sx: {
                                            fontSize: "0.8125rem",
                                            fontWeight: view === item.id ? 600 : 500,
                                        },
                                    },
                                }}
                            />
                        </ListItemButton>
                    ))}
                </List>
                <Box sx={{ mt: "auto", pt: 2, borderTop: "1px solid", borderColor: "divider" }}>
                    <Stack
                        direction="row"
                        spacing={1.25}
                        sx={{ alignItems: "center", mb: 1.5, px: 0.5 }}
                    >
                        <Avatar
                            sx={{
                                width: 34,
                                height: 34,
                                bgcolor: "primary.main",
                                color: "primary.contrastText",
                                fontWeight: 600,
                                fontSize: "0.9rem",
                            }}
                        >
                            {actorInitial ?? <PersonOutlineRoundedIcon fontSize="small" />}
                        </Avatar>
                        <Box sx={{ minWidth: 0 }}>
                            <Typography variant="body2" noWrap sx={{ fontWeight: 600 }}>
                                {actorLabel}
                            </Typography>
                            <Typography variant="caption" color="text.secondary">
                                {snapshot?.canMutate === false ? "Viewer" : "Operator"}
                            </Typography>
                        </Box>
                    </Stack>
                    <Button
                        fullWidth
                        color="inherit"
                        variant="outlined"
                        startIcon={<LogoutRoundedIcon />}
                        onClick={() => void onExit()}
                        disabled={exiting}
                    >
                        {exiting ? "Signing out" : "Sign out"}
                    </Button>
                </Box>
            </Box>

            <Box
                component="main"
                sx={{
                    flex: 1,
                    minWidth: 0,
                    maxWidth: "100%",
                    ml: { md: "244px" },
                    pb: {
                        xs: "calc(72px + var(--carrack-bottom-clearance, env(safe-area-inset-bottom, 0px)))",
                        md: 5,
                    },
                }}
            >
                <AppBar
                    position="sticky"
                    color="default"
                    elevation={0}
                    sx={{
                        pt: "var(--carrack-top-clearance, env(safe-area-inset-top, 0px))",
                        bgcolor: "background.paper",
                        backdropFilter: "none",
                        borderBottom: "1px solid",
                        borderColor: "divider",
                    }}
                >
                    <Toolbar
                        sx={{
                            minHeight: { xs: 44, sm: 54 },
                            pl: {
                                xs: "max(16px, env(safe-area-inset-left))",
                                sm: "max(24px, env(safe-area-inset-left))",
                                md: 3,
                            },
                            pr: {
                                xs: "max(12px, env(safe-area-inset-right))",
                                sm: "max(20px, env(safe-area-inset-right))",
                                md: 3,
                            },
                            gap: 1.25,
                        }}
                    >
                        <Box sx={{ display: { xs: "flex", md: "none" }, flexShrink: 0 }}>
                            <CarrackMark width={24} height={24} title="Carrack" />
                        </Box>
                        <Box sx={{ minWidth: 0, flex: 1 }}>
                            <Typography
                                variant="h6"
                                noWrap
                                sx={{ fontWeight: 600, fontSize: { xs: "0.9rem", sm: "0.95rem" } }}
                            >
                                {currentLabel}
                            </Typography>
                            <Typography
                                variant="caption"
                                color="text.secondary"
                                noWrap
                                sx={{ display: { xs: "none", md: "block" } }}
                            >
                                {ageLabel(lastSuccessAtMs)}
                            </Typography>
                        </Box>
                        <Stack
                            direction="row"
                            spacing={0.75}
                            sx={{ alignItems: "center", flexShrink: 0 }}
                        >
                            <Tooltip title={streamStatus.label}>
                                <ButtonBase
                                    aria-label={streamStatus.label}
                                    onClick={refresh}
                                    sx={{
                                        minHeight: 32,
                                        minWidth: 36,
                                        px: 1,
                                        borderRadius: "999px",
                                        border: "1px solid",
                                        borderColor: "divider",
                                        bgcolor: (theme) =>
                                            theme.palette.mode === "dark"
                                                ? "rgba(255, 255, 255, 0.04)"
                                                : "rgba(11, 34, 48, 0.04)",
                                        display: "inline-flex",
                                        alignItems: "center",
                                        gap: 0.75,
                                    }}
                                >
                                    {connectionState === "offline" ? (
                                        <CloudOffOutlinedIcon
                                            sx={{ fontSize: 16, color: "error.main" }}
                                        />
                                    ) : connectionState === "live" ? (
                                        <Box
                                            sx={{
                                                width: 6,
                                                height: 6,
                                                borderRadius: "50%",
                                                bgcolor: streamStatus.dot,
                                            }}
                                        />
                                    ) : (
                                        <SyncRoundedIcon
                                            sx={{
                                                fontSize: 16,
                                                color: "warning.main",
                                                animation: "carrack-spin 1.4s linear infinite",
                                                "@keyframes carrack-spin": {
                                                    "0%": { transform: "rotate(0deg)" },
                                                    "100%": { transform: "rotate(360deg)" },
                                                },
                                            }}
                                        />
                                    )}
                                    <Typography
                                        variant="caption"
                                        sx={{ fontWeight: 600, color: "text.primary" }}
                                    >
                                        {streamStatus.short}
                                    </Typography>
                                </ButtonBase>
                            </Tooltip>
                            <IconButton
                                aria-label="Account and display settings"
                                onClick={() => setAccountSheetOpen(true)}
                                sx={{
                                    display: { xs: "inline-flex", md: "none" },
                                    width: 40,
                                    height: 40,
                                    p: 0,
                                }}
                            >
                                <Avatar
                                    sx={{
                                        width: 28,
                                        height: 28,
                                        bgcolor:
                                            actorInitial !== null
                                                ? "primary.main"
                                                : "action.selected",
                                        color:
                                            actorInitial !== null
                                                ? "primary.contrastText"
                                                : "text.secondary",
                                        fontSize: "0.75rem",
                                        fontWeight: 600,
                                    }}
                                >
                                    {actorInitial ?? <PersonOutlineRoundedIcon fontSize="small" />}
                                </Avatar>
                            </IconButton>
                        </Stack>
                    </Toolbar>
                </AppBar>

                <Container
                    maxWidth="xl"
                    sx={{
                        pl: {
                            xs: "max(12px, env(safe-area-inset-left))",
                            sm: "max(22px, env(safe-area-inset-left))",
                            lg: 4,
                        },
                        pr: {
                            xs: "max(12px, env(safe-area-inset-right))",
                            sm: "max(22px, env(safe-area-inset-right))",
                            lg: 4,
                        },
                        pt: { xs: 1.25, sm: 2 },
                        pb: { xs: 2, md: 4 },
                    }}
                >
                    {exitError !== undefined && (
                        <Alert severity="error" sx={{ mb: 2 }}>
                            {exitError}
                        </Alert>
                    )}
                    {content}
                </Container>

                <Drawer
                    anchor="bottom"
                    open={accountSheetOpen}
                    onClose={() => setAccountSheetOpen(false)}
                    slotProps={{
                        paper: {
                            sx: {
                                maxHeight: "75dvh",
                                borderTopLeftRadius: "16px",
                                borderTopRightRadius: "16px",
                                px: 2,
                                pt: 1.25,
                                pb: "max(env(safe-area-inset-bottom), 14px)",
                                bgcolor: "background.paper",
                            },
                        },
                    }}
                >
                    <Box
                        sx={{
                            width: 36,
                            height: 4,
                            borderRadius: "999px",
                            bgcolor: "divider",
                            mx: "auto",
                            mb: 1.5,
                        }}
                    />
                    <Stack
                        direction="row"
                        spacing={1.25}
                        sx={{ alignItems: "center", justifyContent: "space-between", mb: 2 }}
                    >
                        <Stack
                            direction="row"
                            spacing={1.25}
                            sx={{ alignItems: "center", minWidth: 0 }}
                        >
                            <Avatar
                                sx={{
                                    width: 40,
                                    height: 40,
                                    bgcolor: "primary.main",
                                    color: "primary.contrastText",
                                    fontWeight: 600,
                                }}
                            >
                                {actorInitial ?? <PersonOutlineRoundedIcon />}
                            </Avatar>
                            <Box sx={{ minWidth: 0 }}>
                                <Typography variant="subtitle1" noWrap sx={{ fontWeight: 600 }}>
                                    {actorLabel}
                                </Typography>
                                <Typography variant="caption" color="text.secondary">
                                    {streamStatus.label} · {ageLabel(lastSuccessAtMs)}
                                </Typography>
                            </Box>
                        </Stack>
                        <IconButton
                            aria-label="Close account sheet"
                            onClick={() => setAccountSheetOpen(false)}
                            sx={{ width: 40, height: 40 }}
                        >
                            <CloseRoundedIcon />
                        </IconButton>
                    </Stack>
                    <AppearanceSettings />
                    <Divider sx={{ my: 2 }} />
                    <Stack direction="row" spacing={1}>
                        <Button
                            fullWidth
                            size="small"
                            variant="outlined"
                            startIcon={<RefreshRoundedIcon />}
                            onClick={() => {
                                refresh();
                                setAccountSheetOpen(false);
                            }}
                        >
                            Refresh state
                        </Button>
                        <Button
                            fullWidth
                            size="small"
                            variant="outlined"
                            color="error"
                            startIcon={<LogoutRoundedIcon />}
                            onClick={() => {
                                setAccountSheetOpen(false);
                                void onExit();
                            }}
                            disabled={exiting}
                        >
                            {exiting ? "Signing out…" : "Sign out"}
                        </Button>
                    </Stack>
                </Drawer>
            </Box>

            <Paper
                component="nav"
                aria-label="Primary mobile"
                square
                elevation={0}
                sx={{
                    display: { xs: "block", md: "none" },
                    position: "fixed",
                    zIndex: 1300,
                    top: "auto",
                    right: 0,
                    bottom: 0,
                    left: 0,
                    // Clear the iOS Home Indicator cleanly without floating above
                    // the physical bottom edge: uses real safe-area-inset-bottom
                    // with a 22px standalone touch floor when WebKit reports 0px.
                    pt: "2px",
                    pb: "var(--carrack-bottom-clearance, env(safe-area-inset-bottom, 0px))",
                    pl: "max(8px, env(safe-area-inset-left))",
                    pr: "max(8px, env(safe-area-inset-right))",
                    borderRadius: 0,
                    bgcolor: "background.paper",
                    backdropFilter: "none",
                    borderTop: "1px solid",
                    borderColor: "divider",
                }}
            >
                <Box
                    sx={{
                        height: 56,
                        display: "grid",
                        gridTemplateColumns: "repeat(5, minmax(0, 1fr))",
                        alignItems: "center",
                    }}
                >
                    {navigation.map((item) => {
                        const selected = view === item.id;
                        return (
                            <ButtonBase
                                key={item.id}
                                aria-label={item.label}
                                aria-current={selected ? "page" : undefined}
                                onClick={() => selectView(item.id)}
                                sx={{
                                    height: "100%",
                                    minWidth: 0,
                                    display: "flex",
                                    flexDirection: "column",
                                    alignItems: "center",
                                    justifyContent: "center",
                                    gap: 0.25,
                                    color: selected ? "primary.main" : "text.secondary",
                                    "&:focus-visible": {
                                        outline: "2px solid",
                                        outlineColor: "primary.main",
                                        outlineOffset: -2,
                                        borderRadius: "8px",
                                    },
                                }}
                            >
                                <Box
                                    sx={{
                                        px: 1.25,
                                        py: 0.25,
                                        borderRadius: "999px",
                                        display: "grid",
                                        placeItems: "center",
                                        bgcolor: selected
                                            ? (theme) =>
                                                  theme.palette.mode === "dark"
                                                      ? "rgba(88, 201, 232, 0.16)"
                                                      : "rgba(8, 127, 166, 0.12)"
                                            : "transparent",
                                        transition: "background-color 140ms ease",
                                        "& svg": { fontSize: 20 },
                                    }}
                                >
                                    {item.id === "more" && openAlerts > 0 ? (
                                        <Badge
                                            badgeContent={openAlerts}
                                            color="error"
                                            max={9}
                                            sx={{
                                                "& .MuiBadge-badge": {
                                                    fontSize: "0.62rem",
                                                    height: 16,
                                                    minWidth: 16,
                                                },
                                            }}
                                        >
                                            {item.icon}
                                        </Badge>
                                    ) : (
                                        item.icon
                                    )}
                                </Box>
                                <Typography
                                    component="span"
                                    noWrap
                                    sx={{
                                        fontSize: "0.65rem",
                                        fontWeight: selected ? 600 : 500,
                                        lineHeight: 1.15,
                                    }}
                                >
                                    {item.label}
                                </Typography>
                            </ButtonBase>
                        );
                    })}
                </Box>
            </Paper>
        </Box>
    );
}
