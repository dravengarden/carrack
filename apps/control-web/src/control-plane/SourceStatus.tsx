import AccountBalanceWalletOutlinedIcon from "@mui/icons-material/AccountBalanceWalletOutlined";
import AccountTreeOutlinedIcon from "@mui/icons-material/AccountTreeOutlined";
import DnsOutlinedIcon from "@mui/icons-material/DnsOutlined";
import TimelineRoundedIcon from "@mui/icons-material/TimelineRounded";
import { Alert, Box, Chip, Divider, LinearProgress, Paper, Stack, Typography } from "@mui/material";
import type {
    SourceAllowanceSummary,
    SourceCatalogSummary,
    SourceExecutorPoolSummary,
    SourceStatusSummary,
    SourceTaskStateSummary,
} from "./LifecycleOperations";

const taskStateOrder: readonly SourceTaskStateSummary["state"][] = [
    "blocked",
    "pending",
    "leased",
    "running",
    "retry_wait",
    "output_uploaded",
    "verified",
    "committed",
    "failed",
    "quarantined",
    "cancelled",
];

function compactNumber(value: number): string {
    return new Intl.NumberFormat(undefined, {
        notation: "compact",
        maximumFractionDigits: 1,
    }).format(value);
}

function byteLabel(value: number | null): string {
    if (value === null) return "unknown";
    if (value < 1024) return `${value} B`;
    const units = ["KiB", "MiB", "GiB", "TiB"];
    let amount = value;
    let unit = "B";
    for (const candidate of units) {
        amount /= 1024;
        unit = candidate;
        if (amount < 1024 || candidate === units.at(-1)) break;
    }
    return `${amount.toFixed(amount >= 100 ? 0 : 1)} ${unit}`;
}

function timestampLabel(value: number | null): string {
    return value === null ? "unknown" : new Date(value).toLocaleString();
}

function ageLabel(value: number | null, nowMs: number): string {
    if (value === null) return "unknown age";
    const seconds = Math.max(0, Math.floor((nowMs - value) / 1000));
    if (seconds < 10) return "just now";
    if (seconds < 60) return `${seconds}s ago`;
    if (seconds < 3600) return `${Math.floor(seconds / 60)}m ago`;
    return `${Math.floor(seconds / 3600)}h ago`;
}

function stateColor(state: string): "default" | "primary" | "success" | "warning" | "error" {
    if (
        ["blocked", "failed", "quarantined", "rejected", "offline", "disabled", "retired"].includes(
            state,
        )
    ) {
        return "error";
    }
    if (
        [
            "pending",
            "leased",
            "running",
            "retry_wait",
            "listing",
            "planned",
            "paused",
            "frozen",
            "retiring",
        ].includes(state)
    ) {
        return "warning";
    }
    if (["verified", "committed", "active", "dispatchable", "healthy", "open"].includes(state)) {
        return "success";
    }
    return "primary";
}

function Metric({
    label,
    value,
    detail,
    tone = "default",
}: {
    readonly label: string;
    readonly value: string;
    readonly detail: string;
    readonly tone?: "default" | "good" | "attention";
}) {
    const accent = tone === "good" ? "#16a36a" : tone === "attention" ? "#d76a18" : "#0782a9";
    return (
        <Paper variant="outlined" sx={{ p: { xs: 1.25, sm: 1.5 } }}>
            <Box sx={{ width: 24, height: 3, borderRadius: "8px", bgcolor: accent, mb: 0.75 }} />
            <Typography
                variant="caption"
                color="text.secondary"
                sx={{ display: "block", fontWeight: 600 }}
            >
                {label}
            </Typography>
            <Typography
                sx={{
                    mt: 0.2,
                    fontSize: { xs: "1.15rem", sm: "1.3rem" },
                    fontWeight: 600,
                    lineHeight: 1.2,
                    fontVariantNumeric: "tabular-nums",
                }}
            >
                {value}
            </Typography>
            <Typography variant="caption" color="text.secondary" sx={{ display: "block" }}>
                {detail}
            </Typography>
        </Paper>
    );
}

function Detail({ label, value }: { readonly label: string; readonly value: string }) {
    return (
        <Box sx={{ minWidth: 0 }}>
            <Typography variant="caption" color="text.secondary" sx={{ display: "block" }}>
                {label}
            </Typography>
            <Typography
                variant="body2"
                sx={{
                    fontWeight: 600,
                    fontVariantNumeric: "tabular-nums",
                    overflowWrap: "anywhere",
                }}
            >
                {value}
            </Typography>
        </Box>
    );
}

function CatalogPanel({ catalog }: { readonly catalog: SourceCatalogSummary }) {
    return (
        <Paper variant="outlined" sx={{ p: { xs: 1.5, sm: 2 } }}>
            <Stack direction="row" spacing={1.25} sx={{ alignItems: "center" }}>
                <AccountTreeOutlinedIcon color="primary" />
                <Box>
                    <Typography
                        variant="overline"
                        sx={{ color: "text.secondary", fontWeight: 600 }}
                    >
                        SOURCE AND CATALOG
                    </Typography>
                    <Typography variant="h5">Source archive</Typography>
                </Box>
                <Chip
                    label={catalog.datasetStatus}
                    color={stateColor(catalog.datasetStatus)}
                    size="small"
                    sx={{ ml: "auto" }}
                />
            </Stack>
            <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
                D1 authoritative catalog chain and the latest discovery/delta evidence.
            </Typography>
            <Divider sx={{ my: 1.5 }} />
            <Box
                sx={{
                    display: "grid",
                    gridTemplateColumns: { xs: "repeat(2, minmax(0, 1fr))", md: "repeat(4, 1fr)" },
                    gap: 2,
                }}
            >
                <Detail label="Source" value={`${catalog.sourceName} · ${catalog.sourceStatus}`} />
                <Detail label="Dataset region" value={catalog.sourceRegion} />
                <Detail
                    label="Catalog generation"
                    value={
                        catalog.catalogId === null
                            ? "not bootstrapped"
                            : `${catalog.activeGeneration ?? "?"} · seq ${catalog.committedSequence ?? "?"}`
                    }
                />
                <Detail label="Catalog state" value={catalog.catalogState ?? "not created"} />
                <Detail
                    label="Latest version"
                    value={
                        catalog.latestVersionObjectCount === null
                            ? "no committed version"
                            : `${compactNumber(catalog.latestVersionObjectCount)} objects · ${byteLabel(catalog.latestVersionTotalSourceBytes)}`
                    }
                />
                <Detail
                    label="Version changes"
                    value={
                        catalog.latestVersionAddedCount === null
                            ? "unknown"
                            : `+${compactNumber(catalog.latestVersionAddedCount)} / ~${compactNumber(catalog.latestVersionUpdatedCount ?? 0)} / -${compactNumber(catalog.latestVersionDeletedCount ?? 0)}`
                    }
                />
                <Detail
                    label="Discovery"
                    value={`${catalog.latestDiscoveryState ?? "none"} · ${ageLabel(catalog.latestDiscoveryCompletedAtMs ?? catalog.latestDiscoveryStartedAtMs, Date.now())}`}
                />
                <Detail
                    label="Latest delta"
                    value={
                        catalog.latestDeltaState === null
                            ? "none"
                            : `${catalog.latestDeltaState} · ${compactNumber(catalog.latestDeltaMembers ?? 0)} members`
                    }
                />
            </Box>
            <Typography variant="caption" color="text.secondary" sx={{ display: "block", mt: 2 }}>
                Catalog updated {ageLabel(catalog.catalogUpdatedAtMs, Date.now())} · latest version
                observed {timestampLabel(catalog.latestVersionObservedAtMs)}
            </Typography>
        </Paper>
    );
}

function TaskPanel({ states }: { readonly states: readonly SourceTaskStateSummary[] }) {
    const byState = new Map(states.map((state) => [state.state, state]));
    const total = states.reduce((sum, state) => sum + state.taskCount, 0);
    const blocked = byState.get("blocked")?.taskCount ?? 0;
    const inFlight = ["pending", "leased", "running", "retry_wait"].reduce(
        (sum, state) =>
            sum + (byState.get(state as SourceTaskStateSummary["state"])?.taskCount ?? 0),
        0,
    );
    const accepted =
        (byState.get("verified")?.taskCount ?? 0) + (byState.get("committed")?.taskCount ?? 0);
    return (
        <Paper variant="outlined" sx={{ p: { xs: 1.5, sm: 2 } }}>
            <Stack direction="row" spacing={1.25} sx={{ alignItems: "center" }}>
                <TimelineRoundedIcon color="primary" />
                <Box>
                    <Typography
                        variant="overline"
                        sx={{ color: "text.secondary", fontWeight: 600 }}
                    >
                        INCREMENTAL TRANSFER
                    </Typography>
                    <Typography variant="h5">Source task queue</Typography>
                </Box>
                <Chip label={`${compactNumber(total)} tasks`} size="small" sx={{ ml: "auto" }} />
            </Stack>
            <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
                Full source-scoped counts, not the bounded sample shown in the generic task queue.
            </Typography>
            <Stack direction="row" spacing={1} useFlexGap sx={{ mt: 2, flexWrap: "wrap" }}>
                <Chip
                    label={`blocked ${compactNumber(blocked)}`}
                    color={blocked > 0 ? "error" : "success"}
                    size="small"
                />
                <Chip
                    label={`in flight ${compactNumber(inFlight)}`}
                    color={inFlight > 0 ? "primary" : "default"}
                    size="small"
                />
                <Chip
                    label={`accepted ${compactNumber(accepted)}`}
                    color={accepted > 0 ? "success" : "default"}
                    size="small"
                />
            </Stack>
            <Divider sx={{ my: 1.5 }} />
            {states.length === 0 ? (
                <Typography color="text.secondary">No raw-transfer tasks.</Typography>
            ) : (
                <Stack spacing={1.5}>
                    {taskStateOrder
                        .map((state) => byState.get(state))
                        .filter((state): state is SourceTaskStateSummary => state !== undefined)
                        .map((state) => (
                            <Box
                                key={state.state}
                                sx={{
                                    display: "grid",
                                    gridTemplateColumns: {
                                        xs: "1fr 1fr",
                                        md: "1fr 1.1fr 1.1fr 1.1fr",
                                    },
                                    gap: 1.5,
                                    alignItems: "center",
                                }}
                            >
                                <Chip
                                    label={state.state}
                                    color={stateColor(state.state)}
                                    size="small"
                                    sx={{ justifySelf: "start" }}
                                />
                                <Detail label="Tasks" value={compactNumber(state.taskCount)} />
                                <Detail label="Objects" value={compactNumber(state.memberCount)} />
                                <Detail label="Source bytes" value={byteLabel(state.sourceBytes)} />
                            </Box>
                        ))}
                </Stack>
            )}
        </Paper>
    );
}

function poolLabel(role: SourceExecutorPoolSummary["role"]): string {
    return role === "realtime-recorder" ? "Realtime recorder" : "Historical transfer";
}

function ExecutorPanel({ pools }: { readonly pools: readonly SourceExecutorPoolSummary[] }) {
    const roles: readonly SourceExecutorPoolSummary["role"][] = [
        "realtime-recorder",
        "historical-transfer",
    ];
    return (
        <Paper variant="outlined" sx={{ p: { xs: 1.5, sm: 2 } }}>
            <Stack direction="row" spacing={1.25} sx={{ alignItems: "center" }}>
                <DnsOutlinedIcon color="primary" />
                <Box>
                    <Typography
                        variant="overline"
                        sx={{ color: "text.secondary", fontWeight: 600 }}
                    >
                        EXECUTOR CONTROL
                    </Typography>
                    <Typography variant="h5">Recorder and transfer pools</Typography>
                </Box>
            </Stack>
            <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
                Desired state, active memberships, current executor readiness, and latest signed
                observation.
            </Typography>
            <Divider sx={{ my: 1.5 }} />
            <Stack spacing={2}>
                {roles.map((role) => {
                    const pool = pools.find((candidate) => candidate.role === role);
                    if (pool === undefined) {
                        return (
                            <Alert key={role} severity="warning">
                                {poolLabel(role)}: no pool is present in the current D1 projection.
                            </Alert>
                        );
                    }
                    const ready =
                        pool.state === "active" &&
                        (pool.desiredCount === 0 || pool.healthyMembers >= pool.desiredCount);
                    return (
                        <Box
                            key={pool.executorPoolId}
                            sx={{
                                display: "grid",
                                gridTemplateColumns: {
                                    xs: "1fr",
                                    md: "minmax(0, 1.35fr) repeat(3, 1fr)",
                                },
                                gap: 1.5,
                                alignItems: "center",
                            }}
                        >
                            <Box sx={{ minWidth: 0 }}>
                                <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
                                    <Typography sx={{ fontWeight: 600 }}>
                                        {poolLabel(role)}
                                    </Typography>
                                    <Chip
                                        label={pool.state}
                                        color={stateColor(pool.state)}
                                        size="small"
                                    />
                                    <Chip
                                        label={ready ? "serviceable" : "degraded"}
                                        color={ready ? "success" : "warning"}
                                        size="small"
                                    />
                                </Stack>
                                <Typography
                                    variant="caption"
                                    color="text.secondary"
                                    sx={{ overflowWrap: "anywhere" }}
                                >
                                    {pool.name} · {pool.executorPoolId}
                                </Typography>
                            </Box>
                            <Detail
                                label="Desired / healthy"
                                value={`${pool.desiredCount} / ${pool.healthyMembers} healthy`}
                            />
                            <Detail
                                label="Memberships"
                                value={`${pool.activeMembers} active · ${pool.readyMembers} ready · ${pool.plannedMembers} planned`}
                            />
                            <Detail
                                label="Observation"
                                value={`${ageLabel(pool.latestObservedAtMs, Date.now())} · ${timestampLabel(pool.latestObservedAtMs)}`}
                            />
                        </Box>
                    );
                })}
            </Stack>
        </Paper>
    );
}

function AllowancePanel({ pools }: { readonly pools: readonly SourceAllowanceSummary[] }) {
    return (
        <Paper variant="outlined" sx={{ p: { xs: 1.5, sm: 2 } }}>
            <Stack direction="row" spacing={1.25} sx={{ alignItems: "center" }}>
                <AccountBalanceWalletOutlinedIcon color="primary" />
                <Box>
                    <Typography
                        variant="overline"
                        sx={{ color: "text.secondary", fontWeight: 600 }}
                    >
                        TRANSFER COSTS
                    </Typography>
                    <Typography variant="h5">Source transfer allowance</Typography>
                </Box>
            </Stack>
            <Typography variant="body2" color="text.secondary" sx={{ mt: 1 }}>
                Regional allowance evidence and the bytes currently reserved or planned for raw
                transfer.
            </Typography>
            <Divider sx={{ my: 1.5 }} />
            {pools.length === 0 ? (
                <Alert severity="warning">No allowance pool matches the archive region.</Alert>
            ) : (
                <Stack spacing={1.5}>
                    {pools.map((pool) => {
                        const safeAllowance =
                            pool.latestSafeAllowanceBytes ??
                            Math.max(0, pool.includedTransferBytes - pool.safetyReserveBytes);
                        const observedOut = pool.latestNetworkOutBytes ?? 0;
                        const dispatchable = Math.max(
                            0,
                            safeAllowance - observedOut - pool.sourceReservedNetworkBytes,
                        );
                        const planned = pool.sourcePlannedNetworkBytes;
                        const utilization =
                            safeAllowance === 0
                                ? 100
                                : Math.min(
                                      100,
                                      ((observedOut + pool.sourceReservedNetworkBytes) /
                                          safeAllowance) *
                                          100,
                                  );
                        return (
                            <Box key={pool.allowancePoolId}>
                                <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
                                    <Typography sx={{ fontWeight: 600 }}>
                                        {pool.awsRegion} · {pool.billingMonth}
                                    </Typography>
                                    <Chip
                                        label={pool.state}
                                        color={stateColor(pool.state)}
                                        size="small"
                                    />
                                    <Typography
                                        variant="caption"
                                        color="text.secondary"
                                        sx={{ ml: "auto" }}
                                    >
                                        {pool.bundleId} · {pool.modelRevision}
                                    </Typography>
                                </Stack>
                                <LinearProgress
                                    variant="determinate"
                                    value={utilization}
                                    color={utilization >= 90 ? "warning" : "primary"}
                                    sx={{ mt: 1.5, mb: 1.5 }}
                                />
                                <Box
                                    sx={{
                                        display: "grid",
                                        gridTemplateColumns: {
                                            xs: "repeat(2, 1fr)",
                                            md: "repeat(4, 1fr)",
                                        },
                                        gap: 1.5,
                                    }}
                                >
                                    <Detail label="Dispatchable" value={byteLabel(dispatchable)} />
                                    <Detail label="Planned transfer" value={byteLabel(planned)} />
                                    <Detail
                                        label="Observed out / reserved"
                                        value={`${byteLabel(pool.latestNetworkOutBytes)} / ${byteLabel(pool.sourceReservedNetworkBytes)}`}
                                    />
                                    <Detail
                                        label="Observation"
                                        value={`${pool.latestSourceKind ?? "none"} · ${ageLabel(pool.latestObservedAtMs, Date.now())}`}
                                    />
                                </Box>
                            </Box>
                        );
                    })}
                </Stack>
            )}
        </Paper>
    );
}

export function SourceStatus({
    status,
    observedAtMs,
    authenticated,
}: {
    readonly status: SourceStatusSummary | null;
    readonly observedAtMs: number;
    readonly authenticated: boolean;
}) {
    const nowMs = Date.now();
    const snapshotAgeMs =
        observedAtMs > 0 ? Math.max(0, nowMs - observedAtMs) : Number.POSITIVE_INFINITY;
    const live = authenticated && snapshotAgeMs <= 45_000;
    const catalog = status?.catalog ?? null;
    const totalTasks = status?.taskStates.reduce((sum, state) => sum + state.taskCount, 0) ?? 0;
    const blockedTasks =
        status?.taskStates.find((state) => state.state === "blocked")?.taskCount ?? 0;
    const recorderPool = status?.executorPools.find((pool) => pool.role === "realtime-recorder");
    const transferPool = status?.executorPools.find((pool) => pool.role === "historical-transfer");
    return (
        <Stack spacing={1.5}>
            <Paper
                elevation={0}
                sx={{
                    position: "relative",
                    overflow: "hidden",
                    p: { xs: 1.75, sm: 2.25 },
                    color: "#eafaff",
                    background: "linear-gradient(135deg, #062b42 0%, #084d68 58%, #087fa6 100%)",
                }}
            >
                <Stack direction="row" spacing={1.5} sx={{ alignItems: "center" }}>
                    <Box
                        sx={{
                            width: 42,
                            height: 42,
                            borderRadius: "8px",
                            display: "grid",
                            placeItems: "center",
                            bgcolor: "rgba(108,226,244,.14)",
                        }}
                    >
                        <TimelineRoundedIcon sx={{ color: "#69e0f4" }} />
                    </Box>
                    <Box>
                        <Typography
                            variant="caption"
                            sx={{ color: "#a9cfda", letterSpacing: ".08em", fontWeight: 600 }}
                        >
                            SOURCE CONTROL PLANE
                        </Typography>
                        <Typography variant="h4">Source status</Typography>
                    </Box>
                    <Chip
                        label={live ? "LIVE" : authenticated ? "STALE" : "NO SESSION"}
                        color={live ? "success" : "warning"}
                        size="small"
                        sx={{ ml: "auto", fontWeight: 600 }}
                    />
                </Stack>
                <Typography
                    variant="body2"
                    sx={{ mt: 1.5, maxWidth: 720, color: "#c6e0e7", lineHeight: 1.5 }}
                >
                    D1-backed source projection delivered through the live control state stream; the
                    timestamp below is the control-plane observation time, not a local UI guess.
                </Typography>
                <Typography variant="caption" sx={{ display: "block", mt: 1, color: "#a9cfda" }}>
                    Observed {ageLabel(observedAtMs > 0 ? observedAtMs : null, nowMs)} ·{" "}
                    {timestampLabel(observedAtMs > 0 ? observedAtMs : null)}
                </Typography>
            </Paper>

            {!authenticated ? (
                <Alert severity="warning">Authenticate to load source status.</Alert>
            ) : catalog === null ? (
                <Alert severity="warning">
                    This source is absent in the current source catalog projection. Executor and
                    allowance rows, if any, are still shown below.
                </Alert>
            ) : null}

            <Box
                sx={{
                    display: "grid",
                    gridTemplateColumns: { xs: "repeat(2, minmax(0, 1fr))", md: "repeat(4, 1fr)" },
                    gap: { xs: 1.25, sm: 2 },
                }}
            >
                <Metric
                    label="Catalog sequence"
                    value={
                        catalog?.committedSequence === null ||
                        catalog?.committedSequence === undefined
                            ? "—"
                            : compactNumber(catalog.committedSequence)
                    }
                    detail={catalog?.catalogState ?? "catalog unavailable"}
                    tone={catalog?.catalogState === "active" ? "good" : "attention"}
                />
                <Metric
                    label="Incremental tasks"
                    value={compactNumber(totalTasks)}
                    detail={`${compactNumber(blockedTasks)} blocked`}
                    tone={blockedTasks > 0 ? "attention" : "good"}
                />
                <Metric
                    label="Recorder health"
                    value={
                        recorderPool === undefined
                            ? "—"
                            : `${recorderPool.healthyMembers}/${recorderPool.desiredCount}`
                    }
                    detail={recorderPool === undefined ? "pool missing" : "healthy / desired"}
                    tone={
                        recorderPool !== undefined &&
                        recorderPool.state === "active" &&
                        recorderPool.healthyMembers >= recorderPool.desiredCount
                            ? "good"
                            : "attention"
                    }
                />
                <Metric
                    label="Transfer health"
                    value={
                        transferPool === undefined
                            ? "—"
                            : `${transferPool.healthyMembers}/${transferPool.desiredCount}`
                    }
                    detail={transferPool === undefined ? "pool missing" : "healthy / desired"}
                    tone={
                        transferPool !== undefined &&
                        transferPool.state === "active" &&
                        transferPool.healthyMembers >= transferPool.desiredCount
                            ? "good"
                            : "attention"
                    }
                />
            </Box>

            {catalog !== null && <CatalogPanel catalog={catalog} />}
            <TaskPanel states={status?.taskStates ?? []} />
            <ExecutorPanel pools={status?.executorPools ?? []} />
            <AllowancePanel pools={status?.allowancePools ?? []} />
        </Stack>
    );
}
