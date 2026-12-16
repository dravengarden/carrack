import HubOutlinedIcon from "@mui/icons-material/HubOutlined";
import { Box, Chip, LinearProgress, Stack, Typography } from "@mui/material";
import type { ExecutorPoolSummary } from "./LifecycleOperations";
import { ItemCard, SectionCard, StatCell } from "./mobileUi";

function stateColor(state: ExecutorPoolSummary["state"]) {
    if (state === "active") return "success" as const;
    if (state === "paused" || state === "retiring") return "warning" as const;
    return "default" as const;
}

export function ExecutorPools({
    pools,
    authenticated,
}: {
    readonly pools: readonly ExecutorPoolSummary[];
    readonly authenticated: boolean;
}) {
    return (
        <SectionCard
            icon={<HubOutlinedIcon />}
            overline="DESIRED CAPACITY"
            title="Executor pools"
            subtitle="Versioned desired state and observed membership; reconciliation remains control-plane owned."
            badge={pools.length}
        >
            {pools.length === 0 ? (
                <Typography color="text.secondary" variant="body2">
                    {authenticated
                        ? "No executor pools."
                        : "No authenticated executor-pool snapshot loaded."}
                </Typography>
            ) : (
                <Box
                    sx={{
                        display: "grid",
                        gridTemplateColumns: { xs: "1fr", md: "repeat(2, minmax(0, 1fr))" },
                        gap: 1.25,
                    }}
                >
                    {pools.map((pool) => {
                        const pct =
                            pool.desiredCount === 0
                                ? 100
                                : Math.min(100, (pool.activeMembers / pool.desiredCount) * 100);
                        return (
                            <ItemCard key={pool.executorPoolId}>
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
                                            {pool.name}
                                        </Typography>
                                        <Typography
                                            variant="caption"
                                            color="text.secondary"
                                            sx={{ display: "block", overflowWrap: "anywhere" }}
                                        >
                                            {pool.executorPoolId} · {pool.role} · generation{" "}
                                            {pool.resourceGeneration}
                                        </Typography>
                                    </Box>
                                    <Chip
                                        label={pool.state}
                                        color={stateColor(pool.state)}
                                        size="small"
                                    />
                                </Stack>
                                <Box sx={{ mt: 1.25 }}>
                                    <Stack
                                        direction="row"
                                        sx={{ justifyContent: "space-between", mb: 0.5 }}
                                    >
                                        <Typography variant="caption" color="text.secondary">
                                            Capacity
                                        </Typography>
                                        <Typography
                                            variant="caption"
                                            sx={{
                                                fontWeight: 600,
                                                fontVariantNumeric: "tabular-nums",
                                            }}
                                        >
                                            desired {pool.desiredCount} · active{" "}
                                            {pool.activeMembers}
                                        </Typography>
                                    </Stack>
                                    <LinearProgress
                                        variant="determinate"
                                        value={pct}
                                        color={
                                            pool.activeMembers >= pool.desiredCount
                                                ? "success"
                                                : "warning"
                                        }
                                        sx={{ height: 6, borderRadius: 999 }}
                                    />
                                </Box>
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
                                        label="Membership"
                                        value={`planned ${pool.plannedMembers} · draining ${pool.drainingMembers}`}
                                        detail={`failure domains ${pool.activeFailureDomains}/${pool.minimumFailureDomains}`}
                                    />
                                    <StatCell
                                        label="Eligible providers"
                                        value={
                                            pool.providers.length === 0 ? (
                                                "none registered"
                                            ) : (
                                                <Stack
                                                    direction="row"
                                                    spacing={0.5}
                                                    useFlexGap
                                                    sx={{ flexWrap: "wrap", mt: 0.25 }}
                                                >
                                                    {pool.providers.map((provider) => (
                                                        <Chip
                                                            key={provider.providerId}
                                                            label={`${provider.preference} · ${provider.providerId}`}
                                                            size="small"
                                                            variant="outlined"
                                                        />
                                                    ))}
                                                </Stack>
                                            )
                                        }
                                    />
                                </Box>
                            </ItemCard>
                        );
                    })}
                </Box>
            )}
        </SectionCard>
    );
}
