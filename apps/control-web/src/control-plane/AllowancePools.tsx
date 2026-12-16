import AccountBalanceWalletOutlinedIcon from "@mui/icons-material/AccountBalanceWalletOutlined";
import { Box, Chip, LinearProgress, Stack, Typography } from "@mui/material";
import { useState } from "react";
import type { AllowancePoolSummary } from "./LifecycleOperations";
import { FilterPills, ItemCard, SectionCard, StatCell } from "./mobileUi";

function byteLabel(bytes: number) {
    if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
    return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
}

function costLabel(microusd: number | null) {
    return microusd === null ? "unknown" : `$${(microusd / 1_000_000).toFixed(4)}`;
}

export function AllowancePools({
    pools,
    authenticated,
}: {
    readonly pools: readonly AllowancePoolSummary[];
    readonly authenticated: boolean;
}) {
    const openPools = pools.filter((p) => p.state === "open");
    const [filter, setFilter] = useState<"open" | "all">(
        openPools.length > 0 && pools.length > 6 ? "open" : "all",
    );
    const visible = filter === "open" ? openPools : pools;

    return (
        <SectionCard
            icon={<AccountBalanceWalletOutlinedIcon />}
            overline="COST SAFETY"
            title="Transfer allowances"
            subtitle="Persisted Lightsail allowance observations and reservations. Browser values are evidence, not dispatch authority."
            badge={pools.length}
        >
            {pools.length > 6 && (
                <FilterPills
                    ariaLabel="Filter allowance pools"
                    value={filter}
                    onChange={setFilter}
                    options={[
                        { id: "open", label: `Open (${openPools.length})` },
                        { id: "all", label: `All (${pools.length})` },
                    ]}
                />
            )}
            {visible.length === 0 ? (
                <Typography color="text.secondary" variant="body2">
                    {authenticated
                        ? "No allowance pools."
                        : "No authenticated allowance snapshot loaded."}
                </Typography>
            ) : (
                <Box
                    sx={{
                        display: "grid",
                        gridTemplateColumns: { xs: "1fr", md: "repeat(2, minmax(0, 1fr))" },
                        gap: 1.25,
                    }}
                >
                    {visible.map((pool) => {
                        const usable = Math.max(
                            0,
                            pool.includedTransferBytes - pool.safetyReserveBytes,
                        );
                        const committed =
                            (pool.latestNetworkOutBytes ?? 0) + pool.activeReservedBytes;
                        const utilization =
                            usable === 0 ? 100 : Math.min(100, (committed / usable) * 100);
                        return (
                            <ItemCard
                                key={pool.allowancePoolId}
                                tone={utilization >= 90 ? "attention" : "default"}
                            >
                                <Stack
                                    direction="row"
                                    spacing={1}
                                    sx={{ alignItems: "center", justifyContent: "space-between" }}
                                >
                                    <Box sx={{ minWidth: 0 }}>
                                        <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                            {pool.awsRegion} · {pool.billingMonth}
                                        </Typography>
                                        <Typography variant="caption" color="text.secondary">
                                            {pool.bundleId} · model {pool.modelRevision}
                                        </Typography>
                                    </Box>
                                    <Chip
                                        label={pool.state}
                                        size="small"
                                        color={
                                            pool.state === "open"
                                                ? "success"
                                                : pool.state === "frozen"
                                                  ? "warning"
                                                  : "default"
                                        }
                                    />
                                </Stack>
                                <Box sx={{ mt: 1.25 }}>
                                    <Stack
                                        direction="row"
                                        sx={{ justifyContent: "space-between", mb: 0.5 }}
                                    >
                                        <Typography variant="caption" color="text.secondary">
                                            Safe allowance
                                        </Typography>
                                        <Typography
                                            variant="caption"
                                            sx={{
                                                fontWeight: 600,
                                                fontVariantNumeric: "tabular-nums",
                                            }}
                                        >
                                            {byteLabel(committed)} / {byteLabel(usable)}
                                        </Typography>
                                    </Stack>
                                    <LinearProgress
                                        variant="determinate"
                                        value={utilization}
                                        color={utilization >= 90 ? "warning" : "primary"}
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
                                        label="Reservations"
                                        value={`${pool.activeReservations} active · ${byteLabel(pool.activeReservedBytes)}`}
                                        detail={`frozen ${pool.frozenReservations}`}
                                    />
                                    <StatCell
                                        label="Latest observation"
                                        value={`${pool.latestSourceKind ?? "none"} · ${
                                            pool.latestComplete === null
                                                ? "unknown"
                                                : pool.latestComplete
                                                  ? "complete"
                                                  : "partial"
                                        }`}
                                        detail={`network out ${
                                            pool.latestNetworkOutBytes === null
                                                ? "unknown"
                                                : byteLabel(pool.latestNetworkOutBytes)
                                        } · overage ${costLabel(pool.latestBilledOverageMicrousd)}`}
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
