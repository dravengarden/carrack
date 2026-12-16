import EngineeringOutlinedIcon from "@mui/icons-material/EngineeringOutlined";
import { Box, Chip, Stack, Typography } from "@mui/material";
import type { ProviderOperationSummary } from "./LifecycleOperations";
import { ItemCard, SectionCard, StatCell } from "./mobileUi";

function costLabel(microusd: number | null) {
    return microusd === null ? "unapproved" : `$${(microusd / 1_000_000).toFixed(4)}`;
}

function stateColor(state: ProviderOperationSummary["planState"]) {
    if (state === "succeeded") return "success" as const;
    if (state === "failed" || state === "expired" || state === "cancelled") return "error" as const;
    if (state === "approved" || state === "dispatched") return "warning" as const;
    return "default" as const;
}

function timeState(timeMs: number | null, observedAtMs: number) {
    if (timeMs === null) return "none";
    return timeMs <= observedAtMs ? "expired" : new Date(timeMs).toISOString();
}

export function ProviderOperations({
    operations,
    observedAtMs,
    authenticated,
}: {
    readonly operations: readonly ProviderOperationSummary[];
    readonly observedAtMs: number;
    readonly authenticated: boolean;
}) {
    return (
        <SectionCard
            icon={<EngineeringOutlinedIcon />}
            overline="PROVIDER EXECUTION"
            title="Infrastructure operations"
            subtitle="Frozen plans, approval ceilings, and Hawk dispatch leases. This view cannot call a provider API."
            badge={operations.length}
        >
            {operations.length === 0 ? (
                <Typography color="text.secondary" variant="body2">
                    {authenticated
                        ? "No provider operations."
                        : "No authenticated operation snapshot loaded."}
                </Typography>
            ) : (
                <Box
                    sx={{
                        display: "grid",
                        gridTemplateColumns: { xs: "1fr", md: "repeat(2, minmax(0, 1fr))" },
                        gap: 1.25,
                    }}
                >
                    {operations.map((operation) => (
                        <ItemCard key={operation.operationId}>
                            <Stack
                                direction="row"
                                spacing={1}
                                sx={{ alignItems: "flex-start", justifyContent: "space-between" }}
                            >
                                <Box sx={{ minWidth: 0, flex: 1 }}>
                                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                        {operation.operationKind}
                                    </Typography>
                                    <Typography
                                        variant="caption"
                                        color="text.secondary"
                                        sx={{ display: "block", overflowWrap: "anywhere" }}
                                    >
                                        {operation.operationId} · {operation.operationClass}
                                    </Typography>
                                </Box>
                                <Chip
                                    label={operation.planState}
                                    color={stateColor(operation.planState)}
                                    size="small"
                                />
                            </Stack>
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
                                    label="Exact target"
                                    value={`${operation.targetId}${
                                        operation.targetGeneration === null
                                            ? ""
                                            : ` · generation ${operation.targetGeneration}`
                                    }`}
                                    detail={operation.providerId}
                                />
                                <StatCell
                                    label="Cost envelope"
                                    value={`estimate ${costLabel(operation.estimatedMaximumCostMicrousd)}`}
                                    detail={`approved ${costLabel(operation.approvedMaximumCostMicrousd)}`}
                                />
                                <Box sx={{ gridColumn: "1 / -1" }}>
                                    <StatCell
                                        label="Dispatch lease"
                                        value={`${operation.dispatchState ?? "not claimed"} · ${operation.claimedBy ?? "nobody"}`}
                                        detail={`lease ${timeState(operation.dispatchLeaseExpiresAtMs, observedAtMs)} · plan ${timeState(operation.planExpiresAtMs, observedAtMs)}`}
                                    />
                                </Box>
                            </Box>
                        </ItemCard>
                    ))}
                </Box>
            )}
        </SectionCard>
    );
}
