import VpnKeyOutlinedIcon from "@mui/icons-material/VpnKeyOutlined";
import { Box, Chip, Stack, Typography } from "@mui/material";
import type { CredentialHealthSummary } from "./LifecycleOperations";
import { ItemCard, SectionCard, StatCell } from "./mobileUi";

function timestamp(value: number | null) {
    return value === null ? "never" : new Date(value).toISOString();
}

export function CredentialHealth({
    health,
    observedAtMs,
    authenticated,
}: {
    readonly health: readonly CredentialHealthSummary[];
    readonly observedAtMs: number;
    readonly authenticated: boolean;
}) {
    return (
        <SectionCard
            icon={<VpnKeyOutlinedIcon />}
            overline="CREDENTIAL HEALTH"
            title="Materialization sessions"
            subtitle="Non-secret issuance, rejection, replay, and active-claim evidence for short-lived R2 sessions."
            badge={health.length}
        >
            {health.length === 0 ? (
                <Typography color="text.secondary" variant="body2">
                    {authenticated
                        ? "No Hawk credential health."
                        : "No authenticated snapshot loaded."}
                </Typography>
            ) : (
                <Box
                    sx={{
                        display: "grid",
                        gridTemplateColumns: { xs: "1fr", md: "repeat(2, minmax(0, 1fr))" },
                        gap: 1.25,
                    }}
                >
                    {health.map((item) => {
                        const expiresSoon =
                            item.earliestClaimExpiresAtMs !== null &&
                            item.earliestClaimExpiresAtMs - observedAtMs < 15 * 60 * 1000;
                        const unhealthy =
                            item.consecutiveRejections > 0 ||
                            item.lastRejectionCode === "issuer_unavailable";
                        return (
                            <ItemCard
                                key={`${item.executorId}:${item.generation}`}
                                tone={unhealthy ? "attention" : "default"}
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
                                            {item.executorId}
                                        </Typography>
                                        <Typography variant="caption" color="text.secondary">
                                            generation {item.generation} · {item.executorStatus}
                                        </Typography>
                                    </Box>
                                    <Chip
                                        label={unhealthy ? "attention" : "healthy"}
                                        color={unhealthy ? "warning" : "success"}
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
                                        label="Issued"
                                        value={`${item.issuedCount} sessions`}
                                        detail={`last ${timestamp(item.lastIssuedAtMs)}`}
                                    />
                                    <StatCell
                                        label="Claims"
                                        value={`${item.activeClaims} active`}
                                        detail={`expiry ${timestamp(item.earliestClaimExpiresAtMs)}`}
                                        color={expiresSoon ? "warning.main" : undefined}
                                    />
                                    <Box sx={{ gridColumn: "1 / -1" }}>
                                        <StatCell
                                            label="Recovery"
                                            value={`${item.consecutiveRejections} consecutive rejections`}
                                            detail={`${item.receiptReplayCount} receipt replays · ${item.lastRejectionCode ?? "no current rejection"}`}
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
