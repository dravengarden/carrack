import KeyOutlinedIcon from "@mui/icons-material/KeyOutlined";
import { Box, Chip, Stack, Typography } from "@mui/material";
import { useState } from "react";
import type { ExecutorIdentitySummary } from "./LifecycleOperations";
import { FilterPills, ItemCard, SectionCard, StatCell } from "./mobileUi";

function stateColor(state: ExecutorIdentitySummary["keyState"]) {
    if (state === "active") return "success" as const;
    if (state === "revoked") return "error" as const;
    return "default" as const;
}

function expiryLabel(expiresAtMs: number | null, observedAtMs: number) {
    if (expiresAtMs === null) return "no grant";
    if (expiresAtMs <= observedAtMs) return "expired";
    return new Date(expiresAtMs).toISOString();
}

export function ExecutorIdentities({
    identities,
    observedAtMs,
    authenticated,
}: {
    readonly identities: readonly ExecutorIdentitySummary[];
    readonly observedAtMs: number;
    readonly authenticated: boolean;
}) {
    const activeOnes = identities.filter(
        (id) => id.keyState === "active" || id.activeConnections > 0,
    );
    const [filter, setFilter] = useState<"active" | "all">(
        activeOnes.length > 0 && identities.length > 8 ? "active" : "all",
    );
    const visible = filter === "active" ? activeOnes : identities;

    return (
        <SectionCard
            icon={<KeyOutlinedIcon />}
            overline="DEVICE IDENTITY"
            title="Executor identities"
            subtitle="Enrollment, generation-key, revocation, and connection state without bootstrap or key material."
            badge={identities.length}
        >
            {identities.length > 8 && (
                <FilterPills
                    ariaLabel="Filter executor identities"
                    value={filter}
                    onChange={setFilter}
                    options={[
                        { id: "active", label: `Active (${activeOnes.length})` },
                        { id: "all", label: `All (${identities.length})` },
                    ]}
                />
            )}
            {visible.length === 0 ? (
                <Typography color="text.secondary" variant="body2">
                    {authenticated
                        ? "No executor identities."
                        : "No authenticated identity snapshot loaded."}
                </Typography>
            ) : (
                <Box
                    sx={{
                        display: "grid",
                        gridTemplateColumns: { xs: "1fr", md: "repeat(2, minmax(0, 1fr))" },
                        gap: 1.25,
                    }}
                >
                    {visible.map((identity) => (
                        <ItemCard key={`${identity.executorId}:${identity.generation}`}>
                            <Stack
                                direction="row"
                                spacing={1}
                                sx={{ alignItems: "flex-start", justifyContent: "space-between" }}
                            >
                                <Box sx={{ minWidth: 0, flex: 1 }}>
                                    <Typography
                                        variant="body2"
                                        sx={{ fontWeight: 600, overflowWrap: "anywhere" }}
                                    >
                                        {identity.executorId}
                                    </Typography>
                                    <Typography variant="caption" color="text.secondary">
                                        generation {identity.generation} · {identity.executorStatus}
                                    </Typography>
                                </Box>
                                <Chip
                                    label={identity.keyState ?? "none"}
                                    color={stateColor(identity.keyState)}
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
                                    label="Enrollment"
                                    value={identity.enrollmentState ?? "none"}
                                    detail={`grant ${expiryLabel(identity.enrollmentExpiresAtMs, observedAtMs)}`}
                                />
                                <StatCell
                                    label="Connections"
                                    value={`${identity.activeConnections} active`}
                                    detail={
                                        identity.latestConnectionObservedAtMs === null
                                            ? "never observed"
                                            : new Date(
                                                  identity.latestConnectionObservedAtMs,
                                              ).toISOString()
                                    }
                                />
                            </Box>
                        </ItemCard>
                    ))}
                </Box>
            )}
        </SectionCard>
    );
}
