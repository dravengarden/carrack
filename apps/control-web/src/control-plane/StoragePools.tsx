import CloudQueueOutlinedIcon from "@mui/icons-material/CloudQueueOutlined";
import { Box, Chip, Stack, Typography } from "@mui/material";
import type { StoragePoolSummary } from "./LifecycleOperations";
import { ItemCard, SectionCard, StatCell } from "./mobileUi";

function byteLabel(bytes: number) {
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GiB`;
}

function stateColor(state: StoragePoolSummary["status"]) {
    if (state === "active") return "success" as const;
    if (state === "planned" || state === "draining") return "warning" as const;
    return "default" as const;
}

export function StoragePools({
    pools,
    authenticated,
}: {
    readonly pools: readonly StoragePoolSummary[];
    readonly authenticated: boolean;
}) {
    return (
        <SectionCard
            icon={<CloudQueueOutlinedIcon />}
            overline="REGIONAL STAGING"
            title="R2 storage pools"
            subtitle="Regional placement and artifact-copy evidence. Retirement remains explain-only."
            badge={pools.length}
        >
            {pools.length === 0 ? (
                <Typography color="text.secondary" variant="body2">
                    {authenticated
                        ? "No storage pools."
                        : "No authenticated storage-pool snapshot loaded."}
                </Typography>
            ) : (
                <Box
                    sx={{
                        display: "grid",
                        gridTemplateColumns: { xs: "1fr", md: "repeat(2, minmax(0, 1fr))" },
                        gap: 1.25,
                    }}
                >
                    {pools.map((pool) => (
                        <ItemCard key={pool.storagePoolId}>
                            <Stack
                                direction="row"
                                spacing={1}
                                sx={{ alignItems: "flex-start", justifyContent: "space-between" }}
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
                                        {pool.bucketName} · {pool.locationHint} · priority{" "}
                                        {pool.writePriority}
                                    </Typography>
                                </Box>
                                <Chip
                                    label={pool.status}
                                    color={stateColor(pool.status)}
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
                                    label="Artifact copies"
                                    value={`${pool.copyCount} copies · ${byteLabel(pool.activeStoredBytes)}`}
                                    detail={`reported ${pool.reportedCopies} · verified ${pool.verifiedCopies} · rejected ${pool.rejectedCopies} · retired ${pool.retiredCopies}`}
                                />
                                <StatCell
                                    label="Routing & retirement"
                                    value={`delete pending ${pool.pendingDeletions} · verified ${pool.verifiedDeletions}`}
                                    detail={pool.failureDomain}
                                />
                            </Box>
                            {pool.regions.length > 0 && (
                                <Stack
                                    direction="row"
                                    spacing={0.5}
                                    useFlexGap
                                    sx={{ flexWrap: "wrap", mt: 1.25 }}
                                >
                                    {pool.regions.map((region) => (
                                        <Chip
                                            key={region.sourceRegion}
                                            label={`${region.preference} · ${region.sourceRegion}`}
                                            size="small"
                                            variant="outlined"
                                        />
                                    ))}
                                </Stack>
                            )}
                        </ItemCard>
                    ))}
                </Box>
            )}
        </SectionCard>
    );
}
