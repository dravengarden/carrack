import SensorsOutlinedIcon from "@mui/icons-material/SensorsOutlined";
import { Box, Chip, Stack, Typography } from "@mui/material";
import type { TelemetryDeliverySummary } from "./LifecycleOperations";
import { ItemCard, SectionCard, StatCell } from "./mobileUi";

function byteLabel(bytes: number) {
    if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KiB`;
    if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
    return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
}

function ageLabel(timestampMs: number | null, observedAtMs: number) {
    if (timestampMs === null) return "never";
    const ageSeconds = Math.max(0, Math.floor((observedAtMs - timestampMs) / 1000));
    if (ageSeconds < 60) return `${ageSeconds}s ago`;
    if (ageSeconds < 3600) return `${Math.floor(ageSeconds / 60)}m ago`;
    return `${Math.floor(ageSeconds / 3600)}h ago`;
}

export function TelemetryDeliveries({
    deliveries,
    observedAtMs,
    authenticated,
}: {
    readonly deliveries: readonly TelemetryDeliverySummary[];
    readonly observedAtMs: number;
    readonly authenticated: boolean;
}) {
    return (
        <SectionCard
            icon={<SensorsOutlinedIcon />}
            overline="DIRECT TO R2"
            title="Telemetry delivery"
            subtitle="Metadata receipts and Hawk watermarks only. Metrics and log bodies bypass the control plane."
            badge={deliveries.length}
        >
            {deliveries.length === 0 ? (
                <Typography color="text.secondary" variant="body2">
                    {authenticated
                        ? "No telemetry pools."
                        : "No authenticated telemetry snapshot loaded."}
                </Typography>
            ) : (
                <Box
                    sx={{
                        display: "grid",
                        gridTemplateColumns: { xs: "1fr", md: "repeat(2, minmax(0, 1fr))" },
                        gap: 1.25,
                    }}
                >
                    {deliveries.map((delivery) => (
                        <ItemCard key={`${delivery.telemetryPoolId}:${delivery.signalKind}`}>
                            <Stack
                                direction="row"
                                spacing={1}
                                sx={{ alignItems: "center", justifyContent: "space-between" }}
                            >
                                <Box sx={{ minWidth: 0, flex: 1 }}>
                                    <Typography
                                        variant="body2"
                                        sx={{ fontWeight: 600, overflowWrap: "anywhere" }}
                                    >
                                        {delivery.name}
                                    </Typography>
                                    <Typography
                                        variant="caption"
                                        color="text.secondary"
                                        sx={{ display: "block", overflowWrap: "anywhere" }}
                                    >
                                        {delivery.bucketName} · {delivery.locationHint} ·{" "}
                                        {delivery.poolState}
                                    </Typography>
                                </Box>
                                <Chip
                                    label={delivery.signalKind}
                                    size="small"
                                    color="primary"
                                    variant="outlined"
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
                                    label="R2 receipts"
                                    value={`${delivery.batchCount} batches · ${byteLabel(delivery.storedBytes)}`}
                                    detail={`sequence ${delivery.latestSequenceEnd ?? "none"}`}
                                />
                                <StatCell
                                    label="Latest sample"
                                    value={ageLabel(delivery.latestSampleEndedAtMs, observedAtMs)}
                                    detail={`reported ${ageLabel(delivery.latestReportedAtMs, observedAtMs)}`}
                                />
                                <Box sx={{ gridColumn: "1 / -1" }}>
                                    <StatCell
                                        label="Hawk import"
                                        value={`${delivery.pendingBatches} pending batches`}
                                        detail={`watermark ${ageLabel(delivery.watermarkSampleEndedAtMs, observedAtMs)}${
                                            delivery.watermarkImporterGeneration === null
                                                ? ""
                                                : ` · generation ${delivery.watermarkImporterGeneration}`
                                        }`}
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
