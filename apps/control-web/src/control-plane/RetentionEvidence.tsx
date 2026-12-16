import VerifiedUserOutlinedIcon from "@mui/icons-material/VerifiedUserOutlined";
import { Box, Chip, Stack, Typography } from "@mui/material";
import type { RetentionEvidenceSummary } from "./LifecycleOperations";
import { ItemCard, SectionCard, StatCell } from "./mobileUi";

function byteLabel(bytes: number) {
    if (bytes < 1024 ** 2) return `${(bytes / 1024).toFixed(1)} KiB`;
    if (bytes < 1024 ** 3) return `${(bytes / 1024 ** 2).toFixed(1)} MiB`;
    return `${(bytes / 1024 ** 3).toFixed(1)} GiB`;
}

function decisionColor(decision: RetentionEvidenceSummary["latestDecision"]) {
    if (decision === "deletion_verified") return "success" as const;
    if (decision === "eligible" || decision === "delete_requested") return "warning" as const;
    if (decision === "blocked" || decision === "rejected") return "error" as const;
    return "default" as const;
}

export function RetentionEvidence({
    evidence,
    authenticated,
}: {
    readonly evidence: readonly RetentionEvidenceSummary[];
    readonly authenticated: boolean;
}) {
    return (
        <SectionCard
            icon={<VerifiedUserOutlinedIcon />}
            overline="RETENTION SAFETY"
            title="Raw retirement evidence"
            subtitle="Persisted Hawk, backup, lease, and decision evidence. Unevaluated never means eligible, and this view cannot delete R2 data."
            badge={evidence.length}
        >
            {evidence.length === 0 ? (
                <Typography color="text.secondary" variant="body2">
                    {authenticated
                        ? "No active retirement evidence."
                        : "No authenticated retention snapshot loaded."}
                </Typography>
            ) : (
                <Box
                    sx={{
                        display: "grid",
                        gridTemplateColumns: { xs: "1fr", md: "repeat(2, minmax(0, 1fr))" },
                        gap: 1.25,
                    }}
                >
                    {evidence.map((item) => (
                        <ItemCard key={item.artifactCopyId}>
                            <Stack
                                direction="row"
                                spacing={1}
                                sx={{ alignItems: "flex-start", justifyContent: "space-between" }}
                            >
                                <Box sx={{ minWidth: 0, flex: 1 }}>
                                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                        {item.datasetName}
                                    </Typography>
                                    <Typography
                                        variant="caption"
                                        color="text.secondary"
                                        sx={{ display: "block", overflowWrap: "anywhere" }}
                                    >
                                        {item.artifactCopyId} · {item.storagePoolId}
                                    </Typography>
                                </Box>
                                <Chip
                                    label={item.latestDecision ?? "unevaluated"}
                                    color={decisionColor(item.latestDecision)}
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
                                    label="Hawk & leases"
                                    value={`Hawk ${item.hawkReceiptAccepted ? "accepted" : "missing"}`}
                                    detail={`${item.activeCopyLeases} active leases · ${byteLabel(item.storedBytes)} · ${item.verificationState}`}
                                />
                                <StatCell
                                    label="Independent backups"
                                    value={`replicas ${item.verifiedBackupReplicas}/${item.requiredReplicas ?? "?"} · domains ${item.verifiedFailureDomains}/${item.requiredFailureDomains ?? "?"}`}
                                    detail={`readback ${item.readbackReplicas}${
                                        item.requireRemoteReadback === null
                                            ? " · no active policy"
                                            : item.requireRemoteReadback
                                              ? " · required"
                                              : " · optional"
                                    }`}
                                />
                                <Box sx={{ gridColumn: "1 / -1" }}>
                                    <StatCell
                                        label="Delete window"
                                        value={
                                            item.deleteNotBeforeMs === null
                                                ? "no delete window"
                                                : `not before ${new Date(item.deleteNotBeforeMs).toISOString()}`
                                        }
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
