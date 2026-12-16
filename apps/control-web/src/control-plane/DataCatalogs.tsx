import StorageOutlinedIcon from "@mui/icons-material/StorageOutlined";
import { Box, Chip, Stack, Typography } from "@mui/material";
import { useState } from "react";
import type { DataCatalogSummary } from "./LifecycleOperations";
import { FilterPills, ItemCard, SectionCard, StatCell } from "./mobileUi";

function byteLabel(bytes: number) {
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
    if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
    return `${(bytes / (1024 * 1024 * 1024)).toFixed(1)} GiB`;
}

function stateColor(state: string | null) {
    if (state === "active" || state === "committed" || state === "dispatched")
        return "success" as const;
    if (state === "blocked" || state === "rejected") return "error" as const;
    if (state === "paused" || state === "listing" || state === "dispatchable")
        return "warning" as const;
    return "default" as const;
}

type CatalogFilter = "all" | "active" | "attention";

export function DataCatalogs({
    catalogs,
    authenticated,
}: {
    readonly catalogs: readonly DataCatalogSummary[];
    readonly authenticated: boolean;
}) {
    const [filter, setFilter] = useState<CatalogFilter>("all");
    const attentionCount = catalogs.filter(
        (c) => c.datasetStatus === "blocked" || c.catalogState === "blocked",
    ).length;
    const activeCount = catalogs.filter((c) => c.datasetStatus === "active").length;
    const filtered = catalogs.filter((c) => {
        if (filter === "active") return c.datasetStatus === "active";
        if (filter === "attention")
            return c.datasetStatus === "blocked" || c.catalogState === "blocked";
        return true;
    });

    return (
        <SectionCard
            icon={<StorageOutlinedIcon />}
            overline="SOURCE DISCOVERY"
            title="Data catalogs"
            subtitle="Dataset policy, committed catalog head, latest discovery, and transfer delta."
            badge={catalogs.length}
        >
            {catalogs.length > 6 && (
                <FilterPills
                    ariaLabel="Filter catalogs"
                    value={filter}
                    onChange={setFilter}
                    options={[
                        { id: "all", label: `All (${catalogs.length})` },
                        { id: "active", label: `Active (${activeCount})` },
                        { id: "attention", label: `Blocked (${attentionCount})` },
                    ]}
                />
            )}
            {filtered.length === 0 ? (
                <Typography color="text.secondary" variant="body2">
                    {authenticated
                        ? catalogs.length === 0
                            ? "No registered datasets."
                            : "No catalogs match this filter."
                        : "No authenticated catalog snapshot loaded."}
                </Typography>
            ) : (
                <Box
                    sx={{
                        display: "grid",
                        gridTemplateColumns: { xs: "1fr", md: "repeat(2, minmax(0, 1fr))" },
                        gap: 1.25,
                    }}
                >
                    {filtered.map((catalog) => (
                        <ItemCard
                            key={`${catalog.datasetId}:${catalog.catalogId ?? "none"}`}
                            tone={catalog.datasetStatus === "blocked" ? "error" : "default"}
                        >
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
                                        {catalog.sourceName} / {catalog.datasetName}
                                    </Typography>
                                    <Typography
                                        variant="caption"
                                        color="text.secondary"
                                        sx={{ display: "block", overflowWrap: "anywhere" }}
                                    >
                                        {catalog.providerKind} · {catalog.sourceRegion} · policy{" "}
                                        {catalog.policyGeneration}
                                    </Typography>
                                </Box>
                                <Stack direction="row" spacing={0.5} sx={{ flexShrink: 0 }}>
                                    <Chip
                                        label={catalog.sourceStatus}
                                        color={stateColor(catalog.sourceStatus)}
                                        size="small"
                                    />
                                    <Chip
                                        label={catalog.datasetStatus}
                                        color={stateColor(catalog.datasetStatus)}
                                        size="small"
                                        variant="outlined"
                                    />
                                </Stack>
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
                                    label="Catalog head"
                                    value={
                                        catalog.catalogId === null
                                            ? "not configured"
                                            : `generation ${catalog.activeGeneration} · sequence ${catalog.committedSequence}`
                                    }
                                    detail={
                                        catalog.catalogId === null
                                            ? undefined
                                            : `${catalog.sourceBucket} · ${catalog.catalogState}`
                                    }
                                />
                                <StatCell
                                    label="Latest work"
                                    value={`discovery ${catalog.latestDiscoveryState ?? "none"}${
                                        catalog.latestListedObjects === null
                                            ? ""
                                            : ` · ${catalog.latestListedObjects} objects`
                                    }`}
                                    detail={`delta ${catalog.latestDeltaState ?? "none"}${
                                        catalog.latestDeltaMembers === null
                                            ? ""
                                            : ` · ${catalog.latestDeltaMembers} objects`
                                    }${
                                        catalog.latestDeltaBytes === null
                                            ? ""
                                            : ` · ${byteLabel(catalog.latestDeltaBytes)}`
                                    }`}
                                />
                            </Box>
                        </ItemCard>
                    ))}
                </Box>
            )}
        </SectionCard>
    );
}
