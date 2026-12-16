import ExpandMoreRoundedIcon from "@mui/icons-material/ExpandMoreRounded";
import RuleOutlinedIcon from "@mui/icons-material/RuleOutlined";
import {
    Accordion,
    AccordionDetails,
    AccordionSummary,
    Alert,
    Box,
    Chip,
    Divider,
    Stack,
    Typography,
} from "@mui/material";
import type {
    ActiveAutomationPresetSummary,
    AutomationRunSummary,
    OperatorIntentSummary,
    ScheduleCursorSummary,
} from "./LifecycleOperations";
import { ItemCard, SectionCard } from "./mobileUi";

function stateColor(state: OperatorIntentSummary["state"]) {
    if (state === "applied") return "success" as const;
    if (state === "rejected" || state === "cancelled") return "error" as const;
    if (state === "validated" || state === "planned") return "warning" as const;
    return "default" as const;
}

export function OperatorIntents({
    intents,
    activePreset,
    scheduleCursors,
    automationRuns,
    authenticated,
}: {
    readonly intents: readonly OperatorIntentSummary[];
    readonly activePreset: ActiveAutomationPresetSummary | null;
    readonly scheduleCursors: readonly ScheduleCursorSummary[];
    readonly automationRuns: readonly AutomationRunSummary[];
    readonly authenticated: boolean;
}) {
    return (
        <SectionCard
            icon={<RuleOutlinedIcon />}
            overline="STRATEGIC REQUESTS"
            title="Operator intents"
            subtitle="Audited requests submitted through the control API. Payloads are intentionally omitted from this browser projection."
            badge={intents.length}
        >
            <Alert severity="info" sx={{ mb: 2, borderRadius: 2.5 }}>
                The scheduler advances durable cursors into preset-pinned planned runs. An intent
                row is never a scheduler.
            </Alert>
            <ItemCard>
                <Typography variant="overline" color="text.secondary">
                    ACTIVE AUTOMATION PRESET
                </Typography>
                {activePreset === null ? (
                    <Typography variant="body2" sx={{ mt: 0.5 }}>
                        {authenticated ? "No preset is active." : "No authenticated preset loaded."}
                    </Typography>
                ) : (
                    <>
                        <Typography variant="body1" sx={{ mt: 0.5, fontWeight: 600 }}>
                            {activePreset.presetId} · revision {activePreset.revision}
                        </Typography>
                        <Typography variant="caption" color="text.secondary">
                            activation {activePreset.activationSequence} ·{" "}
                            {activePreset.activatedBy}
                        </Typography>
                        <Typography variant="body2" color="text.secondary" sx={{ mt: 0.75 }}>
                            {activePreset.auditReason}
                        </Typography>
                        <Stack spacing={1} sx={{ mt: 1.5 }}>
                            {scheduleCursors.map((cursor) => (
                                <Box
                                    key={`${cursor.presetId}:${cursor.presetRevision}:${cursor.scheduleId}`}
                                >
                                    <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                        {cursor.scheduleId} · {cursor.programKind}
                                    </Typography>
                                    <Typography variant="caption" color="text.secondary">
                                        every {cursor.intervalSeconds}s · next due{" "}
                                        {new Date(cursor.nextDueAtMs).toISOString()} · cursor
                                        revision {cursor.revision}
                                    </Typography>
                                </Box>
                            ))}
                            {scheduleCursors.length === 0 && (
                                <Typography variant="body2" color="text.secondary">
                                    This revision has no enabled schedules.
                                </Typography>
                            )}
                        </Stack>
                        <Divider sx={{ my: 1.5 }} />
                        <Typography variant="overline" color="text.secondary">
                            RECENT AUTOMATION RUNS
                        </Typography>
                        <Stack spacing={1} sx={{ mt: 0.75 }}>
                            {automationRuns.slice(0, 10).map((run) => (
                                <Box key={run.runId}>
                                    <Stack
                                        direction="row"
                                        spacing={0.75}
                                        useFlexGap
                                        sx={{ alignItems: "center", flexWrap: "wrap" }}
                                    >
                                        <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                            {run.scheduleId}
                                        </Typography>
                                        <Chip
                                            label={run.state}
                                            size="small"
                                            color={
                                                run.state === "succeeded" ? "success" : "default"
                                            }
                                        />
                                    </Stack>
                                    <Typography variant="caption" color="text.secondary">
                                        {run.programKind} · preset {run.presetId}/
                                        {run.presetRevision} · due{" "}
                                        {new Date(run.cursorDueAtMs).toISOString()}
                                    </Typography>
                                </Box>
                            ))}
                            {automationRuns.length === 0 && (
                                <Typography variant="body2" color="text.secondary">
                                    No scheduled runs have been created.
                                </Typography>
                            )}
                        </Stack>
                    </>
                )}
            </ItemCard>

            <Box sx={{ mt: 2 }}>
                {intents.length === 0 ? (
                    <Typography color="text.secondary" variant="body2">
                        {authenticated
                            ? "No operator intents."
                            : "No authenticated intent snapshot loaded."}
                    </Typography>
                ) : intents.length <= 10 ? (
                    <Stack spacing={1.25}>
                        {intents.map((intent) => (
                            <ItemCard key={intent.operatorIntentId}>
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
                                            {intent.intentKind}
                                        </Typography>
                                        <Typography
                                            variant="caption"
                                            color="text.secondary"
                                            sx={{ display: "block", overflowWrap: "anywhere" }}
                                        >
                                            {intent.operatorIntentId} · schema {intent.intentSchema}{" "}
                                            · {intent.submittedBy}
                                        </Typography>
                                    </Box>
                                    <Chip
                                        label={intent.state}
                                        color={stateColor(intent.state)}
                                        size="small"
                                    />
                                </Stack>
                                <Typography variant="body2" sx={{ mt: 1 }}>
                                    {intent.auditReason}
                                </Typography>
                            </ItemCard>
                        ))}
                    </Stack>
                ) : (
                    <Accordion
                        disableGutters
                        elevation={0}
                        defaultExpanded={false}
                        sx={{
                            border: "1px solid",
                            borderColor: "divider",
                            borderRadius: "12px !important",
                            overflow: "hidden",
                            bgcolor: "transparent",
                            "&::before": { display: "none" },
                        }}
                    >
                        <AccordionSummary expandIcon={<ExpandMoreRoundedIcon />}>
                            <Box sx={{ flex: 1 }}>
                                <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                    Audited intent history
                                </Typography>
                                <Typography variant="caption" color="text.secondary">
                                    Tap to expand recent operator intents
                                </Typography>
                            </Box>
                            <Chip label={intents.length} size="small" sx={{ mr: 1 }} />
                        </AccordionSummary>
                        <AccordionDetails>
                            <Stack spacing={1.25}>
                                {intents.map((intent) => (
                                    <ItemCard key={intent.operatorIntentId}>
                                        <Stack
                                            direction="row"
                                            spacing={1}
                                            sx={{
                                                alignItems: "flex-start",
                                                justifyContent: "space-between",
                                            }}
                                        >
                                            <Box sx={{ minWidth: 0, flex: 1 }}>
                                                <Typography
                                                    variant="body2"
                                                    sx={{ fontWeight: 600 }}
                                                >
                                                    {intent.intentKind}
                                                </Typography>
                                                <Typography
                                                    variant="caption"
                                                    color="text.secondary"
                                                    sx={{
                                                        display: "block",
                                                        overflowWrap: "anywhere",
                                                    }}
                                                >
                                                    {intent.operatorIntentId} · schema{" "}
                                                    {intent.intentSchema} · {intent.submittedBy}
                                                </Typography>
                                            </Box>
                                            <Chip
                                                label={intent.state}
                                                color={stateColor(intent.state)}
                                                size="small"
                                            />
                                        </Stack>
                                        <Typography variant="body2" sx={{ mt: 1 }}>
                                            {intent.auditReason}
                                        </Typography>
                                    </ItemCard>
                                ))}
                            </Stack>
                        </AccordionDetails>
                    </Accordion>
                )}
            </Box>
        </SectionCard>
    );
}
