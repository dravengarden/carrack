import { Box, ButtonBase, Chip, Paper, Stack, Typography } from "@mui/material";
import type { ReactNode } from "react";

export interface SubTabOption<T extends string> {
    readonly id: T;
    readonly label: string;
    readonly badge?: number | string;
    readonly badgeTone?: "default" | "error" | "warning" | "success" | "primary";
}

export function SubViewTabs<T extends string>({
    value,
    options,
    onChange,
    ariaLabel,
}: {
    readonly value: T;
    readonly options: readonly SubTabOption<T>[];
    readonly onChange: (next: T) => void;
    readonly ariaLabel: string;
}) {
    return (
        <Box
            role="tablist"
            aria-label={ariaLabel}
            sx={{
                display: "grid",
                gridTemplateColumns: `repeat(${options.length}, minmax(0, 1fr))`,
                gap: "3px",
                p: "3px",
                borderRadius: "10px",
                bgcolor: (theme) =>
                    theme.palette.mode === "dark"
                        ? "rgba(255, 255, 255, 0.04)"
                        : "rgba(15, 45, 62, 0.05)",
                border: "1px solid",
                borderColor: "divider",
                width: "100%",
                minWidth: 0,
            }}
        >
            {options.map((option) => {
                const selected = option.id === value;
                return (
                    <ButtonBase
                        key={option.id}
                        role="tab"
                        aria-selected={selected}
                        onClick={() => onChange(option.id)}
                        sx={{
                            minHeight: 34,
                            px: { xs: 0.5, sm: 1.25 },
                            py: 0.5,
                            borderRadius: "7px",
                            display: "flex",
                            alignItems: "center",
                            justifyContent: "center",
                            gap: 0.5,
                            minWidth: 0,
                            bgcolor: selected ? "background.paper" : "transparent",
                            color: selected ? "text.primary" : "text.secondary",
                            boxShadow: selected
                                ? (theme) =>
                                      theme.palette.mode === "dark"
                                          ? "0 1px 2px rgba(0, 0, 0, 0.4), inset 0 0 0 1px rgba(176, 214, 228, 0.14)"
                                          : "0 1px 2px rgba(15, 45, 62, 0.08), inset 0 0 0 1px rgba(15, 45, 62, 0.08)"
                                : "none",
                            transition: "background-color 120ms ease, color 120ms ease",
                            "&:focus-visible": {
                                outline: "2px solid",
                                outlineColor: "primary.main",
                                outlineOffset: 1,
                            },
                        }}
                    >
                        <Typography
                            component="span"
                            noWrap
                            sx={{
                                fontSize: { xs: "0.74rem", sm: "0.78rem" },
                                fontWeight: selected ? 600 : 500,
                                lineHeight: 1.2,
                            }}
                        >
                            {option.label}
                        </Typography>
                        {option.badge !== undefined && option.badge !== 0 && (
                            <Box
                                component="span"
                                sx={{
                                    px: "5px",
                                    minWidth: 16,
                                    height: 16,
                                    borderRadius: "5px",
                                    display: "inline-flex",
                                    alignItems: "center",
                                    justifyContent: "center",
                                    fontSize: "0.625rem",
                                    fontWeight: 600,
                                    fontVariantNumeric: "tabular-nums",
                                    flexShrink: 0,
                                    bgcolor:
                                        option.badgeTone === "error"
                                            ? "rgba(239, 68, 68, 0.18)"
                                            : option.badgeTone === "warning"
                                              ? "rgba(245, 158, 11, 0.18)"
                                              : selected
                                                ? "rgba(88, 201, 232, 0.16)"
                                                : "action.selected",
                                    color:
                                        option.badgeTone === "error"
                                            ? "error.main"
                                            : option.badgeTone === "warning"
                                              ? "warning.main"
                                              : selected
                                                ? "primary.main"
                                                : "text.secondary",
                                }}
                            >
                                {option.badge}
                            </Box>
                        )}
                    </ButtonBase>
                );
            })}
        </Box>
    );
}

export function SectionCard({
    icon,
    overline,
    title,
    subtitle,
    badge,
    action,
    children,
}: {
    readonly icon: ReactNode;
    readonly overline: string;
    readonly title: string;
    readonly subtitle?: string;
    readonly badge?: number | string;
    readonly action?: ReactNode;
    readonly children: ReactNode;
}) {
    return (
        <Paper
            variant="outlined"
            sx={{
                minWidth: 0,
                maxWidth: "100%",
                p: { xs: 1.5, sm: 2 },
                borderRadius: "12px",
                bgcolor: "background.paper",
            }}
        >
            <Stack direction="row" spacing={1} sx={{ alignItems: "center", minWidth: 0 }}>
                <Box
                    sx={{
                        width: 28,
                        height: 28,
                        borderRadius: "7px",
                        display: "grid",
                        placeItems: "center",
                        flexShrink: 0,
                        bgcolor: (theme) =>
                            theme.palette.mode === "dark"
                                ? "rgba(88, 201, 232, 0.11)"
                                : "rgba(8, 127, 166, 0.08)",
                        color: "primary.main",
                        "& svg": { fontSize: 16 },
                    }}
                >
                    {icon}
                </Box>
                <Box sx={{ minWidth: 0, flex: 1 }}>
                    <Typography
                        variant="overline"
                        sx={{ color: "text.secondary", display: "block", lineHeight: 1.15 }}
                    >
                        {overline}
                    </Typography>
                    <Typography variant="h4" component="h2" sx={{ overflowWrap: "anywhere" }}>
                        {title}
                    </Typography>
                </Box>
                {badge !== undefined && (
                    <Chip
                        label={badge}
                        size="small"
                        sx={{ flexShrink: 0, fontVariantNumeric: "tabular-nums" }}
                    />
                )}
                {action}
            </Stack>
            {subtitle !== undefined && (
                <Typography
                    variant="caption"
                    color="text.secondary"
                    sx={{ display: "block", mt: 0.75, lineHeight: 1.4 }}
                >
                    {subtitle}
                </Typography>
            )}
            <Box sx={{ mt: 1.5 }}>{children}</Box>
        </Paper>
    );
}

export function ItemCard({
    children,
    tone = "default",
}: {
    readonly children: ReactNode;
    readonly tone?: "default" | "attention" | "error";
}) {
    return (
        <Box
            sx={{
                minWidth: 0,
                maxWidth: "100%",
                p: { xs: 1.25, sm: 1.5 },
                borderRadius: "8px",
                border: "1px solid",
                borderColor:
                    tone === "error"
                        ? "rgba(239, 68, 68, 0.28)"
                        : tone === "attention"
                          ? "rgba(245, 158, 11, 0.28)"
                          : "divider",
                bgcolor: (theme) =>
                    tone === "error"
                        ? theme.palette.mode === "dark"
                            ? "rgba(239, 68, 68, 0.06)"
                            : "rgba(220, 38, 38, 0.035)"
                        : theme.palette.mode === "dark"
                          ? "rgba(255, 255, 255, 0.02)"
                          : "rgba(15, 45, 62, 0.018)",
            }}
        >
            {children}
        </Box>
    );
}

export function StatCell({
    label,
    value,
    detail,
    color,
}: {
    readonly label: string;
    readonly value: ReactNode;
    readonly detail?: ReactNode;
    readonly color?: string;
}) {
    return (
        <Box sx={{ minWidth: 0 }}>
            <Typography
                variant="caption"
                color="text.secondary"
                sx={{ display: "block", fontSize: "0.66rem", fontWeight: 500, lineHeight: 1.2 }}
            >
                {label}
            </Typography>
            <Typography
                component="div"
                variant="body2"
                sx={{
                    mt: 0.2,
                    fontSize: "0.75rem",
                    fontWeight: 500,
                    fontVariantNumeric: "tabular-nums",
                    overflowWrap: "anywhere",
                    color,
                }}
            >
                {value}
            </Typography>
            {detail !== undefined && (
                <Typography
                    variant="caption"
                    color="text.secondary"
                    sx={{
                        display: "block",
                        mt: 0.1,
                        fontSize: "0.67rem",
                        fontVariantNumeric: "tabular-nums",
                        overflowWrap: "anywhere",
                        lineHeight: 1.3,
                    }}
                >
                    {detail}
                </Typography>
            )}
        </Box>
    );
}

export function FilterPills<T extends string>({
    value,
    options,
    onChange,
    ariaLabel,
}: {
    readonly value: T;
    readonly options: readonly { readonly id: T; readonly label: string }[];
    readonly onChange: (next: T) => void;
    readonly ariaLabel: string;
}) {
    return (
        <Stack
            direction="row"
            spacing={0.75}
            useFlexGap
            role="group"
            aria-label={ariaLabel}
            sx={{ flexWrap: "wrap", mb: 1.25 }}
        >
            {options.map((option) => {
                const selected = option.id === value;
                return (
                    <Chip
                        key={option.id}
                        label={option.label}
                        size="small"
                        clickable
                        onClick={() => onChange(option.id)}
                        color={selected ? "primary" : "default"}
                        variant={selected ? "filled" : "outlined"}
                        sx={{ height: 26, fontSize: "0.72rem", fontWeight: selected ? 600 : 500 }}
                    />
                );
            })}
        </Stack>
    );
}
