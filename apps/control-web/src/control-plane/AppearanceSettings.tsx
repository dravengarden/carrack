import BrightnessAutoRoundedIcon from "@mui/icons-material/BrightnessAutoRounded";
import DarkModeRoundedIcon from "@mui/icons-material/DarkModeRounded";
import LightModeRoundedIcon from "@mui/icons-material/LightModeRounded";
import { Box, Paper, Stack, ToggleButton, ToggleButtonGroup, Typography } from "@mui/material";
import { useColorScheme } from "@mui/material/styles";
import type { ReactNode } from "react";

type AppearanceMode = "light" | "dark" | "system";

const options: readonly {
    mode: AppearanceMode;
    label: string;
    icon: ReactNode;
}[] = [
    { mode: "light", label: "Light", icon: <LightModeRoundedIcon /> },
    { mode: "dark", label: "Dark", icon: <DarkModeRoundedIcon /> },
    { mode: "system", label: "Auto", icon: <BrightnessAutoRoundedIcon /> },
];

export function AppearanceSettings() {
    const { mode, setMode, systemMode } = useColorScheme();
    const selectedMode = mode ?? "system";
    const effectiveMode = selectedMode === "system" ? systemMode : selectedMode;

    return (
        <Paper
            variant="outlined"
            sx={{ width: "100%", minWidth: 0, maxWidth: "100%", p: { xs: 1.5, sm: 2 } }}
        >
            <Stack spacing={1.5} sx={{ minWidth: 0 }}>
                <Box sx={{ minWidth: 0 }}>
                    <Typography
                        variant="overline"
                        sx={{ color: "text.secondary", display: "block", lineHeight: 1.15 }}
                    >
                        DISPLAY
                    </Typography>
                    <Typography variant="h4" component="h2">
                        Appearance
                    </Typography>
                    <Typography
                        variant="caption"
                        color="text.secondary"
                        sx={{ display: "block", mt: 0.35, overflowWrap: "anywhere" }}
                    >
                        Choose a fixed theme or follow this device automatically.
                    </Typography>
                </Box>

                <ToggleButtonGroup
                    exclusive
                    fullWidth
                    value={selectedMode}
                    aria-label="Appearance mode"
                    onChange={(_event, nextMode: AppearanceMode | null) => {
                        if (nextMode !== null) setMode(nextMode);
                    }}
                    sx={{
                        width: "100%",
                        minWidth: 0,
                        maxWidth: "100%",
                        overflow: "hidden",
                        "& .MuiToggleButton-root": {
                            flex: "1 1 0",
                            width: 0,
                            minWidth: 0,
                            minHeight: 36,
                            gap: 0.65,
                            px: { xs: 0.75, sm: 1.25 },
                            fontSize: "0.78rem",
                            fontWeight: 600,
                            textTransform: "none",
                        },
                        "& .MuiSvgIcon-root": { flexShrink: 0, fontSize: "1rem" },
                        "@media (max-width: 359.95px)": {
                            "& .MuiToggleButton-root": {
                                flexDirection: "column",
                                gap: 0.25,
                                px: 0.25,
                            },
                            "& .MuiSvgIcon-root": { fontSize: "1rem" },
                        },
                    }}
                >
                    {options.map((option) => (
                        <ToggleButton
                            key={option.mode}
                            value={option.mode}
                            aria-label={option.label}
                        >
                            {option.icon}
                            {option.label}
                        </ToggleButton>
                    ))}
                </ToggleButtonGroup>

                <Typography variant="caption" color="text.secondary">
                    {selectedMode === "system"
                        ? `Auto is following the device${effectiveMode === undefined ? "" : ` (${effectiveMode})`}.`
                        : `${selectedMode === "light" ? "Light" : "Dark"} stays selected on this device.`}
                </Typography>
            </Stack>
        </Paper>
    );
}
