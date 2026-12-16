import { createTheme } from "@mui/material/styles";

const isTouchOnly = typeof window !== "undefined" && window.matchMedia("(hover: none)").matches;

export const carrackDarkPalette = {
    primary: { main: "#58c9e8" },
    secondary: { main: "#82aaff" },
    background: { default: "#071219", paper: "#0d1c25" },
    text: { primary: "#e7f1f5", secondary: "#8aa4b0" },
    divider: "rgba(176, 214, 228, 0.11)",
} as const;

export const carrackTheme = createTheme({
    cssVariables: { colorSchemeSelector: "data-mui-color-scheme" },
    colorSchemes: {
        light: {
            palette: {
                primary: { main: "#087fa6" },
                secondary: { main: "#256cf0" },
                background: { default: "#f2f5f7", paper: "#ffffff" },
                text: { primary: "#0f222e", secondary: "#586e7a" },
                divider: "rgba(15, 45, 62, 0.09)",
            },
        },
        dark: {
            palette: carrackDarkPalette,
        },
    },
    shape: { borderRadius: 10 },
    typography: {
        fontFamily:
            '-apple-system, BlinkMacSystemFont, "SF Pro Text", "SF Pro Display", "Segoe UI", system-ui, sans-serif',
        fontSize: 13,
        h3: {
            fontSize: "clamp(1.35rem, 3.8vw, 1.9rem)",
            fontWeight: 700,
            letterSpacing: "-0.025em",
            lineHeight: 1.18,
        },
        h4: {
            fontSize: "clamp(0.95rem, 2.2vw, 1.0625rem)",
            fontWeight: 600,
            letterSpacing: "-0.015em",
            lineHeight: 1.25,
        },
        h5: {
            fontSize: "clamp(0.875rem, 1.8vw, 0.95rem)",
            fontWeight: 600,
            letterSpacing: "-0.01em",
            lineHeight: 1.3,
        },
        h6: {
            fontSize: "0.875rem",
            fontWeight: 600,
            letterSpacing: "-0.01em",
            lineHeight: 1.25,
        },
        subtitle1: {
            fontSize: "0.8125rem",
            fontWeight: 600,
            lineHeight: 1.3,
        },
        subtitle2: {
            fontSize: "0.75rem",
            fontWeight: 600,
            lineHeight: 1.3,
        },
        body1: {
            fontSize: "0.8125rem",
            lineHeight: 1.45,
        },
        body2: {
            fontSize: "0.76rem",
            lineHeight: 1.4,
        },
        caption: {
            fontSize: "0.7rem",
            lineHeight: 1.35,
        },
        overline: {
            fontSize: "0.625rem",
            fontWeight: 600,
            letterSpacing: "0.06em",
            lineHeight: 1.35,
        },
        button: {
            fontSize: "0.78rem",
            fontWeight: 600,
            textTransform: "none",
            letterSpacing: "-0.005em",
        },
    },
    components: {
        MuiCssBaseline: {
            styleOverrides: {
                ":root": {
                    "--carrack-top-clearance": "env(safe-area-inset-top, 0px)",
                    "--carrack-bottom-clearance": "env(safe-area-inset-bottom, 0px)",
                    "--carrack-min-height": "100dvh",
                },
                "@media (display-mode: standalone) and (any-pointer: coarse)": {
                    ":root": {
                        // iOS 26+ standalone WebKit feathers a Liquid Glass top blur
                        // ~24px past safe-area-inset-top. A 16px top offset plus a
                        // 44px toolbar (60px total) matches Stormbird's header rhythm
                        // while placing icons and text cleanly below the blur band.
                        "--carrack-top-clearance": "calc(env(safe-area-inset-top, 0px) + 16px)",
                        // Under status-bar-style=default WebKit may report a 0px
                        // safe-area-inset-bottom even over the Home Indicator region;
                        // floor to 22px so tab labels sit cleanly above the indicator.
                        "--carrack-bottom-clearance": "max(env(safe-area-inset-bottom, 0px), 22px)",
                        // iOS 26 standalone WebKit sizes 100%/100dvh shorter than the
                        // physical screen on non-scrolling documents (~59pt deficit),
                        // floating bottom bars above the bottom edge. Ensuring the
                        // shell exceeds that clipped viewport height snaps
                        // position:fixed bottom:0 flush even on short/loading views.
                        "--carrack-min-height":
                            "calc(100dvh + max(env(safe-area-inset-top, 0px), 64px))",
                    },
                },
                'html[data-carrack-standalone="true"]': {
                    "--carrack-top-clearance": "calc(env(safe-area-inset-top, 0px) + 16px)",
                    "--carrack-bottom-clearance": "max(env(safe-area-inset-bottom, 0px), 22px)",
                    "--carrack-min-height":
                        "calc(100dvh + max(env(safe-area-inset-top, 0px), 64px))",
                },
                html: {
                    minHeight: "100%",
                    backgroundColor: "var(--mui-palette-background-paper)",
                    overflowX: "clip",
                    WebkitTextSizeAdjust: "100%",
                    WebkitFontSmoothing: "antialiased",
                    MozOsxFontSmoothing: "grayscale",
                    textRendering: "optimizeLegibility",
                },
                body: {
                    minHeight: "100%",
                    backgroundColor: "var(--mui-palette-background-paper)",
                    overflowX: "clip",
                    overscrollBehaviorY: "none",
                    WebkitTapHighlightColor: "transparent",
                },
                "#root": {
                    minHeight: "100%",
                    backgroundColor: "var(--mui-palette-background-paper)",
                    overflowX: "clip",
                },
            },
        },
        MuiButton: {
            styleOverrides: {
                root: {
                    borderRadius: "8px",
                    minHeight: 36,
                    padding: "6px 12px",
                },
                sizeSmall: {
                    minHeight: 32,
                    padding: "4px 10px",
                    fontSize: "0.75rem",
                },
            },
        },
        MuiChip: {
            styleOverrides: {
                root: {
                    borderRadius: "6px",
                    fontWeight: 500,
                    fontVariantNumeric: "tabular-nums",
                    border: "1px solid transparent",
                    variants: [
                        {
                            props: { color: "default" },
                            style: ({ theme }) => ({
                                backgroundColor: "rgba(15, 45, 62, 0.06)",
                                color: theme.palette.text.secondary,
                                ...theme.applyStyles("dark", {
                                    backgroundColor: "rgba(176, 214, 228, 0.1)",
                                }),
                            }),
                        },
                        {
                            props: { color: "primary" },
                            style: ({ theme }) => ({
                                backgroundColor: "rgba(8, 127, 166, 0.11)",
                                color: "#076a8c",
                                ...theme.applyStyles("dark", {
                                    backgroundColor: "rgba(88, 201, 232, 0.16)",
                                    color: "#7dd8f0",
                                }),
                            }),
                        },
                        {
                            props: { color: "success" },
                            style: ({ theme }) => ({
                                backgroundColor: "rgba(22, 163, 74, 0.11)",
                                color: "#15803d",
                                ...theme.applyStyles("dark", {
                                    backgroundColor: "rgba(34, 197, 94, 0.15)",
                                    color: "#86efac",
                                }),
                            }),
                        },
                        {
                            props: { color: "warning" },
                            style: ({ theme }) => ({
                                backgroundColor: "rgba(217, 119, 6, 0.11)",
                                color: "#b45309",
                                ...theme.applyStyles("dark", {
                                    backgroundColor: "rgba(245, 158, 11, 0.16)",
                                    color: "#fcd34d",
                                }),
                            }),
                        },
                        {
                            props: { color: "error" },
                            style: ({ theme }) => ({
                                backgroundColor: "rgba(220, 38, 38, 0.1)",
                                color: "#b91c1c",
                                ...theme.applyStyles("dark", {
                                    backgroundColor: "rgba(239, 68, 68, 0.17)",
                                    color: "#fca5a5",
                                }),
                            }),
                        },
                        {
                            props: { variant: "outlined" },
                            style: {
                                borderColor: "transparent",
                            },
                        },
                    ],
                },
                sizeSmall: {
                    height: 20,
                    fontSize: "0.68rem",
                    "& .MuiChip-label": {
                        paddingLeft: 7,
                        paddingRight: 7,
                    },
                },
            },
        },
        MuiInputBase: {
            styleOverrides: {
                root: {
                    fontSize: "0.8125rem",
                    lineHeight: 1.35,
                },
                input: {
                    fontSize: "0.8125rem",
                    lineHeight: 1.35,
                    // Keep the 16px iOS auto-zoom floor strictly on real editable
                    // text inputs/textareas on touch devices, never on Select comboboxes.
                    "@media (pointer: coarse)": {
                        "input&, textarea&": {
                            fontSize: "1rem",
                        },
                    },
                },
            },
        },
        MuiOutlinedInput: {
            styleOverrides: {
                root: {
                    borderRadius: "8px",
                    fontSize: "0.8125rem",
                },
                sizeSmall: {
                    "& .MuiOutlinedInput-input": {
                        paddingTop: "7px",
                        paddingBottom: "7px",
                    },
                },
            },
        },
        MuiSelect: {
            styleOverrides: {
                select: {
                    fontSize: "0.8125rem",
                    lineHeight: 1.35,
                    minHeight: "unset",
                },
            },
        },
        MuiInputLabel: {
            styleOverrides: {
                root: {
                    fontSize: "0.8125rem",
                },
                shrink: {
                    fontSize: "0.75rem",
                },
            },
        },
        MuiMenuItem: {
            styleOverrides: {
                root: {
                    fontSize: "0.8125rem",
                    lineHeight: 1.35,
                    minHeight: 36,
                },
            },
        },
        MuiListItemText: {
            styleOverrides: {
                primary: {
                    fontSize: "0.8125rem",
                    fontWeight: 500,
                    lineHeight: 1.35,
                },
                secondary: {
                    fontSize: "0.72rem",
                    lineHeight: 1.35,
                },
            },
        },
        MuiAlert: {
            styleOverrides: {
                root: {
                    borderRadius: "8px",
                    fontSize: "0.76rem",
                    lineHeight: 1.4,
                    padding: "6px 12px",
                    alignItems: "center",
                },
                icon: {
                    fontSize: "1.1rem",
                    padding: "2px 0",
                    marginRight: "8px",
                },
                message: {
                    padding: "2px 0",
                },
            },
        },
        MuiDialogTitle: {
            styleOverrides: {
                root: {
                    fontSize: "0.95rem",
                    fontWeight: 600,
                    padding: "14px 18px 8px",
                },
            },
        },
        MuiToggleButton: {
            styleOverrides: {
                root: {
                    fontSize: "0.78rem",
                    fontWeight: 600,
                    textTransform: "none",
                    padding: "6px 10px",
                },
            },
        },
        MuiAccordionSummary: {
            styleOverrides: {
                root: {
                    minHeight: 44,
                    paddingLeft: 14,
                    paddingRight: 14,
                },
                content: {
                    marginTop: 10,
                    marginBottom: 10,
                },
            },
        },
        MuiPaper: {
            styleOverrides: {
                root: { backgroundImage: "none" },
                rounded: { borderRadius: "12px" },
                outlined: { borderColor: "var(--mui-palette-divider)" },
            },
        },
        MuiDialog: {
            defaultProps: { fullWidth: true, maxWidth: "sm" },
        },
        ...(isTouchOnly
            ? {
                  MuiTooltip: {
                      defaultProps: {
                          disableFocusListener: true,
                          disableHoverListener: true,
                          disableTouchListener: true,
                      },
                  },
              }
            : {}),
    },
});
