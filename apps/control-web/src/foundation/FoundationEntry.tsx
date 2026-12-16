import ArrowForwardRoundedIcon from "@mui/icons-material/ArrowForwardRounded";
import ExploreOutlinedIcon from "@mui/icons-material/ExploreOutlined";
import {
    Box,
    Button,
    Chip,
    CircularProgress,
    Divider,
    Paper,
    Stack,
    Typography,
} from "@mui/material";
import { lazy, Suspense } from "react";
import { oidcProviderName } from "../auth/mode";
import { CarrackMark } from "../brand/CarrackLogo";
import { OceanBackdrop } from "../brand/OceanBackdrop";

// Keep provider-specific sign-in UI out of the landing preload graph. The
// form is needed only after the browser has inspected the operator session.
const OidcLoginForm = lazy(async () => {
    const module = await import("../auth/OidcLoginForm");
    return { default: module.OidcLoginForm };
});

interface FoundationEntryProps {
    readonly authentication: "preview" | "loading" | "oidc";
    readonly onEnter: () => void;
}

export function FoundationEntry({ authentication, onEnter }: FoundationEntryProps) {
    return (
        <Box
            component="main"
            sx={{
                minHeight: "100vh",
                "@supports (height: 100dvh)": { minHeight: "100dvh" },
                display: "grid",
                placeItems: "center",
                pl: "max(16px, env(safe-area-inset-left))",
                pr: "max(16px, env(safe-area-inset-right))",
                pt: "calc(32px + env(safe-area-inset-top))",
                pb: "calc(32px + env(safe-area-inset-bottom))",
                position: "relative",
                overflow: "hidden",
            }}
        >
            <OceanBackdrop />
            <Paper
                elevation={0}
                sx={{
                    width: "100%",
                    maxWidth: 440,
                    p: { xs: 2.5, sm: 3.5 },
                    position: "relative",
                    zIndex: 1,
                    overflow: "hidden",
                    color: "text.primary",
                    bgcolor: "background.paper",
                    border: "1px solid",
                    borderColor: "divider",
                    boxShadow: "0 30px 90px rgba(0, 7, 16, 0.46)",
                    backdropFilter: "blur(18px) saturate(118%)",
                }}
            >
                <Stack spacing={2.5}>
                    <Box>
                        <Stack
                            direction="row"
                            sx={{ alignItems: "center", justifyContent: "space-between", gap: 2 }}
                        >
                            <Stack direction="row" spacing={1.25} sx={{ alignItems: "center" }}>
                                <CarrackMark width={40} height={40} title="Carrack" />
                                <Box>
                                    <Typography
                                        variant="overline"
                                        sx={{
                                            display: "block",
                                            color: "primary.main",
                                            fontWeight: 700,
                                            letterSpacing: "0.14em",
                                            lineHeight: 1.15,
                                        }}
                                    >
                                        CARRACK
                                    </Typography>
                                    <Typography
                                        variant="caption"
                                        sx={{ color: "text.secondary", letterSpacing: "0.04em" }}
                                    >
                                        DATA CONTROL PLANE
                                    </Typography>
                                </Box>
                            </Stack>
                            <Chip
                                label="FOUNDATION"
                                size="small"
                                color="primary"
                                sx={{ fontWeight: 600 }}
                            />
                        </Stack>
                        <Typography
                            variant="h3"
                            component="h1"
                            sx={{ mt: 3, fontSize: { xs: "1.85rem", sm: "2.35rem" } }}
                        >
                            Bring data safely ashore.
                        </Typography>
                        <Typography
                            variant="body2"
                            sx={{ mt: 1.25, color: "text.secondary", lineHeight: 1.55 }}
                        >
                            One operational surface for source acquisition, verified raw staging,
                            deterministic transformations, and durable materialization.
                        </Typography>
                    </Box>

                    {authentication === "oidc" ? (
                        <Stack spacing={2.5}>
                            <Box>
                                <Typography
                                    variant="overline"
                                    sx={{ color: "primary.main", fontWeight: 600 }}
                                >
                                    Operator access
                                </Typography>
                                <Typography component="h2" variant="h5">
                                    Enter the control plane
                                </Typography>
                                <Typography
                                    sx={{ mt: 0.75, color: "text.secondary", lineHeight: 1.55 }}
                                >
                                    {oidcProviderName()} verifies your identity. Carrack issues and
                                    enforces its own revocable operator session.
                                </Typography>
                            </Box>
                            <Divider />
                            <Suspense fallback={<CircularProgress size={28} />}>
                                <OidcLoginForm />
                            </Suspense>
                        </Stack>
                    ) : authentication === "loading" ? (
                        <Stack sx={{ alignItems: "center", py: 3 }} spacing={1.5}>
                            <CircularProgress size={28} />
                            <Typography variant="body2" sx={{ color: "text.secondary" }}>
                                Checking Carrack operator session…
                            </Typography>
                        </Stack>
                    ) : (
                        <>
                            <Paper
                                variant="outlined"
                                sx={{
                                    p: 2,
                                    bgcolor: "action.hover",
                                    borderColor: "divider",
                                }}
                            >
                                <Stack direction="row" spacing={1.5} sx={{ alignItems: "center" }}>
                                    <ExploreOutlinedIcon sx={{ color: "#087fa6" }} />
                                    <Box>
                                        <Typography variant="body2" sx={{ fontWeight: 600 }}>
                                            Control plane preview
                                        </Typography>
                                        <Typography
                                            variant="body2"
                                            sx={{ color: "text.secondary" }}
                                        >
                                            Brand and navigation shell only. Authentication remains
                                            disabled in this build.
                                        </Typography>
                                    </Box>
                                </Stack>
                            </Paper>
                            <Button
                                type="button"
                                variant="contained"
                                size="large"
                                endIcon={<ArrowForwardRoundedIcon />}
                                onClick={onEnter}
                                sx={{
                                    minHeight: 50,
                                    background: "linear-gradient(110deg, #087fa6, #256cf0)",
                                    boxShadow: "0 10px 24px rgba(14, 104, 181, 0.27)",
                                    "&:hover": {
                                        background: "linear-gradient(110deg, #076f91, #1f5fd6)",
                                        boxShadow: "0 12px 28px rgba(14, 104, 181, 0.36)",
                                    },
                                }}
                            >
                                Open foundation preview
                            </Button>
                        </>
                    )}
                    <Typography
                        variant="caption"
                        sx={{
                            color: "text.secondary",
                            textAlign: "center",
                            letterSpacing: "0.02em",
                        }}
                    >
                        {authentication === "oidc"
                            ? `${oidcProviderName()} identity · Carrack authorization · Revocable session`
                            : "Source-aware · Evidence-led · Transport-neutral"}
                    </Typography>
                </Stack>
            </Paper>
        </Box>
    );
}
