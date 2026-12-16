import { Box, CircularProgress, Stack, Typography } from "@mui/material";
import { lazy, Suspense, useCallback, useEffect, useState } from "react";
import { clearPendingPwaHandoff } from "./auth/oidcPwaHandoff";
import { oidcLoginEnabled } from "./auth/mode";
import { inspectBrowserSession, logoutBrowserSession } from "./auth/session";
import { FoundationEntry } from "./foundation/FoundationEntry";

// The operational surface is substantially larger than the public foundation
// entry. Do not make a first-time or signed-out visitor download every control
// view; load it only after Carrack has admitted the session (or preview entry).
const ControlPlaneShell = lazy(async () => {
    const module = await import("./control-plane/ControlPlaneShell");
    return { default: module.ControlPlaneShell };
});

function ControlPlaneLoading() {
    return (
        <Box
            role="status"
            sx={{
                minHeight: "100vh",
                "@supports (height: 100dvh)": { minHeight: "100dvh" },
                display: "grid",
                placeItems: "center",
                bgcolor: "background.default",
            }}
        >
            <Stack spacing={1.5} sx={{ alignItems: "center" }}>
                <CircularProgress size={30} />
                <Typography color="text.secondary">Opening the control plane…</Typography>
            </Stack>
        </Box>
    );
}

export function App() {
    const usesOidc = oidcLoginEnabled();
    const [entered, setEntered] = useState<boolean | null>(usesOidc ? null : false);
    const [loggingOut, setLoggingOut] = useState(false);
    const [logoutError, setLogoutError] = useState<string | undefined>();

    useEffect(() => {
        if (!usesOidc) return;
        const controller = new AbortController();
        const inspectSession = async (): Promise<void> => {
            try {
                setEntered(await inspectBrowserSession(controller.signal));
            } catch {
                if (!controller.signal.aborted) setEntered(false);
            }
        };
        void inspectSession();
        return (): void => controller.abort();
    }, [usesOidc]);

    const exit = async (): Promise<void> => {
        if (!usesOidc) {
            setEntered(false);
            return;
        }
        setLoggingOut(true);
        setLogoutError(undefined);
        try {
            await logoutBrowserSession();
            clearPendingPwaHandoff();
            setEntered(false);
        } catch {
            setLogoutError("Session logout failed. Carrack kept the control plane open.");
        } finally {
            setLoggingOut(false);
        }
    };
    const authenticationLost = useCallback((): void => {
        if (usesOidc) {
            clearPendingPwaHandoff();
            setEntered(false);
        }
    }, [usesOidc]);

    return entered === true ? (
        <Suspense fallback={<ControlPlaneLoading />}>
            <ControlPlaneShell
                browserSessionAuthenticated={usesOidc}
                onExit={exit}
                onAuthenticationLost={authenticationLost}
                exiting={loggingOut}
                exitError={logoutError}
            />
        </Suspense>
    ) : (
        <FoundationEntry
            authentication={usesOidc ? (entered === null ? "loading" : "oidc") : "preview"}
            onEnter={() => setEntered(true)}
        />
    );
}
