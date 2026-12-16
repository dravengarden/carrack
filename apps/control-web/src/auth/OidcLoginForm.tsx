import FingerprintRoundedIcon from "@mui/icons-material/FingerprintRounded";
import ShieldOutlinedIcon from "@mui/icons-material/ShieldOutlined";
import { Alert, Button, CircularProgress, Stack, Typography } from "@mui/material";
import { type JSX, useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
    oidcAuthPrefix,
    oidcErrorParam,
    oidcPasskeyEnabled,
    oidcProviderName,
    oidcPwaHandoffEnabled,
} from "./mode";
import {
    browserSupportsPasskey,
    formatPasskeyDiagnostic,
    type PasskeyOptionsResponse,
    preparePasskeyRequestOptions,
    serializePasskeyAssertion,
} from "./oidcPasskey";
import {
    buildPwaStartUrl,
    clearPendingPwaHandoff,
    exchangePwaHandoff,
    isStandalonePwa,
    loadPendingPwaHandoff,
    type PendingPwaHandoff,
    type PreparedPwaHandoff,
    preparePwaHandoff,
    savePendingPwaHandoff,
} from "./oidcPwaHandoff";

type OidcErrorCode = "denied" | "cancelled" | "expired" | "failed";
type PasskeyState = "idle" | "ready" | "unavailable" | "busy";

const EXCHANGE_CHECK_MS = 2000;
const START_RACE_GRACE_MS = 15_000;

function errorCopy(
    code: OidcErrorCode,
    providerName: string,
): {
    severity: "warning" | "error";
    message: string;
} {
    switch (code) {
        case "denied":
            return {
                severity: "error",
                message: `The ${providerName} sign-in was denied. Start a new sign-in when ready.`,
            };
        case "cancelled":
            return {
                severity: "warning",
                message: `The ${providerName} sign-in was cancelled. Start a new sign-in to continue.`,
            };
        case "expired":
            return {
                severity: "warning",
                message: `This sign-in request expired. Start a new ${providerName} sign-in.`,
            };
        case "failed":
            return {
                severity: "error",
                message: `${providerName} sign-in could not be completed. Try again.`,
            };
    }
}

function readInitialError(): OidcErrorCode | null {
    if (typeof window === "undefined") return null;
    const value = new URLSearchParams(window.location.search).get(oidcErrorParam());
    if (value === "denied" || value === "cancelled" || value === "expired" || value === "failed") {
        return value;
    }
    return null;
}

export function OidcLoginForm(): JSX.Element {
    const providerName = oidcProviderName();
    const authPrefix = oidcAuthPrefix();
    const passkeyEnabled = oidcPasskeyEnabled();
    const pwaHandoff = useMemo(() => oidcPwaHandoffEnabled() && isStandalonePwa(), []);
    const [errorCode, setErrorCode] = useState<OidcErrorCode | null>(readInitialError);
    const [passkeyState, setPasskeyState] = useState<PasskeyState>(() =>
        passkeyEnabled && browserSupportsPasskey() ? "idle" : "unavailable",
    );
    const [passkeyError, setPasskeyError] = useState<string | null>(null);
    const prefetchedPasskeyRef = useRef<{
        publicKey: PublicKeyCredentialRequestOptions;
        expiresAtMs: number;
    } | null>(null);
    const [prepared, setPrepared] = useState<PreparedPwaHandoff | null>(null);
    const [pending, setPending] = useState<PendingPwaHandoff | null>(() =>
        pwaHandoff ? loadPendingPwaHandoff() : null,
    );

    const prefetchPasskeyOptions = useCallback(
        async (signal?: AbortSignal) => {
            if (!passkeyEnabled || !browserSupportsPasskey()) {
                setPasskeyState("unavailable");
                return null;
            }
            try {
                const res = await fetch(`${authPrefix}/passkey/options`, {
                    method: "POST",
                    credentials: "same-origin",
                    headers: { accept: "application/json" },
                    ...(signal === undefined ? {} : { signal }),
                });
                if (res.status === 409) {
                    prefetchedPasskeyRef.current = null;
                    setPasskeyState("unavailable");
                    return null;
                }
                if (!res.ok) {
                    prefetchedPasskeyRef.current = null;
                    setPasskeyState("idle");
                    return null;
                }
                const data = (await res.json()) as PasskeyOptionsResponse;
                const next = {
                    publicKey: preparePasskeyRequestOptions(data.publicKey),
                    expiresAtMs: Date.now() + Math.max(15, (data.expires_in ?? 300) - 15) * 1000,
                };
                prefetchedPasskeyRef.current = next;
                setPasskeyState("ready");
                return next;
            } catch {
                if (!signal?.aborted) {
                    prefetchedPasskeyRef.current = null;
                    setPasskeyState("idle");
                }
                return null;
            }
        },
        [authPrefix, passkeyEnabled],
    );

    useEffect(() => {
        if (!passkeyEnabled || !browserSupportsPasskey()) return;
        const controller = new AbortController();
        void prefetchPasskeyOptions(controller.signal);
        return () => {
            controller.abort();
        };
    }, [passkeyEnabled, prefetchPasskeyOptions]);

    useEffect(() => {
        if (errorCode === null || typeof window === "undefined") return;
        const url = new URL(window.location.href);
        const errorParam = oidcErrorParam();
        if (url.searchParams.has(errorParam)) {
            url.searchParams.delete(errorParam);
            window.history.replaceState(null, "", `${url.pathname}${url.search}${url.hash}`);
        }
    }, [errorCode]);

    useEffect(() => {
        if (!pwaHandoff || pending !== null || prepared !== null) return;
        let cancelled = false;
        const load = async (): Promise<void> => {
            try {
                const next = await preparePwaHandoff();
                if (!cancelled) setPrepared(next);
            } catch {
                if (!cancelled) setErrorCode("failed");
            }
        };
        void load();
        return () => {
            cancelled = true;
        };
    }, [pwaHandoff, pending, prepared]);

    useEffect(() => {
        if (!pwaHandoff || pending === null) return;
        const active = pending;
        const controller = new AbortController();
        let inFlight = false;
        let finished = false;

        const pollOnce = async (): Promise<void> => {
            if (inFlight || finished) return;
            if (Date.now() >= active.expiresAt) {
                finished = true;
                clearPendingPwaHandoff();
                setPending(null);
                setErrorCode("expired");
                return;
            }
            inFlight = true;
            try {
                const outcome = await exchangePwaHandoff(active, controller.signal);
                if (!finished) {
                    if (outcome.status === "authenticated") {
                        finished = true;
                        clearPendingPwaHandoff();
                        window.location.replace("/");
                    } else if (outcome.status === "failed") {
                        finished = true;
                        clearPendingPwaHandoff();
                        setPending(null);
                        setErrorCode("failed");
                    } else if (
                        outcome.status === "not_found" &&
                        Date.now() - active.startedAt >= START_RACE_GRACE_MS
                    ) {
                        finished = true;
                        clearPendingPwaHandoff();
                        setPending(null);
                        setErrorCode("expired");
                    }
                }
            } catch {
                // Retry on next visibility/timer tick.
            }
            inFlight = false;
        };

        const onWake = (): void => {
            if (document.visibilityState === "visible") {
                void pollOnce();
            }
        };
        const interval = window.setInterval(() => {
            void pollOnce();
        }, EXCHANGE_CHECK_MS);
        document.addEventListener("visibilitychange", onWake);
        window.addEventListener("focus", onWake);
        window.addEventListener("pageshow", onWake);
        void pollOnce();

        return () => {
            finished = true;
            controller.abort();
            window.clearInterval(interval);
            document.removeEventListener("visibilitychange", onWake);
            window.removeEventListener("focus", onWake);
            window.removeEventListener("pageshow", onWake);
        };
    }, [pwaHandoff, pending]);

    const handlePasskeySignIn = async (): Promise<void> => {
        setErrorCode(null);
        setPasskeyError(null);
        let ready = prefetchedPasskeyRef.current;
        if (ready !== null && Date.now() >= ready.expiresAtMs) {
            ready = null;
            prefetchedPasskeyRef.current = null;
        }
        // Consume the single-use prefetched challenge synchronously before calling
        // navigator.credentials.get() so iOS WebKit preserves user-gesture context.
        if (ready !== null) {
            prefetchedPasskeyRef.current = null;
        } else {
            setPasskeyState("busy");
            ready = await prefetchPasskeyOptions();
            if (ready === null) {
                setPasskeyError(
                    `Face ID / Passkey is not registered yet. Register a sign-in passkey with ${providerName}, or continue with ${providerName} below.`,
                );
                return;
            }
            prefetchedPasskeyRef.current = null;
        }
        setPasskeyState("busy");
        try {
            const credential = await navigator.credentials.get({ publicKey: ready.publicKey });
            if (!(credential instanceof PublicKeyCredential)) {
                throw new Error("passkey_cancelled");
            }
            const verifyRes = await fetch(`${authPrefix}/passkey/verify`, {
                method: "POST",
                credentials: "same-origin",
                headers: { "content-type": "application/json", accept: "application/json" },
                body: JSON.stringify({ response: serializePasskeyAssertion(credential) }),
            });
            if (!verifyRes.ok) {
                throw new Error(`verify_${verifyRes.status}`);
            }
            window.location.replace("/");
        } catch (err) {
            setPasskeyState("idle");
            const diag = formatPasskeyDiagnostic(err);
            if (diag.name === "AbortError" || diag.message === "passkey_cancelled") {
                void prefetchPasskeyOptions();
            } else if (diag.name === "NotAllowedError") {
                setPasskeyError(
                    diag.summary
                        ? `Face ID / Passkey did not complete (${diag.summary}). Tap again to retry, or continue with ${providerName} below.`
                        : `Face ID / Passkey did not complete. Tap again to retry, or continue with ${providerName} below.`,
                );
                void prefetchPasskeyOptions();
            } else {
                setPasskeyError(
                    diag.summary
                        ? `Passkey verification could not complete (${diag.summary}). Try again or continue with ${providerName}.`
                        : `Passkey verification could not complete. Try again or continue with ${providerName}.`,
                );
                void prefetchPasskeyOptions();
            }
        }
    };

    const alert = errorCode === null ? null : errorCopy(errorCode, providerName);
    const startHref =
        pwaHandoff && prepared !== null ? buildPwaStartUrl(prepared) : `${authPrefix}/start`;
    const waiting = pwaHandoff && pending !== null;
    const showPasskeyButton = passkeyEnabled && passkeyState !== "unavailable" && !waiting;

    return (
        <Stack spacing={1.5} data-oidc-consumer-ui="v2">
            {alert === null ? null : (
                <Alert severity={alert.severity} role="alert">
                    {alert.message}
                </Alert>
            )}
            {showPasskeyButton ? (
                <Button
                    type="button"
                    variant="contained"
                    fullWidth
                    disabled={passkeyState === "busy"}
                    onClick={() => {
                        void handlePasskeySignIn();
                    }}
                    startIcon={
                        passkeyState === "busy" ? (
                            <CircularProgress size={18} color="inherit" />
                        ) : (
                            <FingerprintRoundedIcon />
                        )
                    }
                    sx={{
                        minHeight: 44,
                        borderRadius: "10px",
                        textTransform: "none",
                        fontWeight: 600,
                        background: "linear-gradient(110deg, #087fa6, #256cf0)",
                        boxShadow: "0 8px 20px rgba(14, 104, 181, 0.25)",
                        "&:hover": {
                            background: "linear-gradient(110deg, #076f91, #1f5fd6)",
                            boxShadow: "0 10px 24px rgba(14, 104, 181, 0.34)",
                        },
                    }}
                >
                    {passkeyState === "busy"
                        ? "Verifying with Face ID…"
                        : "Sign in with Face ID / Passkey"}
                </Button>
            ) : null}
            {passkeyError === null ? null : (
                <Alert severity="warning" role="alert">
                    {passkeyError}
                </Alert>
            )}
            {waiting ? (
                <Stack spacing={1.5}>
                    <Alert
                        severity="info"
                        icon={<CircularProgress size={18} color="inherit" />}
                        aria-live="polite"
                    >
                        Complete sign-in with {providerName}, then tap × to return to Carrack.
                    </Alert>
                    <Button
                        type="button"
                        variant="outlined"
                        fullWidth
                        onClick={() => {
                            clearPendingPwaHandoff();
                            setPending(null);
                            setPrepared(null);
                        }}
                        sx={{ minHeight: 42, borderRadius: "10px", textTransform: "none" }}
                    >
                        Cancel sign-in
                    </Button>
                </Stack>
            ) : (
                <Button
                    component="a"
                    href={startHref}
                    target={pwaHandoff ? "_blank" : undefined}
                    rel={pwaHandoff ? "noopener noreferrer" : undefined}
                    disabled={(pwaHandoff && prepared === null) || passkeyState === "busy"}
                    onClick={() => {
                        if (pwaHandoff && prepared !== null) {
                            setErrorCode(null);
                            setPending(savePendingPwaHandoff(prepared));
                            setPrepared(null);
                        }
                    }}
                    variant={showPasskeyButton ? "outlined" : "contained"}
                    fullWidth
                    startIcon={<ShieldOutlinedIcon />}
                    sx={
                        showPasskeyButton
                            ? {
                                  minHeight: 42,
                                  borderRadius: "10px",
                                  textTransform: "none",
                                  fontWeight: 600,
                              }
                            : {
                                  minHeight: 44,
                                  borderRadius: "10px",
                                  textTransform: "none",
                                  fontWeight: 600,
                                  background: "linear-gradient(110deg, #087fa6, #256cf0)",
                                  boxShadow: "0 8px 20px rgba(14, 104, 181, 0.25)",
                                  "&:hover": {
                                      background: "linear-gradient(110deg, #076f91, #1f5fd6)",
                                      boxShadow: "0 10px 24px rgba(14, 104, 181, 0.34)",
                                  },
                              }
                    }
                >
                    Continue with {providerName}
                </Button>
            )}
            <Typography variant="caption" sx={{ color: "text.secondary", lineHeight: 1.5 }}>
                {showPasskeyButton
                    ? `Sign in directly with Face ID / Passkey, or continue with ${providerName} to open a revocable Carrack session.`
                    : `Follow the sign-in instructions from ${providerName} to open a revocable Carrack session.`}
            </Typography>
        </Stack>
    );
}
