import { useColorScheme } from "@mui/material/styles";
import { useEffect } from "react";

export const pwaSurfaceColors = {
    light: "#ffffff",
    dark: "#0d1c25",
} as const;

function applyThemeColor(color: string): void {
    // Replace the <meta name="theme-color"> node rather than mutating its
    // content in place: iOS standalone PWAs latch the initial color and can
    // ignore in-place attribute updates across theme switches or resume.
    document.head.querySelectorAll('meta[name="theme-color"]').forEach((meta) => {
        meta.remove();
    });
    const meta = document.createElement("meta");
    meta.setAttribute("name", "theme-color");
    meta.setAttribute("content", color);
    document.head.appendChild(meta);
    document.documentElement.style.backgroundColor = color;
    if (document.body) {
        document.body.style.backgroundColor = color;
    }
}

function isTouchStandalonePwa(): boolean {
    const nav = navigator as Navigator & { readonly standalone?: boolean };
    const standalone =
        nav.standalone === true ||
        window.matchMedia?.("(display-mode: standalone)").matches === true;
    const coarse =
        nav.standalone === true || window.matchMedia?.("(any-pointer: coarse)").matches === true;
    return standalone && coarse;
}

export function PwaThemeSurface() {
    const { mode, systemMode } = useColorScheme();
    const effectiveMode = mode === "system" || mode === undefined ? systemMode : mode;

    useEffect(() => {
        if (isTouchStandalonePwa()) {
            document.documentElement.dataset.carrackStandalone = "true";
        } else {
            delete document.documentElement.dataset.carrackStandalone;
        }
    }, []);

    useEffect(() => {
        if (effectiveMode === undefined) return;
        const color = pwaSurfaceColors[effectiveMode];
        const sync = () => applyThemeColor(color);
        const onVisible = () => {
            if (document.visibilityState === "visible") sync();
        };
        sync();
        window.addEventListener("pageshow", sync);
        document.addEventListener("visibilitychange", onVisible);
        return () => {
            window.removeEventListener("pageshow", sync);
            document.removeEventListener("visibilitychange", onVisible);
        };
    }, [effectiveMode]);

    return null;
}
