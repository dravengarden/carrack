import { createTheme, ThemeProvider } from "@mui/material/styles";
import { render, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { PwaThemeSurface } from "./PwaThemeSurface";

describe("PwaThemeSurface", () => {
    afterEach(() => {
        document.head.querySelectorAll('meta[name="theme-color"]').forEach((meta) => meta.remove());
        delete document.documentElement.dataset.carrackStandalone;
        document.documentElement.style.backgroundColor = "";
        document.body.style.backgroundColor = "";
        localStorage.clear();
        vi.unstubAllGlobals();
    });

    it("replaces theme-color meta and aligns root surfaces with the selected theme", async () => {
        document.head.insertAdjacentHTML(
            "beforeend",
            '<meta name="theme-color" content="#f4f7f9"><meta name="theme-color" content="#06131b">',
        );
        const originalFirst = document.head.querySelector('meta[name="theme-color"]');
        localStorage.setItem("mui-mode", "dark");
        vi.stubGlobal(
            "matchMedia",
            vi.fn(() => ({
                matches: false,
                addListener: vi.fn(),
                removeListener: vi.fn(),
                addEventListener: vi.fn(),
                removeEventListener: vi.fn(),
            })),
        );
        const theme = createTheme({
            cssVariables: { colorSchemeSelector: "data-mui-color-scheme" },
            colorSchemes: { light: true, dark: true },
        });

        render(
            <ThemeProvider theme={theme} defaultMode="system">
                <PwaThemeSurface />
            </ThemeProvider>,
        );

        await waitFor(() => {
            const metas = [
                ...document.head.querySelectorAll<HTMLMetaElement>('meta[name="theme-color"]'),
            ];
            expect(metas).toHaveLength(1);
            expect(metas[0]).not.toBe(originalFirst);
            expect(metas[0]?.content).toBe("#0d1c25");
            expect(metas[0]?.getAttribute("media")).toBeNull();
        });
        expect(document.documentElement.style.backgroundColor).toBe("rgb(13, 28, 37)");
        expect(document.body.style.backgroundColor).toBe("rgb(13, 28, 37)");
        expect(document.documentElement.dataset.carrackStandalone).toBeUndefined();

        const beforePageshow = document.head.querySelector('meta[name="theme-color"]');
        window.dispatchEvent(new Event("pageshow"));
        const afterPageshow = document.head.querySelector('meta[name="theme-color"]');
        expect(afterPageshow).not.toBe(beforePageshow);
        expect(afterPageshow?.getAttribute("content")).toBe("#0d1c25");
    });

    it("marks coarse-pointer standalone PWAs for iOS top-blur clearance", async () => {
        vi.stubGlobal(
            "matchMedia",
            vi.fn((query: string) => ({
                matches:
                    query === "(display-mode: standalone)" || query === "(any-pointer: coarse)",
                addListener: vi.fn(),
                removeListener: vi.fn(),
                addEventListener: vi.fn(),
                removeEventListener: vi.fn(),
            })),
        );
        const theme = createTheme({
            cssVariables: { colorSchemeSelector: "data-mui-color-scheme" },
            colorSchemes: { light: true, dark: true },
        });

        render(
            <ThemeProvider theme={theme} defaultMode="system">
                <PwaThemeSurface />
            </ThemeProvider>,
        );

        await waitFor(() =>
            expect(document.documentElement.dataset.carrackStandalone).toBe("true"),
        );
    });
});
