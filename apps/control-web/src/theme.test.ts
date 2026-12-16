import { afterEach, describe, expect, it, vi } from "vitest";

describe("Carrack theme component defaults", () => {
    afterEach(() => {
        vi.resetModules();
        vi.unstubAllGlobals();
    });

    it("omits the tooltip component config on hover-capable browsers", async () => {
        vi.stubGlobal(
            "matchMedia",
            vi.fn(() => ({ matches: false })),
        );

        const { carrackTheme } = await import("./theme");

        expect(carrackTheme.components?.MuiTooltip).toBeUndefined();
    });

    it("disables tooltip listeners on touch-only browsers", async () => {
        vi.stubGlobal(
            "matchMedia",
            vi.fn(() => ({ matches: true })),
        );

        const { carrackTheme } = await import("./theme");

        expect(carrackTheme.components?.MuiTooltip?.defaultProps).toMatchObject({
            disableFocusListener: true,
            disableHoverListener: true,
            disableTouchListener: true,
        });
    });

    it("keeps selects and menus compact while scoping the 1rem touch floor to editable inputs", async () => {
        vi.stubGlobal(
            "matchMedia",
            vi.fn(() => ({ matches: false })),
        );

        const { carrackTheme } = await import("./theme");

        expect(carrackTheme.components?.MuiSelect?.styleOverrides?.select).toMatchObject({
            fontSize: "0.8125rem",
        });
        expect(carrackTheme.components?.MuiMenuItem?.styleOverrides?.root).toMatchObject({
            fontSize: "0.8125rem",
        });
        expect(carrackTheme.components?.MuiInputBase?.styleOverrides?.input).toMatchObject({
            fontSize: "0.8125rem",
            "@media (pointer: coarse)": {
                "input&, textarea&": { fontSize: "1rem" },
            },
        });
    });
});
