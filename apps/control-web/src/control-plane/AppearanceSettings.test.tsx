import { ThemeProvider } from "@mui/material/styles";
import { render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AppearanceSettings } from "./AppearanceSettings";

describe("AppearanceSettings", () => {
    beforeEach(() => {
        localStorage.clear();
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
    });

    afterEach(() => {
        localStorage.clear();
        vi.unstubAllGlobals();
    });

    it("persists light, dark, and automatic display modes", async () => {
        const user = userEvent.setup();
        const { carrackTheme } = await import("../theme");
        render(
            <ThemeProvider theme={carrackTheme} defaultMode="system">
                <AppearanceSettings />
            </ThemeProvider>,
        );

        expect(screen.getByRole("button", { name: "Auto" })).toHaveAttribute(
            "aria-pressed",
            "true",
        );
        expect(screen.getByRole("group", { name: "Appearance mode" })).toHaveStyle({
            width: "100%",
            minWidth: "0",
            maxWidth: "100%",
            overflow: "hidden",
        });
        for (const button of screen.getAllByRole("button")) {
            expect(button).toHaveStyle({ flex: "1 1 0", width: "0px", minWidth: "0" });
        }

        await user.click(screen.getByRole("button", { name: "Dark" }));
        await waitFor(() => expect(localStorage.getItem("mui-mode")).toBe("dark"));
        expect(document.documentElement).toHaveAttribute("data-mui-color-scheme", "dark");
        expect(screen.getByText("Dark stays selected on this device.")).toBeInTheDocument();

        await user.click(screen.getByRole("button", { name: "Light" }));
        await waitFor(() => expect(localStorage.getItem("mui-mode")).toBe("light"));
        expect(document.documentElement).toHaveAttribute("data-mui-color-scheme", "light");

        await user.click(screen.getByRole("button", { name: "Auto" }));
        await waitFor(() => expect(localStorage.getItem("mui-mode")).toBe("system"));
        expect(screen.getByText(/Auto is following the device/)).toBeInTheDocument();
    });
});
