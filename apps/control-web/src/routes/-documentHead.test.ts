import { describe, expect, it } from "vitest";
import { carrackDocumentHead } from "./-documentHead";

describe("Carrack document metadata", () => {
    it("keeps standalone WebKit out of translucent viewport mode", () => {
        const metadata = carrackDocumentHead().meta;

        expect(metadata).toContainEqual({
            name: "viewport",
            content: "width=device-width, initial-scale=1, viewport-fit=cover",
        });
        expect(metadata).toContainEqual({
            name: "apple-mobile-web-app-status-bar-style",
            content: "default",
        });
        expect(metadata).toContainEqual({ name: "color-scheme", content: "light dark" });
        expect(metadata).toContainEqual({ name: "theme-color", content: "#ffffff" });
        expect(metadata.filter((entry) => entry.name === "theme-color")).toHaveLength(1);
        expect(metadata).not.toContainEqual({
            name: "apple-mobile-web-app-status-bar-style",
            content: "black-translucent",
        });
    });
});
