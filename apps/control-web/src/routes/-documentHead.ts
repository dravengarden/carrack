export function carrackDocumentHead() {
    return {
        meta: [
            { charSet: "utf-8" },
            {
                name: "viewport",
                content: "width=device-width, initial-scale=1, viewport-fit=cover",
            },
            { name: "color-scheme", content: "light dark" },
            // TanStack de-duplicates meta entries by name. Keep one native
            // surface color and let PwaThemeSurface follow the effective MUI
            // light, dark, or automatic mode after hydration.
            { name: "theme-color", content: "#ffffff" },
            { name: "description", content: "Carrack data control plane" },
            { name: "mobile-web-app-capable", content: "yes" },
            { name: "apple-mobile-web-app-capable", content: "yes" },
            // Translucent mode misplaces fixed bottom UI in standalone WebKit.
            { name: "apple-mobile-web-app-status-bar-style", content: "default" },
            { name: "apple-mobile-web-app-title", content: "Carrack" },
            { title: "Carrack Control Plane" },
        ],
        links: [
            { rel: "icon", href: "/carrack-mark.svg", type: "image/svg+xml" },
            { rel: "manifest", href: "/manifest.webmanifest" },
            { rel: "apple-touch-icon", href: "/carrack-apple-touch-icon.png" },
        ],
    };
}
