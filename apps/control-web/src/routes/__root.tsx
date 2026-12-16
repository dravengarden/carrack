import { CssBaseline, InitColorSchemeScript, ThemeProvider } from "@mui/material";
import { createRootRoute, HeadContent, Outlet, Scripts } from "@tanstack/react-router";
import { useEffect, type ReactNode } from "react";
import { registerCarrackServiceWorker } from "../pwa";
import { PwaThemeSurface } from "../PwaThemeSurface";
import { carrackTheme } from "../theme";
import { carrackDocumentHead } from "./-documentHead";

export const Route = createRootRoute({
    head: carrackDocumentHead,
    component: Root,
});

function Root() {
    useEffect(() => registerCarrackServiceWorker(), []);

    return (
        <Document>
            <ThemeProvider theme={carrackTheme} defaultMode="system">
                <CssBaseline />
                <PwaThemeSurface />
                <Outlet />
            </ThemeProvider>
        </Document>
    );
}

function Document({ children }: { readonly children: ReactNode }) {
    return (
        <html lang="en" suppressHydrationWarning>
            <head>
                <HeadContent />
            </head>
            <body>
                <InitColorSchemeScript defaultMode="system" />
                {children}
                <Scripts />
            </body>
        </html>
    );
}
