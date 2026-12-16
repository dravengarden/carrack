const SERVICE_WORKER_PATH = "/sw.js";

interface ServiceWorkerRegistrationOptions {
    readonly enabled?: boolean;
    readonly reload?: () => void;
}

export function registerCarrackServiceWorker({
    enabled = import.meta.env.PROD,
    reload = () => window.location.reload(),
}: ServiceWorkerRegistrationOptions = {}): () => void {
    if (!("serviceWorker" in navigator) || !enabled) return () => undefined;

    let active = true;
    let reloading = false;
    let cleanupRegistrationListeners = (): void => undefined;
    const hadController = navigator.serviceWorker.controller != null;
    const reloadForUpdate = (): void => {
        // The first install claims an uncontrolled tab too. Reload only when an
        // existing installation changes generation, otherwise a first visit
        // flashes through an unnecessary second navigation.
        if (!hadController || reloading) return;
        reloading = true;
        reload();
    };
    navigator.serviceWorker.addEventListener("controllerchange", reloadForUpdate);

    void navigator.serviceWorker.register(SERVICE_WORKER_PATH, { scope: "/" }).then(
        (registration) => {
            if (!active) return;
            const refresh = (): void => {
                if (document.visibilityState === "visible") {
                    void registration.update().catch(() => {
                        // Offline or transient. The next foreground retries.
                    });
                }
            };
            document.addEventListener("visibilitychange", refresh);
            window.addEventListener("online", refresh);
            refresh();
            cleanupRegistrationListeners = (): void => {
                document.removeEventListener("visibilitychange", refresh);
                window.removeEventListener("online", refresh);
            };
        },
        () => {
            // A failed PWA upgrade must never prevent the control plane from loading.
        },
    );

    return () => {
        active = false;
        navigator.serviceWorker.removeEventListener("controllerchange", reloadForUpdate);
        cleanupRegistrationListeners();
    };
}
