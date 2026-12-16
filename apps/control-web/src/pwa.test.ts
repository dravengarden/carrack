import { afterEach, describe, expect, it, vi } from "vitest";

interface ServiceWorkerMockOptions {
    readonly controller?: object | null;
    readonly register?: ReturnType<typeof vi.fn>;
}

function installServiceWorkerMock({
    controller = null,
    register = vi.fn().mockResolvedValue({ update: vi.fn().mockResolvedValue(undefined) }),
}: ServiceWorkerMockOptions = {}) {
    const listeners = new Map<string, EventListener>();
    const serviceWorker = {
        controller,
        addEventListener: vi.fn((type: string, listener: EventListener) => {
            listeners.set(type, listener);
        }),
        removeEventListener: vi.fn(),
        register,
    };
    Object.defineProperty(window.navigator, "serviceWorker", {
        configurable: true,
        value: serviceWorker,
    });
    return { listeners, register, serviceWorker };
}

describe("Carrack PWA registration", () => {
    afterEach(() => {
        vi.restoreAllMocks();
        vi.resetModules();
    });

    it("does not make service worker failure fatal", async () => {
        const register = vi.fn().mockRejectedValue(new Error("offline"));
        installServiceWorkerMock({ register });
        const { registerCarrackServiceWorker } = await import("./pwa");

        expect(() => registerCarrackServiceWorker({ enabled: true })).not.toThrow();
        expect(register).toHaveBeenCalledWith("/sw.js", { scope: "/" });
    });

    it("does not reload when the first worker claims an uncontrolled page", async () => {
        const { listeners } = installServiceWorkerMock({ controller: null });
        const reload = vi.fn();
        const { registerCarrackServiceWorker } = await import("./pwa");
        registerCarrackServiceWorker({ enabled: true, reload });

        listeners.get("controllerchange")?.(new Event("controllerchange"));

        expect(reload).not.toHaveBeenCalled();
    });

    it("reloads an installed PWA once after a new worker takes control", async () => {
        const { listeners } = installServiceWorkerMock({ controller: {} });
        const reload = vi.fn();
        const { registerCarrackServiceWorker } = await import("./pwa");
        registerCarrackServiceWorker({ enabled: true, reload });

        listeners.get("controllerchange")?.(new Event("controllerchange"));
        listeners.get("controllerchange")?.(new Event("controllerchange"));

        expect(reload).toHaveBeenCalledOnce();
    });

    it("checks for updates on startup and foreground and removes lifecycle listeners", async () => {
        const update = vi.fn().mockResolvedValue(undefined);
        const register = vi.fn().mockResolvedValue({ update });
        const { serviceWorker } = installServiceWorkerMock({ register });
        const documentAdd = vi.spyOn(document, "addEventListener");
        const documentRemove = vi.spyOn(document, "removeEventListener");
        const windowAdd = vi.spyOn(window, "addEventListener");
        const windowRemove = vi.spyOn(window, "removeEventListener");
        const { registerCarrackServiceWorker } = await import("./pwa");

        const cleanup = registerCarrackServiceWorker({ enabled: true });
        await Promise.resolve();
        const visibilityListener = documentAdd.mock.calls.find(
            ([type]) => type === "visibilitychange",
        )?.[1];
        const event = new Event("visibilitychange");
        if (typeof visibilityListener === "function") visibilityListener(event);
        else visibilityListener?.handleEvent(event);
        await Promise.resolve();
        cleanup();

        expect(update).toHaveBeenCalledTimes(2);
        expect(documentRemove).toHaveBeenCalledWith("visibilitychange", visibilityListener);
        expect(windowAdd).toHaveBeenCalledWith("online", expect.any(Function));
        expect(windowRemove).toHaveBeenCalledWith("online", expect.any(Function));
        expect(serviceWorker.removeEventListener).toHaveBeenCalledWith(
            "controllerchange",
            expect.any(Function),
        );
    });
});
