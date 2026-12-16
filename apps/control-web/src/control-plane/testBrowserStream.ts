export interface TestBrowserStream {
    readonly sent: string[];
    emitSnapshot(snapshot: unknown, sequence?: number): void;
    emitDelta(changes: Record<string, unknown>, removed?: string[], sequence?: number): void;
    emitHeartbeat(sequence?: number): void;
    disconnect(code?: number): void;
}

export function createBrowserStreamMock(initialSnapshot?: unknown): {
    readonly WebSocket: typeof WebSocket;
    readonly instances: TestBrowserStream[];
} {
    const instances: TestBrowserStream[] = [];
    class MockWebSocket extends EventTarget implements TestBrowserStream {
        static readonly CONNECTING = 0;
        static readonly OPEN = 1;
        static readonly CLOSING = 2;
        static readonly CLOSED = 3;
        readonly CONNECTING = 0;
        readonly OPEN = 1;
        readonly CLOSING = 2;
        readonly CLOSED = 3;
        readonly url: string;
        readonly protocol = "carrack.browser.v1";
        readonly extensions = "";
        readonly binaryType = "blob" as BinaryType;
        readonly bufferedAmount = 0;
        readyState = MockWebSocket.CONNECTING;
        readonly sent: string[] = [];
        onclose = null;
        onerror = null;
        onmessage = null;
        onopen = null;

        constructor(url: string | URL) {
            super();
            this.url = String(url);
            instances.push(this);
            queueMicrotask(() => {
                if (this.readyState !== MockWebSocket.CONNECTING) return;
                this.readyState = MockWebSocket.OPEN;
                this.dispatchEvent(new Event("open"));
                if (initialSnapshot !== undefined) this.emitSnapshot(initialSnapshot);
            });
        }

        send(data: string): void {
            this.sent.push(data);
        }

        close(code = 1000): void {
            this.disconnect(code);
        }

        emitSnapshot(snapshot: unknown, sequence = 1): void {
            this.dispatchEvent(
                new MessageEvent("message", {
                    data: JSON.stringify({
                        wire_version: 1,
                        sequence,
                        kind: "snapshot",
                        sent_at_ms: Date.now(),
                        body: snapshot,
                    }),
                }),
            );
        }

        emitDelta(changes: Record<string, unknown>, removed: string[] = [], sequence = 2): void {
            this.dispatchEvent(
                new MessageEvent("message", {
                    data: JSON.stringify({
                        wire_version: 1,
                        sequence,
                        kind: "delta",
                        sent_at_ms: Date.now(),
                        body: { changes, removed },
                    }),
                }),
            );
        }

        emitHeartbeat(sequence = 2): void {
            this.dispatchEvent(
                new MessageEvent("message", {
                    data: JSON.stringify({
                        wire_version: 1,
                        sequence,
                        kind: "heartbeat",
                        sent_at_ms: Date.now(),
                    }),
                }),
            );
        }

        disconnect(code = 1006): void {
            if (this.readyState === MockWebSocket.CLOSED) return;
            this.readyState = MockWebSocket.CLOSED;
            this.dispatchEvent(new CloseEvent("close", { code }));
        }
    }
    return {
        WebSocket: MockWebSocket as unknown as typeof WebSocket,
        instances,
    };
}
