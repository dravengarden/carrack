import { readFile } from "node:fs/promises";
import WebSocket from "ws";

const [url, headersPath, expectedAgent, expectedGenerationText] = process.argv.slice(2);
if (!url || !headersPath || !expectedAgent || !expectedGenerationText) {
    throw new Error("usage: signed-websocket URL HEADERS_JSON AGENT GENERATION");
}
const headers = JSON.parse(await readFile(headersPath, "utf8"));
const expectedGeneration = Number(expectedGenerationText);

await new Promise((resolve, reject) => {
    const socket = new WebSocket(url, "carrack.agent.v1", {
        headers,
        handshakeTimeout: 10_000,
    });
    const timeout = setTimeout(() => {
        socket.terminate();
        reject(new Error("timed out waiting for Carrack WebSocket hello"));
    }, 10_000);
    socket.once("error", reject);
    socket.once("message", (data, binary) => {
        try {
            if (binary) throw new Error("hello must be a text frame");
            const buffer =
                data instanceof ArrayBuffer
                    ? Buffer.from(data)
                    : Array.isArray(data)
                      ? Buffer.concat(data)
                      : data;
            const message = JSON.parse(buffer.toString("utf8"));
            if (
                message.wire_version !== 1 ||
                message.kind !== "hello" ||
                message.agent_id !== expectedAgent ||
                message.agent_generation !== expectedGeneration ||
                message.body?.authoritative_transport !== "https"
            ) {
                throw new Error("Carrack WebSocket hello evidence mismatch");
            }
            socket.send(
                JSON.stringify({
                    wire_version: 1,
                    kind: "resume",
                    last_accepted_sequence: 0,
                    last_completed_sequence: 0,
                }),
            );
            clearTimeout(timeout);
            socket.close(1000, "runtime_test_complete");
            resolve();
        } catch (error) {
            reject(error);
        }
    });
});
