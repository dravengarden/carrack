#!/usr/bin/env node
// Local-only Workerd isolate memory acceptance for the largest v4 manifests.
// No real R2 credentials or production connections. The synthetic S3 sink
// verifies known-length streaming parts and the complete native ciphertext SHA.
"use strict";
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const file = require("node:fs/promises");
const { Readable } = require("node:stream");
const { join, dirname } = require("node:path");
const { once } = require("node:events");
const { createHash, createHmac } = require("node:crypto");
const { createRequire } = require("node:module");
const { execFileSync } = require("node:child_process");

const base = process.argv[2];
assert.ok(base && fs.existsSync(base));
const repo = process.cwd();
const cfr = createRequire(fs.realpathSync("apps/control-worker/node_modules/wrangler/package.json"));
const filename = cfr.resolve("miniflare");
const Module = require("node:module");
const sandboxed = new Module(filename, module);
sandboxed.filename = filename;
sandboxed.paths = Module._nodeModulePaths(dirname(filename));
const source = fs.readFileSync(filename, "utf8");
const config = "    const configBuffer = serializeConfig(config2);";
assert.ok(source.includes(config));
sandboxed._compile(source.replace(config,
  "    config2.v8Flags = [\"--max-old-space-size=48\", \"--max-semi-space-size=4\"];\n" + config), filename);
const { Miniflare } = sandboxed.exports;
const fixture = JSON.parse(fs.readFileSync(join(base, "prepared.json"), "utf8"));
assert.equal(fixture.archive_id, "canary-v2-google-001");
const access = "benchmark-access-key-01";
const secret = "benchmark-s3-secret-01-abcdef";
const admin = "benchmark-crypto-admin-token-0123456789ab";
const routine = "benchmark-crypto-worker-token-0123456789";
const mode = process.argv[3];
const partMiB = 256;
const ttl = "600";
const target = process.env.CARGO_TARGET_DIR ?? join(repo, "target");
const wasmEntry = process.env.CARRACK_BENCH_WORKER ?? join(repo, "apps/crypto-worker/build/index.js");
const uploads = new Map();
const completed = [];
const traffic = [];
const hmac = (key, message) => createHmac("sha256", key).update(message).digest();
const sha = (buf) => createHash("sha256").update(buf).digest("hex");

function signCheck(req, url) {
  const match = (req.headers.authorization ?? "").match(
    /^AWS4-HMAC-SHA256 Credential=([^/]+)\/(\d{8})\/auto\/s3\/aws4_request, SignedHeaders=([^,]+), Signature=([a-f0-9]{64})$/,
  );
  assert.ok(match);
  const [, key, date, signed, signature] = match;
  assert.equal(key, access);
  const headers = signed.split(";");
  const headerValues = headers.map((name) => `${name}:${req.headers[name]?.trim()}\n`).join("");
  const payload = req.headers["x-amz-content-sha256"];
  const canonical = `${req.method}\n${url.pathname}\n${url.search.slice(1)}\n${headerValues}\n${signed}\n${payload}`;
  const scope = `${date}/auto/s3/aws4_request`;
  const request = `AWS4-HMAC-SHA256\n${req.headers["x-amz-date"]}\n${scope}\n${sha(canonical)}`;
  const signKey = hmac(hmac(hmac(hmac(`AWS4${secret}`, date), "auto"), "s3"), "aws4_request");
  assert.equal(hmac(signKey, request).toString("hex"), signature);
  return { headers, payload };
}

async function readFileFromRequest(req, path) {
  const fd = await file.open(path, "w", 0o600);
  const md5 = createHash("md5");
  const sha256 = createHash("sha256");
  let received = 0;
  try {
    for await (const buf of req) {
      await fd.writeFile(buf);
      md5.update(buf);
      sha256.update(buf);
      received += buf.length;
    }
  } finally {
    await fd.close();
  }
  assert.equal(received, Number(req.headers["content-length"]));
  return { md5: md5.digest("hex"), sha256: sha256.digest("hex"), bytes: received, path };
}

const server = http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, "http://localhost");
    const { headers, payload } = signCheck(req, url);
    traffic.push(req.method + " " + [...url.searchParams.keys()].join(","));
    const id = url.searchParams.get("uploadId");
    if (req.method === "HEAD") return res.writeHead(404).end();
    if (req.method === "POST" && url.searchParams.has("uploads")) {
      const id = `upload-${uploads.size + 1}`;
      uploads.set(id, { key: url.pathname, parts: [] });
      return res.writeHead(200, { "Content-Type": "application/xml" })
        .end(`<InitiateMultipartUploadResult><UploadId>${id}</UploadId></InitiateMultipartUploadResult>`);
    }
    if (req.method === "GET") {
      const committed = [...uploads.values()].find((candidate) => candidate.key === url.pathname && candidate.etag);
      assert.ok(committed);
      assert.ok(headers.includes("if-match"));
      assert.equal(req.headers["if-match"], committed.etag);
      res.writeHead(200, { ETag: committed.etag, "Content-Length": committed.length });
      let corrupt = mode === "corrupt-readback";
      for (const part of committed.parts) {
        for await (const chunk of fs.createReadStream(part.path)) {
          if (corrupt) { chunk[0] ^= 1; corrupt = false; }
          if (!res.write(chunk)) await once(res, "drain");
        }
      }
      return res.end();
    }
    const upload = uploads.get(id);
    assert.ok(upload);
    assert.equal(url.pathname, upload.key);
    if (req.method === "DELETE") {
      upload.aborted = true;
      return res.writeHead(204).end();
    }
    if (req.method === "PUT") {
      const part = Number(url.searchParams.get("partNumber"));
      if (payload === "UNSIGNED-PAYLOAD") assert.ok(headers.includes("content-length"));
      assert.equal(req.headers["transfer-encoding"], undefined);
      if (mode === "fail" && part === 1) {
        req.resume();
        return res.writeHead(503, { "Content-Type": "application/xml" }).end("<Error/>");
      }
      const recorded = await readFileFromRequest(req, join(base, `${mode}-${partMiB}-${id}-part-${part}.carrenc1`));
      if (payload !== "UNSIGNED-PAYLOAD") assert.equal(payload, recorded.sha256);
      upload.parts[part - 1] = recorded;
      const etag = mode === "wrong-etag" ? "0".repeat(32) : recorded.md5;
      return res.writeHead(200, { ETag: `"${etag}"` }).end();
    }
    assert.equal(req.method, "POST");
    assert.equal(req.headers["if-none-match"], "*");
    assert.ok(headers.includes("if-none-match"));
    let xml = "";
    for await (const body of req) xml += body.toString("utf8");
    assert.equal(sha(xml), payload);
    const submitted = [...xml.matchAll(/<PartNumber>(\d+)<\/PartNumber><ETag>&quot;([a-f0-9]+)&quot;<\/ETag>/g)];
    assert.equal(submitted.length, upload.parts.length);
    const cipherHash = createHash("sha256");
    const partEtags = createHash("md5");
    for (const [i, [, number, digest]] of submitted.entries()) {
      assert.equal(Number(number), i + 1);
      const part = upload.parts[i];
      assert.equal(digest, part.md5);
      partEtags.update(Buffer.from(part.md5, "hex"));
      for await (const chunk of fs.createReadStream(part.path)) cipherHash.update(chunk);
    }
    const digest = cipherHash.digest("hex");
    const size = upload.parts.reduce((sum, part) => sum + part.bytes, 0);
    assert.equal(digest, fixture.expected_cipher_sha256);
    assert.equal(size, fixture.expected_encoded_bytes);
    completed.push({ digest, size, parts: upload.parts.map((part) => part.bytes) });
    upload.etag = `"${partEtags.digest("hex")}-${submitted.length}"`;
    upload.length = size;
    res.writeHead(200, { "Content-Type": "application/xml" })
      .end(`<CompleteMultipartUploadResult><ETag>${upload.etag}</ETag></CompleteMultipartUploadResult>`);
  } catch (error) {
    console.error(error);
    if (!res.headersSent) res.writeHead(500).end("<Error/>");
    else res.destroy();
  }
});

async function openHeapSampler(mf) {
  const inspector = await mf.getInspectorURL();
  inspector.protocol = "http:";
  inspector.pathname = "/json/list";
  const targets = await (await fetch(inspector)).json();
  console.log(JSON.stringify({ inspectorTargets: targets.map(({id, title, url}) => ({id, title, url})) }));
  const target = targets.find((item) => item.id === "core:user:");
  assert.ok(target?.webSocketDebuggerUrl);
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve, { once:true });
    socket.addEventListener("error", reject, { once:true });
  });
  let id = 0;
  const pending = new Map();
  socket.addEventListener("message", ({data}) => {
    const message = JSON.parse(data);
    if (pending.has(message.id)) {
      const handlers = pending.get(message.id);
      pending.delete(message.id);
      if (message.error) handlers.reject(message.error);
      else handlers.resolve(message.result);
    }
  });
  const request = (method) => new Promise((resolve, reject) => {
    pending.set(++id, { resolve, reject });
    socket.send(JSON.stringify({ id, method }));
  });
  await request("Runtime.enable");
  const samples = [];
  const memory = (p) => p.totalSize + (p.backingStorageSize ?? 0) + (p.embedderHeapUsedSize ?? 0);
  let inFlight;
  const sample = async () => {
    if (inFlight) return inFlight;
    inFlight = request("Runtime.getHeapUsage").then((value) => samples.push({...value, latestOperation: traffic.at(-1)}));
    try { await inFlight; } finally { inFlight = undefined; }
  };
  await sample();
  const timer = setInterval(() => { sample().catch(console.error); }, 10);
  return {
    async stop() {
      clearInterval(timer);
      await sample();
      socket.close();
      const category = samples.reduce((max, p) => memory(p) > memory(max) ? p : max, samples[0]);
      const peakIsolateBytes = memory(category);
      console.log(JSON.stringify({heapSamples:samples.length, peakIsolateBytes, peakHeapAndBacking:category}));
      assert.ok(samples.length >= 4, "insufficient inspector samples");
      return peakIsolateBytes;
    },
  };
}

function workerdStats() {
  const children = fs.readFileSync(`/proc/self/task/${process.pid}/children`, "utf8").trim().split(/ +/);
  const pid = children.find((pid) => {
    try { return fs.readlinkSync(`/proc/${pid}/exe`).endsWith("/workerd"); }
    catch { return false; }
  });
  assert.ok(pid);
  const status = fs.readFileSync(`/proc/${pid}/status`, "utf8");
  const peak = status.match(/^VmHWM:\s+(\d+)\s+kB$/m);
  const stat = fs.readFileSync(`/proc/${pid}/stat`, "utf8").split(") ")[1].split(" ");
  return { peakRssBytes: Number(peak[1]) * 1024, cpuTicks: Number(stat[11]) + Number(stat[12]) };
}

(async () => {
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const mf = new Miniflare({
    compatibilityDate: "2026-03-01",
    compatibilityFlags: ["nodejs_compat"],
    inspectorPort: 0,
    modules: true,
    modulesRules: [{ type: "CompiledWasm", include: ["**/*.wasm"] }],
    ...(mode === "stage" ? { script: `export default { async fetch(req, env) {
      const saved = await env.V2_STAGING_R2.put(new URL(req.url).pathname.slice(1), req.body, { onlyIf: new Headers({ "If-None-Match": "*" }) });
      return Response.json({ etag: saved?.etag }, { status: saved ? 201 : 409 });
    }}` } : { modulesRoot: dirname(wasmEntry), scriptPath: wasmEntry }),
    r2Buckets: ["V2_STAGING_R2", "V2_CIPHERTEXT_R2"],
    r2Persist: join(base, "r2-local-state"),
    ...(mode === "stage" ? {} : {
      durableObjects: { CRYPTO_KEYRING_DO: { className: "CryptoKeyringDO", useSQLite: true } },
    }),
    bindings: {
      CARRACK_ENVIRONMENT: "development",
      CRYPTO_WORKER_API_TOKEN: routine,
      CRYPTO_WORKER_ADMIN_TOKEN: admin,
      TUNER_API_TOKEN_SHA256_HEX: "v2:" + sha("carrack-tuner-token-fingerprint:v2\0benchmark-unrelated-tuner-token-0123456789"),
      CARRACK_REQUIRE_TRACKED_GRANT_V2: "true",
      CARRACK_CRYPTO_MASTER_KEY_WRAP_SECRET: Buffer.alloc(32, 0x77).toString("base64"),
      CARRACK_CRYPTO_ATTESTATION_SIGNING_KEY_HEX: "33".repeat(32),
      CARRACK_CF_DATA_PLANE_GRANT_VERIFIER_PUBKEY_HEX: fixture.verifier,
      CARRACK_V2_STAGING_R2_BUCKET: "carrack-v2-staging-local",
      CARRACK_V2_CIPHERTEXT_R2_BUCKET_NAME: "carrack-v2-ciphertext-local",
      CARRACK_R2_ENDPOINT: `http://127.0.0.1:${server.address().port}`,
      CARRACK_ALLOW_LOCAL_S3_TEST_ENDPOINT: "true",
      CARRACK_V2_CIPHERTEXT_R2_S3_ACCESS_KEY_ID: access,
      CARRACK_V2_CIPHERTEXT_R2_S3_SECRET_ACCESS_KEY: secret,
    },
  });
  try {
    if (mode === "stage") {
      const fixturePath = join(base, "pack.carrpk");
      const staged = await mf.dispatchFetch(`http://benchmark/${fixture.staging_key}`, {
        method: "PUT", duplex: "half",
        headers: {"Content-Length": String(fixture.manifest.expected_pack_bytes), "x-amz-checksum-sha256": Buffer.from(fixture.manifest.expected_pack_sha256,"hex").toString("base64") },
        body: Readable.toWeb(fs.createReadStream(fixturePath)),
      });
      const response = await staged.json();
      assert.equal(staged.status, 201, JSON.stringify(response));
      await file.writeFile(join(base, "staging-etag.txt"), response.etag, {mode:0o600});
      console.log(JSON.stringify({mode, size:fixture.manifest.expected_pack_bytes, etag:response.etag}));
      return;
    }
    const reg = await mf.dispatchFetch("http://benchmark/api/v1/keyring/keys", {
      method: "POST", headers: { Authorization: `Bearer ${admin}`, "Content-Type": "application/json" },
      body: JSON.stringify({ archive_id: fixture.archive_id, master_key_b64: fixture.master_key_b64, created_at_ms: 1700000000001 }),
    });
    const regBody = await reg.json();
    assert.equal(reg.status, 201, JSON.stringify(regBody));
    const etag=fs.readFileSync(join(base,"staging-etag.txt"),"utf8");
    const payload = execFileSync(join(target, "release/examples/gen_cf_v4_memory_fixture"), [
      "grant", base, etag, ttl,
    ], { encoding: "utf8", maxBuffer: 17 * 1024 * 1024 });
    assert.ok(Buffer.byteLength(payload) <= 16 * 1024 * 1024);
    const ticksPerSecond = Number(execFileSync("getconf", ["CLK_TCK"], { encoding: "utf8" }));
    const heap = await openHeapSampler(mf);
    const before = workerdStats();
    const started = performance.now();
    const result = await mf.dispatchFetch("http://benchmark/api/v1/crypto/seal-encrypt", {
      method: "POST", headers: { Authorization: `Bearer ${routine}`, "Content-Type": "application/json" },
      body: payload,
    });
    const body = await result.json();
    const peakIsolateBytes = await heap.stop();
    const wallMs = performance.now() - started;
    const after = workerdStats();
    assert.equal(result.status, 200, JSON.stringify(body));
    assert.equal(body.cipher_sha256_hex, fixture.expected_cipher_sha256);
    assert.equal(completed.length, 1);
    assert.ok(completed[0].parts.length >= 2, "must exercise at least two streamed ciphertext parts");
    assert.ok(peakIsolateBytes <= 112 * 1024 * 1024, "Phase 1 peak isolate memory exceeds 112 MiB");
    console.log(JSON.stringify({mode, partMiB, status:result.status, startedRssBytes:before.peakRssBytes,
      workerdPeakRssBytes:after.peakRssBytes, workerdCpuMs:(after.cpuTicks - before.cpuTicks) * 1000 / ticksPerSecond,
      wallMs, requestBytes:Buffer.byteLength(payload), traffic, completed, responseCode:body.error?.code ?? null }));
  } finally {
    await mf.dispose();
    server.close();
  }
})().catch((error) => { console.error(error); server.close(); process.exitCode = 1; });
