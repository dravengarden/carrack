#!/usr/bin/env node
// Local end-to-end test of the Offsite Worker in workerd.
//
// Google is a local fake server, D1 and R2 are Miniflare. No real credential or
// service is used. The test also measures the isolate memory of a full bundle.
"use strict";
const assert = require("node:assert/strict");
const http = require("node:http");
const fs = require("node:fs");
const { join, dirname } = require("node:path");
const { createHash, randomBytes } = require("node:crypto");
const { createRequire } = require("node:module");
const { execFileSync } = require("node:child_process");
const zlib = require("node:zlib");
const { once } = require("node:events");
const { setTimeout: sleep } = require("node:timers/promises");

const [scratch, carrack] = process.argv.slice(2);
assert.ok(scratch && carrack, "Usage: check-offsite-worker-e2e.cjs SCRATCH CARRACK_BINARY");
const root = join(__dirname, "..");
const wrangler = createRequire(
  fs.realpathSync(join(root, "apps/control-worker/node_modules/wrangler/package.json")),
);
const entry = join(root, "apps/offsite-worker/build/index.js");
const { Miniflare } = loadMiniflare();

const MIB = 1024 * 1024;
const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const PEAK_LIMIT = 100 * MIB;
const STREAM = "hyperliquid-realtime-test";
const DATASET = "market-data-test";
const OWNER = `${DATASET}@${STREAM}`;
const SINK = "google-test";
const FOLDER = "offsite-test-folder-0001";
const FOLDER_2 = "offsite-test-folder-0002";
/** Raw bucket names and their bindings. */
const BUCKETS = { "raw-asia": "RAW_ASIA", "raw-europe": "RAW_EUROPE" };
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");

/** Loads Miniflare with a small V8 heap, so garbage cannot hide in a large one. */
function loadMiniflare() {
  const filename = wrangler.resolve("miniflare");
  const Module = require("node:module");
  const loaded = new Module(filename, module);
  loaded.filename = filename;
  loaded.paths = Module._nodeModulePaths(dirname(filename));
  const source = fs.readFileSync(filename, "utf8");
  const anchor = "    const configBuffer = serializeConfig(config2);";
  assert.ok(source.includes(anchor), "Miniflare changed: set the V8 flags another way");
  loaded._compile(
    source.replace(
      anchor,
      `    config2.v8Flags = [\`--max-old-space-size=\${process.env.OFFSITE_TEST_HEAP_MIB}\`, "--max-semi-space-size=4"];\n${anchor}`,
    ),
    filename,
  );
  return loaded.exports;
}

/** Test key in the operator's text form. */
function keyText(number, bytes) {
  const numberBytes = Buffer.alloc(4);
  numberBytes.writeUInt32BE(number);
  const checksum = createHash("sha256")
    .update("carrack-offsite-key/v1")
    .update(numberBytes)
    .update(bytes)
    .digest()
    .subarray(0, 4);
  const alphabet = "abcdefghijklmnopqrstuvwxyz234567";
  const bits = [...Buffer.concat([bytes, checksum])]
    .map((byte) => byte.toString(2).padStart(8, "0"))
    .join("")
    .padEnd(290, "0");
  const body = bits.match(/.{5}/g).map((five) => alphabet[Number.parseInt(five, 2)]);
  return `carrack-key-${number}-${body.join("")}`;
}

/** A fake Google Drive that keeps files in memory and can misbehave. */
class FakeGoogle {
  files = new Map();
  sessions = new Map();
  requests = [];
  /** Called for every request. May answer it by returning true. */
  fault = undefined;
  /** Wait per request and per downloaded MiB, so memory can be sampled. */
  delay = 0;
  next = 1;

  async start() {
    this.server = http.createServer((request, response) => {
      this.handle(request, response).catch((error) => {
        console.error(error);
        response.destroy();
      });
    });
    await new Promise((resolve) => this.server.listen(0, "127.0.0.1", resolve));
    this.origin = `http://127.0.0.1:${this.server.address().port}`;
  }

  stop() {
    this.server.closeAllConnections();
    this.server.close();
  }

  metadata(file) {
    return {
      id: file.id,
      name: file.name,
      parents: file.parents,
      mimeType: file.mimeType,
      trashed: file.trashed,
      size: String(file.bytes.length),
      version: "1",
      sha256Checksum: file.checksum,
      headRevisionId: `revision-${file.id}`,
    };
  }

  async handle(request, response) {
    const url = new URL(request.url, this.origin);
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const call = { method: request.method, path: url.pathname, query: url.searchParams };
    call.kind = this.kind(call);
    this.requests.push(call.kind);
    const json = (status, value, headers = {}) => {
      response.writeHead(status, { "content-type": "application/json", ...headers });
      response.end(JSON.stringify(value));
    };
    await sleep(this.delay);
    if (await this.fault?.(call, { json, response, body, request })) return;
    if (call.kind !== "token") {
      assert.equal(request.headers.authorization, "Bearer test-access-token");
    }
    switch (call.kind) {
      case "token": {
        const form = new URLSearchParams(body.toString());
        assert.equal(form.get("refresh_token"), "test-refresh-token");
        return json(200, { access_token: "test-access-token", expires_in: 3600 });
      }
      case "quota":
        return json(200, { storageQuota: { usage: "1000", limit: "2000000" } });
      case "id":
        return json(200, { ids: [`test-file-${String(this.next++).padStart(6, "0")}`] });
      case "session": {
        const file = JSON.parse(body.toString());
        const id = `session-${this.sessions.size + 1}`;
        this.sessions.set(id, {
          file,
          total: Number(request.headers["x-upload-content-length"]),
          parts: [],
          received: 0,
        });
        const location = `${this.origin}/upload/drive/v3/files?uploadType=resumable&upload_id=${id}`;
        return json(200, {}, { location });
      }
      case "chunk": {
        const session = this.sessions.get(url.searchParams.get("upload_id"));
        const range = request.headers["content-range"].match(/^bytes (\d+)-(\d+)\/(\d+)$/);
        assert.equal(Number(range[1]), session.received);
        assert.equal(Number(range[2]) - Number(range[1]) + 1, body.length);
        assert.equal(Number(range[3]), session.total);
        session.parts.push(body);
        session.received += body.length;
        if (session.received < session.total) {
          response.writeHead(308, { range: `bytes=0-${session.received - 1}` });
          return response.end();
        }
        assert.equal(body.length <= 9 * MIB, true);
        const bytes = Buffer.concat(session.parts);
        const file = { ...session.file, bytes, checksum: sha256(bytes), trashed: false };
        assert.equal(this.files.has(file.id), false);
        this.files.set(file.id, file);
        return json(200, this.metadata(file));
      }
      case "metadata":
      case "download": {
        const file = this.files.get(url.pathname.split("/").at(-1));
        if (!file) return json(404, {});
        if (call.kind === "metadata") return json(200, this.metadata(file));
        response.writeHead(200, { "content-length": file.bytes.length });
        for (let offset = 0; offset < file.bytes.length; offset += MIB) {
          await sleep(this.delay / 5);
          if (!response.write(file.bytes.subarray(offset, offset + MIB))) {
            await once(response, "drain");
          }
        }
        return response.end();
      }
      default:
        throw new Error(`unexpected request: ${request.method} ${request.url}`);
    }
  }

  kind({ method, path, query }) {
    if (method === "POST" && path === "/token") return "token";
    if (method === "POST" && path === "/upload/drive/v3/files") return "session";
    if (method === "PUT" && path === "/upload/drive/v3/files") return "chunk";
    if (method === "GET" && path === "/drive/v3/about") return "quota";
    if (method === "GET" && path === "/drive/v3/files/generateIds") return "id";
    if (method === "GET" && /^\/drive\/v3\/files\/[^/]+$/.test(path)) {
      return query.get("alt") === "media" ? "download" : "metadata";
    }
    return "unexpected";
  }
}

/** One test environment: a Worker, its database, Control, the buckets, Google. */
class Lab {
  constructor(name) {
    this.name = name;
    this.directory = join(scratch, name);
    this.google = new FakeGoogle();
    this.keys = { 1: randomBytes(32) };
    this.variables = { OFFSITE_ENABLED: "true" };
    this.objects = new Map();
    this.heapMiB = 48;
  }

  fingerprint(number) {
    return execFileSync(carrack, ["offsite", "key", "check"], {
      input: `${keyText(number, this.keys[number])}\n`,
      encoding: "utf8",
    }).match(/[0-9a-f]{16}/)[0];
  }

  options() {
    const numbers = Object.keys(this.keys).map(Number);
    const secrets = numbers.map((number) => [
      `OFFSITE_KEY_${number}`,
      keyText(number, this.keys[number]),
    ]);
    return {
      compatibilityDate: "2026-07-23",
      compatibilityFlags: ["nodejs_compat", "nodejs_compat_do_not_populate_process_env"],
      inspectorPort: 0,
      modules: true,
      modulesRoot: dirname(entry),
      scriptPath: entry,
      modulesRules: [{ type: "CompiledWasm", include: ["**/*.wasm"] }],
      d1Databases: ["OFFSITE_DB", "CONTROL_DB"],
      r2Buckets: [...Object.values(BUCKETS), "BACKFILL_OBJECTS"],
      d1Persist: join(this.directory, "d1"),
      r2Persist: join(this.directory, "r2"),
      bindings: {
        OFFSITE_BUNDLE_MIB: "28",
        OFFSITE_SINKS: { [SINK]: { kind: "google", folder_id: FOLDER } },
        OFFSITE_DATASETS: { [DATASET]: { sinks: [SINK] } },
        OFFSITE_BUCKETS: BUCKETS,
        OFFSITE_GOOGLE_TEST_ORIGIN: this.google.origin,
        OFFSITE_ACTIVE_KEY: String(Math.max(...numbers)),
        OFFSITE_KEY_FINGERPRINTS: Object.fromEntries(
          numbers.map((number) => [number, this.fingerprint(number)]),
        ),
        GOOGLE_CLIENT_ID: "test-client",
        GOOGLE_CLIENT_SECRET: "test-client-secret",
        GOOGLE_REFRESH_TOKEN: "test-refresh-token",
        ...Object.fromEntries(secrets),
        ...this.variables,
      },
    };
  }

  async start() {
    await this.google.start();
    await this.connect();
    await execute(this.db, fs.readFileSync(join(root, "apps/offsite-worker/migrations/0001_offsite.sql"), "utf8"));
    // The real Control tables, without references to tables that are not needed.
    for (const [file, table] of [
      ["0003_incremental_catalog", "datasets"],
      ["0083_sui_checkpoint_batch_materialization", "materialization_obligations"],
      ["0098_segment_stream_materialization", "segment_stream_sources"],
      ["0098_segment_stream_materialization", "segment_stream_receipts"],
    ]) {
      const migration = fs.readFileSync(join(root, `apps/control-worker/migrations/${file}.sql`), "utf8");
      const sql = migration.match(new RegExp(`CREATE TABLE ${table} \\([\\s\\S]*?\\n\\);`))[0];
      await execute(
        this.control,
        sql.replace(/,\s*FOREIGN KEY \([^)]*\)\s*REFERENCES \w+\([^)]*\)/g, "").replace(/ REFERENCES \w+\(\w+\)/g, ""),
      );
    }
    await this.addDataset(DATASET);
    await this.addStream(STREAM);
    return this;
  }

  async connect() {
    process.env.OFFSITE_TEST_HEAP_MIB = String(this.heapMiB);
    this.miniflare = new Miniflare(this.options());
    this.db = await this.miniflare.getD1Database("OFFSITE_DB");
    this.control = await this.miniflare.getD1Database("CONTROL_DB");
    this.raw = await this.miniflare.getR2Bucket(BUCKETS["raw-asia"]);
    this.backfill = await this.miniflare.getR2Bucket("BACKFILL_OBJECTS");
    this.worker = await this.miniflare.getWorker();
  }

  async restart() {
    await this.miniflare.dispose();
    await this.connect();
  }

  async stop() {
    await this.miniflare.dispose();
    this.google.stop();
  }

  addDataset(dataset, status = "active") {
    return this.control
      .prepare("INSERT INTO datasets VALUES (?1, 'source', ?1, 'test', '{}', 1, ?2, 1, 1)")
      .bind(dataset, status).run();
  }

  addStream(stream, { dataset = DATASET, bucket = "raw-asia" } = {}) {
    return this.control
      .prepare(`INSERT INTO segment_stream_sources VALUES (?1, ?2, 'test', 'executor', 1, ?3,
        'SEGMENT_STREAM_R2_FIXTURE', 'catalog', ?1, ?1, 10, NULL, 0, 'active', NULL, 1, 1)`)
      .bind(stream, dataset, bucket).run();
  }

  /** Records one object like Control does. `bucket` is the recorded bucket. */
  async record(id, size, options = {}) {
    const { inRaw = true, age = 0, key = id, stream = STREAM, bucket, name = `${id}.jsonl` } = options;
    // Random data does not compress, so the stored size is about `size`.
    const plain = randomBytes(size);
    const stored = zlib.zstdCompressSync(plain);
    const object = { name, key: `live/${id}.jsonl.zst`, plain, stored };
    this.objects.set(name, object);
    if (inRaw) {
      const raw = bucket ? await this.miniflare.getR2Bucket(BUCKETS[bucket]) : this.raw;
      await raw.put(object.key, stored);
    }
    await this.control
      .prepare("INSERT INTO segment_stream_receipts VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")
      .bind(stream, `receipts/${key}.json`, sha256(key), name, object.key,
        sha256(plain), plain.length, sha256(stored), stored.length, `batch-${id}`, Date.now() - age)
      .run();
    if (bucket) await this.recordBucket(`batch-${id}`, bucket);
    return object;
  }

  recordBucket(batch, bucket) {
    return this.control
      .prepare(`INSERT INTO materialization_obligations VALUES (?, 1, 'segment_upload_set', 'accepted',
        ?, 'reference', NULL, ?, 1, 1, 1, NULL)`)
      .bind(batch, bucket, sha256(batch)).run();
  }

  /** Uploads an object like Hawk does: compressed again, so the bytes differ. */
  async hawkUpload({ plain }, padding = 0) {
    const frame = zlib.zstdCompressSync(plain, { params: { [zlib.constants.ZSTD_c_checksumFlag]: 1 } });
    // A skippable frame makes the stored file larger without changing its content.
    const skippable = Buffer.alloc(8 + padding);
    skippable.writeUInt32LE(0x184d2a50, 0);
    skippable.writeUInt32LE(padding, 4);
    const stored = Buffer.concat(padding ? [frame, skippable] : [frame]);
    await this.backfill.put(`objects/${sha256(plain)}/${sha256(stored)}`, stored);
  }

  async tick() {
    await this.worker.scheduled({ cron: "* * * * *" });
    return this.one("SELECT last_error, lease_owner FROM worker_state");
  }

  async status() {
    const response = await this.miniflare.dispatchFetch("http://offsite/status");
    assert.equal(response.status, 200);
    return response.json();
  }

  async alerts() {
    return (await this.status()).alerts.map(({ kind }) => kind);
  }

  run(sql) {
    return this.db.prepare(sql).run();
  }

  one(sql) {
    return this.db.prepare(sql).first();
  }

  /** A bundle of the first stream and its copy in the first sink. */
  bundle(sequence, sink = SINK) {
    return this.one(`SELECT * FROM bundle_copies JOIN bundles USING (stream, sequence)
      WHERE stream = 1 AND sequence = ${sequence} AND sink_id = '${sink}'`);
  }

  /** Makes everything due now, as if time had passed. */
  async later() {
    await this.run("UPDATE objects SET next_try_at_ms = 0, available_at_ms = 1");
    await this.run("UPDATE bundle_copies SET next_try_at_ms = 0");
  }

  /** Forces a new import scan on the next run. */
  rescan() {
    return this.run("UPDATE streams SET scan_started_at_ms = 1, scan_completed_at_ms = 2");
  }

  /** Restores every Google file with the operator's command. */
  restore(numbers = Object.keys(this.keys).map(Number)) {
    const files = fs.mkdtempSync(join(this.directory, "files-"));
    const output = join(files, "restored");
    const source = join(files, "google");
    fs.mkdirSync(source);
    for (const file of this.google.files.values()) {
      fs.writeFileSync(join(source, file.name), file.bytes);
    }
    execFileSync(carrack, ["offsite", "restore", source, output], {
      input: numbers.map((number) => `${keyText(number, this.keys[number])}\n`).join(""),
      encoding: "utf8",
    });
    const restored = new Map();
    const directory = join(output, "files");
    const entries = fs.existsSync(directory) ? fs.readdirSync(directory, { recursive: true, withFileTypes: true }) : [];
    for (const entry of entries.filter((entry) => entry.isFile())) {
      const path = join(entry.parentPath, entry.name);
      // Without the dataset folder.
      restored.set(path.slice(directory.length + 1).replace(/^[^/]+\//, ""), fs.readFileSync(path));
    }
    return { report: JSON.parse(fs.readFileSync(join(output, "REPORT.json"))), restored, output };
  }

  /** The bundle numbers in a restore report. */
  archive(report, owner = OWNER) {
    const archives = Object.values(report.datasets[owner].archives);
    assert.equal(archives.length, 1);
    return archives[0];
  }

  assertRestores(names) {
    const { restored } = this.restore();
    assert.deepEqual([...restored.keys()].sort(), [...names].sort());
    for (const name of names) {
      assert.ok(restored.get(name).equals(this.objects.get(name).plain), name);
    }
  }
}

/** The report's name for one version of an object. */
function label({ name, plain }) {
  return `${name} (${sha256(plain)})`;
}

async function execute(database, sql) {
  const statements = sql.replace(/--.*$/gm, "").split(";").map((text) => text.trim());
  for (const statement of statements.filter(Boolean)) await database.prepare(statement).run();
}

async function control(lab) {
  const rows = [];
  for (const table of ["datasets", "segment_stream_sources", "segment_stream_receipts", "materialization_obligations"]) {
    rows.push((await lab.control.prepare(`SELECT * FROM ${table} ORDER BY 1, 2`).all()).results);
  }
  for (const binding of [...Object.values(BUCKETS), "BACKFILL_OBJECTS"]) {
    const bucket = await lab.miniflare.getR2Bucket(binding);
    rows.push((await bucket.list()).objects.map(({ key, etag }) => [key, etag]));
  }
  return sha256(JSON.stringify(rows));
}

/** Samples V8 heap, external buffers and Wasm memory through the inspector. */
async function sampleMemory(miniflare) {
  const inspector = await miniflare.getInspectorURL();
  inspector.protocol = "http:";
  inspector.pathname = "/json/list";
  const targets = await (await fetch(inspector)).json();
  const target = targets.find((item) => item.id === "core:user:");
  assert.ok(target, "inspector target not found");
  const socket = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((resolve, reject) => {
    socket.addEventListener("open", resolve, { once: true });
    socket.addEventListener("error", reject, { once: true });
  });
  let id = 0;
  const pending = new Map();
  socket.addEventListener("message", ({ data }) => {
    const message = JSON.parse(data);
    pending.get(message.id)?.(message.result);
    pending.delete(message.id);
  });
  const call = (method) =>
    new Promise((resolve) => {
      pending.set(++id, resolve);
      socket.send(JSON.stringify({ id, method }));
    });
  await call("Runtime.enable");
  let peak = 0;
  let detail;
  let samples = 0;
  let busy = false;
  const timer = setInterval(async () => {
    if (busy) return;
    busy = true;
    const usage = await call("Runtime.getHeapUsage");
    busy = false;
    samples += 1;
    const total = usage.totalSize + (usage.backingStorageSize ?? 0) + (usage.embedderHeapUsedSize ?? 0);
    if (total > peak) [peak, detail] = [total, usage];
  }, 5);
  return () => {
    clearInterval(timer);
    socket.close();
    assert.ok(samples >= 20, `only ${samples} memory samples`);
    return { peak, detail, samples };
  };
}

function cpuMilliseconds() {
  const children = fs.readFileSync(`/proc/self/task/${process.pid}/children`, "utf8").trim().split(/ +/);
  const pid = children.find((candidate) => {
    try {
      return fs.readlinkSync(`/proc/${candidate}/exe`).endsWith("/workerd");
    } catch {
      return false;
    }
  });
  const fields = fs.readFileSync(`/proc/${pid}/stat`, "utf8").split(") ")[1].split(" ");
  return (Number(fields[11]) + Number(fields[12])) * 10;
}

const tests = {
  async "a full bundle fits the Worker limits and restores"(lab) {
    // Ten objects of 2.8 MiB: the largest bundle that 28 MiB allows.
    for (let index = 0; index < 10; index += 1) await lab.record(`s${index}`, 2.79 * MIB);
    await lab.record("extra", 2.79 * MIB, { age: HOUR });
    const before = await control(lab);
    lab.google.delay = 50;
    const stop = await sampleMemory(lab.miniflare);
    const cpu = cpuMilliseconds();
    const started = performance.now();
    const state = await lab.tick();
    const wall = performance.now() - started;
    const { peak, detail, samples } = stop();
    lab.google.delay = 0;
    assert.equal(state.last_error, null);
    assert.equal(state.lease_owner, null);
    const bundle = await lab.bundle(1);
    assert.equal(bundle.state, "verified");
    assert.ok(bundle.plaintext_bytes > 27 * MIB, `${bundle.plaintext_bytes}`);
    assert.ok(bundle.plaintext_bytes <= 28 * MIB);
    const result = {
      plaintextMiB: bundle.plaintext_bytes / MIB,
      peakIsolateMiB: peak / MIB,
      cpuMs: cpuMilliseconds() - cpu,
      wallMs: Math.round(wall),
      samples,
      detail,
    };
    console.log(`  full bundle: ${JSON.stringify(result)}`);
    assert.ok(peak <= PEAK_LIMIT, "peak isolate memory is above 100 MiB");
    assert.equal(await control(lab), before, "the Worker changed data it does not own");
    // The oldest segment waits for more data, then for its age.
    await lab.tick();
    assert.equal(await lab.bundle(2), null);
    await lab.later();
    await lab.tick();
    assert.equal((await lab.bundle(2)).state, "verified");
    lab.assertRestores(lab.objects.keys());
    assert.deepEqual(await lab.alerts(), []);
  },

  async "one object as large as a bundle fits the memory limit"(lab) {
    // Miniflare's own R2 needs more heap than the Worker for such an object.
    lab.heapMiB = 256;
    await lab.restart();
    const large = await lab.record("large", 27.9 * MIB);
    await lab.record("too-large", 28 * MIB, { age: HOUR });
    lab.google.delay = 50;
    const stop = await sampleMemory(lab.miniflare);
    assert.equal((await lab.tick()).last_error, null);
    // The first run waits for a full bundle or for 24 hours.
    await lab.later();
    assert.equal((await lab.tick()).last_error, null);
    assert.equal((await lab.bundle(1)).state, "verified");
    const left = await lab.one("SELECT source FROM objects WHERE name = 'too-large.jsonl'");
    assert.equal(left.source, "unusable");
    assert.deepEqual(await lab.alerts(), ["offsite_backup_overdue"]);
    // The replacement is as large as any bundle may be.
    await lab.raw.delete(large.key);
    await lab.hawkUpload(large, 4 * MIB);
    await lab.run("UPDATE bundle_copies SET state = 'pending'");
    for (let run = 0; run < 3; run += 1) await lab.tick();
    const { peak } = stop();
    const replacement = await lab.bundle(2);
    assert.equal(replacement.state, "verified");
    assert.ok(replacement.plaintext_bytes > 31.8 * MIB && replacement.plaintext_bytes <= 32 * MIB);
    console.log(`  large object: ${(peak / MIB).toFixed(1)} MiB`);
    assert.ok(peak <= PEAK_LIMIT, "peak isolate memory is above 100 MiB");
    lab.assertRestores(["large.jsonl"]);
  },

  async "a wrong key or a switched-off Worker does nothing"(lab) {
    await lab.record("a", 1000);
    lab.variables = { OFFSITE_ENABLED: "false" };
    await lab.restart();
    await lab.tick();
    assert.deepEqual(lab.google.requests, []);
    assert.equal(await lab.one("SELECT 1 FROM objects"), null);
    assert.deepEqual(await lab.alerts(), []);
    for (const variables of [
      { OFFSITE_KEY_FINGERPRINTS: { 1: "0".repeat(16) } },
      { OFFSITE_KEY_1: keyText(2, lab.keys[1]) },
      { OFFSITE_KEY_1: "" },
      { OFFSITE_ACTIVE_KEY: "2" },
    ]) {
      lab.variables = { OFFSITE_ENABLED: "true", ...variables };
      await lab.restart();
      const { last_error } = await lab.tick();
      assert.match(last_error, /^key_(fingerprint_mismatch|missing|invalid):[12]$/);
      assert.deepEqual(lab.google.requests, []);
    }
    await lab.run("UPDATE worker_state SET enabled_at_ms = 1");
    assert.ok((await lab.alerts()).includes("offsite_worker_stalled"));
    const text = JSON.stringify(await lab.status());
    assert.ok(!text.includes("carrack-key-"));
  },

  async "failed uploads are retried as new files"(lab) {
    await lab.record("a", 10 * MIB);
    await lab.tick();
    const faults = [
      // Google refuses a chunk.
      ["chunk", (_, { json }) => json(503, {})],
      // The final chunk is stored but the answer is lost.
      ["chunk", async (call, { response, body }) => {
        const session = lab.google.sessions.get(call.query.get("upload_id"));
        if (session.received + body.length < session.total) return false;
        const bytes = Buffer.concat([...session.parts, body]);
        lab.google.files.set(session.file.id, {
          ...session.file, bytes, checksum: sha256(bytes), trashed: false,
        });
        return response.destroy();
      }],
      ["id", (_, { json }) => json(500, {})],
      ["session", (_, { json }) => json(403, {})],
      // The download ends early.
      ["download", (_, { response }) => {
        const file = [...lab.google.files.values()].at(-1);
        response.writeHead(200, { "content-length": file.bytes.length });
        response.write(file.bytes.subarray(0, 5 * MIB));
        setTimeout(() => response.destroy(), 50);
      }],
      // Google returns other bytes than it received.
      ["download", (_, { response }) => {
        const bytes = Buffer.from([...lab.google.files.values()].at(-1).bytes);
        bytes[9 * MIB] ^= 1;
        response.end(bytes);
      }],
      // The file was trashed during the upload.
      ["metadata", () => {
        [...lab.google.files.values()].at(-1).trashed = true;
        return false;
      }],
    ];
    for (const [index, [kind, action]] of faults.entries()) {
      let used = false;
      lab.google.fault = async (call, tools) => {
        if (call.kind !== kind || (used && kind !== "chunk")) return false;
        used = true;
        return (await action(call, tools)) !== false;
      };
      await lab.later();
      const { last_error } = await lab.tick();
      assert.ok(used && last_error, `${kind} ${index}`);
      const bundle = await lab.bundle(1);
      assert.equal(bundle.state, "pending", `${kind} ${index}`);
      assert.equal(bundle.attempt, index + 1);
      assert.equal(bundle.failures, index + 1);
      assert.ok(bundle.next_try_at_ms > Date.now() + 50_000);
      // The retry waits.
      lab.google.requests = [];
      await lab.tick();
      assert.ok(!lab.google.requests.includes("session"));
    }
    assert.ok((await lab.alerts()).includes("offsite_verification_failed"));
    lab.google.fault = undefined;
    await lab.later();
    assert.equal((await lab.tick()).last_error, null);
    const bundle = await lab.bundle(1);
    assert.deepEqual([bundle.state, bundle.failures, bundle.attempt], ["verified", 0, faults.length + 1]);
    assert.ok(lab.google.files.get(bundle.remote_id).name.endsWith(`-a${faults.length + 1}.tar.carrenc1`));
    // Leftover files do not disturb a restore.
    lab.assertRestores(["a.jsonl"]);
    assert.deepEqual(await lab.alerts(), []);
  },

  async "a refused Google authorization raises an alert until it works"(lab) {
    await lab.record("a", 1000);
    await lab.tick();
    await lab.later();
    lab.google.fault = (call, { json }) => {
      if (call.kind !== "token") return false;
      json(400, { error: "invalid_grant" });
      return true;
    };
    await lab.tick();
    // Google being away is not a failure of the waiting object.
    assert.deepEqual(await lab.alerts(), ["offsite_google_unavailable"]);
    assert.equal((await lab.one("SELECT failures FROM objects")).failures, 0);
    lab.google.fault = undefined;
    await lab.later();
    await lab.tick();
    assert.deepEqual(await lab.alerts(), []);
    assert.equal((await lab.bundle(1)).state, "verified");
  },

  async "a run without the lease cannot record anything"(lab) {
    await lab.record("a", 1000);
    await lab.tick();
    await lab.later();
    // Another run holds the lease.
    await lab.run(`UPDATE worker_state SET lease_owner = 'other', lease_expires_at_ms = ${Date.now() + HOUR}`);
    await lab.tick();
    assert.equal(await lab.bundle(1), null);
    await lab.run("UPDATE worker_state SET lease_expires_at_ms = 1");
    // The lease is lost before the bundle is built.
    lab.google.fault = async (call) => {
      if (call.kind === "quota") await lab.run("UPDATE worker_state SET lease_owner = 'other'");
      return false;
    };
    await lab.run("UPDATE sinks SET checked_at_ms = 0");
    await lab.tick();
    assert.equal(await lab.bundle(1), null);
    const untouched = await lab.one("SELECT failures, last_error FROM objects");
    assert.deepEqual(untouched, { failures: 0, last_error: null });
    assert.equal((await lab.one("SELECT checked_at_ms AS at FROM sinks")).at, 0);
    await lab.run("UPDATE worker_state SET lease_expires_at_ms = 1");
    await lab.run("UPDATE sinks SET checked_at_ms = 9e12");
    // The lease is lost during the read-back.
    lab.google.fault = async (call) => {
      if (call.kind === "download") await lab.run("UPDATE worker_state SET lease_owner = 'other'");
      return false;
    };
    await lab.tick();
    const bundle = await lab.bundle(1);
    assert.deepEqual([bundle.state, bundle.last_error], ["pending", "run_did_not_finish"]);
    assert.equal((await lab.one("SELECT lease_owner FROM worker_state")).lease_owner, "other");
  },

  async "a killed run counts as a failure and does not block others"(lab) {
    await lab.record("a", 1000);
    await lab.tick();
    await lab.later();
    const hanging = new Promise((resolve) => {
      lab.google.fault = (call) => {
        if (call.kind !== "download") return false;
        resolve();
        return true;
      };
    });
    lab.worker.scheduled({ cron: "* * * * *" }).catch(() => {});
    await hanging;
    await lab.restart();
    lab.google.fault = undefined;
    const killed = await lab.bundle(1);
    assert.deepEqual([killed.state, killed.failures, killed.last_error],
      ["pending", 1, "run_did_not_finish"]);
    await lab.run("UPDATE worker_state SET lease_expires_at_ms = 1");
    await lab.record("b", 1000);
    await lab.rescan();
    await lab.tick();
    await lab.run("UPDATE objects SET available_at_ms = 1");
    await lab.tick();
    assert.equal((await lab.bundle(2)).state, "verified");
    assert.equal((await lab.bundle(1)).state, "pending");
    await lab.later();
    await lab.tick();
    assert.equal((await lab.bundle(1)).state, "verified");
  },

  async "lost and damaged Google files are found and rebuilt"(lab) {
    await lab.record("a", 1000);
    await lab.record("b", 1000);
    await lab.tick();
    await lab.later();
    await lab.tick();
    const damage = [
      (file) => { file.trashed = true; },
      (file) => { file.parents = ["somewhere-else-0001"]; },
      (file) => { file.bytes[200] ^= 1; },
      (file) => { file.bytes = file.bytes.subarray(0, 500); },
      (file) => lab.google.files.delete(file.id),
    ];
    for (const [index, action] of damage.entries()) {
      const before = await lab.bundle(1);
      assert.equal(before.state, "verified");
      action(lab.google.files.get(before.remote_id));
      // Not due yet.
      await lab.tick();
      assert.equal((await lab.bundle(1)).state, "verified");
      await lab.run(`UPDATE bundle_copies SET checked_at_ms = ${Date.now() - 91 * DAY}`);
      await lab.tick();
      assert.equal((await lab.bundle(1)).state, "pending", `${index}`);
      assert.deepEqual(await lab.alerts(), ["offsite_verification_failed"]);
      await lab.tick();
      const after = await lab.bundle(1);
      assert.equal(after.state, "verified");
      assert.notEqual(after.remote_id, before.remote_id);
      // Control asks only every five minutes, so the alert outlives the repair.
      assert.deepEqual(await lab.alerts(), ["offsite_verification_failed"]);
      await lab.run("UPDATE bundle_copies SET damaged_at_ms = 1 WHERE damaged_at_ms IS NOT NULL");
      assert.deepEqual(await lab.alerts(), []);
    }
    // A healthy re-read only renews the check time.
    const before = await lab.bundle(1);
    await lab.run(`UPDATE bundle_copies SET checked_at_ms = ${Date.now() - 98 * DAY}`);
    assert.deepEqual(await lab.alerts(), ["offsite_verification_failed"]);
    await lab.tick();
    const after = await lab.bundle(1);
    assert.ok(after.checked_at_ms > Date.now() - HOUR);
    assert.equal(after.remote_id, before.remote_id);
    lab.assertRestores(["a.jsonl", "b.jsonl"]);
  },

  async "objects gone from raw are taken from the Hawk upload"(lab) {
    const old = await lab.record("old", 1000, { inRaw: false, age: 60 * DAY });
    const wrong = await lab.record("wrong", 1000, { age: 60 * DAY });
    await lab.raw.put(wrong.key, randomBytes(wrong.stored.length));
    await lab.record("new", 1000);
    await lab.tick();
    for (let run = 0; run < 3; run += 1) {
      await lab.later();
      await lab.tick();
    }
    const sources = () => lab.db
      .prepare("SELECT name, source FROM objects ORDER BY 1").all()
      .then(({ results }) => results.map(({ source }) => source));
    assert.deepEqual(await sources(), ["raw", "absent", "absent"]);
    // Old data that waits for Hawk is counted but not an alert. Damage is one.
    const status = await lab.status();
    assert.deepEqual(status.waiting, { absent: 2 });
    assert.equal(status.alerts.length, 1);
    assert.match(status.alerts[0].detail, /wrong.jsonl is in no bucket: object_damaged/);
    // A damaged upload from Hawk is tried once, until Hawk uploads good bytes.
    const bad = `objects/${sha256(wrong.plain)}/${sha256("bad")}`;
    await lab.backfill.put(bad, randomBytes(500));
    await lab.tick();
    await lab.later();
    for (let run = 0; run < 3; run += 1) await lab.tick();
    assert.deepEqual(await sources(), ["raw", "absent", "absent"]);
    await lab.backfill.delete(bad);
    await lab.hawkUpload(old);
    // Backfill that does not progress is reported even while live data does.
    await lab.tick();
    await lab.run("UPDATE objects SET available_at_ms = 1, next_try_at_ms = 9e12 WHERE source = 'backfill'");
    assert.ok((await lab.alerts()).includes("offsite_backup_overdue"));
    await lab.backfill.put("notes.txt", "ignored");
    await lab.tick();
    await lab.later();
    await lab.tick();
    assert.deepEqual(await sources(), ["raw", "backfill", "absent"]);
    lab.assertRestores(["new.jsonl", "old.jsonl"]);
    await lab.hawkUpload(wrong);
    await lab.tick();
    await lab.later();
    await lab.tick();
    // Exists nowhere and never had a bundle: the restore must still report it.
    const gone = await lab.record("gone", 1000, { inRaw: false, age: 60 * DAY });
    await lab.rescan();
    await lab.tick();
    await lab.later();
    await lab.tick();
    await lab.run("UPDATE objects SET source = 'lost' WHERE name = 'gone.jsonl' AND source = 'absent'");
    await lab.tick();
    const { report } = lab.restore();
    assert.deepEqual(report.datasets[OWNER].lost_objects, [label(gone)]);
    lab.assertRestores(["new.jsonl", "old.jsonl", "wrong.jsonl"]);
    assert.deepEqual(await lab.alerts(), []);
  },

  async "an object that exists nowhere can be confirmed as lost"(lab) {
    const a = await lab.record("a", 1000);
    await lab.record("b", 1000);
    await lab.tick();
    await lab.later();
    await lab.tick();
    lab.google.files.delete((await lab.bundle(1)).remote_id);
    await lab.raw.delete(a.key);
    await lab.run("UPDATE bundle_copies SET checked_at_ms = 1");
    for (let run = 0; run < 3; run += 1) assert.equal((await lab.tick()).last_error, null);
    // Waiting for an object is not a failure, but the damage stays reported.
    const waiting = await lab.bundle(1);
    assert.deepEqual([waiting.last_error, waiting.failures], ["object_missing_or_damaged", 1]);
    assert.ok((await lab.alerts()).includes("offsite_verification_failed"));
    // Other bundles continue.
    await lab.record("c", 1000);
    await lab.rescan();
    await lab.tick();
    await lab.run("UPDATE objects SET available_at_ms = 1");
    await lab.tick();
    assert.equal((await lab.bundle(2)).state, "verified");
    await lab.run("UPDATE objects SET source = 'lost' WHERE name = 'a.jsonl'");
    await lab.tick();
    // The bundle never changes: a new one takes over what is left.
    assert.equal((await lab.bundle(1)).state, "retired");
    const replacement = await lab.bundle(3);
    assert.deepEqual([replacement.state, replacement.replaces], ["verified", 1]);
    const { report } = lab.restore();
    assert.deepEqual(report.datasets[OWNER].lost_objects, [label(a)]);
    assert.deepEqual(lab.archive(report), { highest_bundle: 3, missing_bundles: [] });
    lab.assertRestores(["b.jsonl", "c.jsonl"]);
  },

  async "objects recorded out of order are imported"(lab) {
    // More than one page, and a late key that sorts before all others.
    for (let index = 0; index < 1100; index += 1) {
      await lab.record(`s${String(index).padStart(5, "0")}`, 10, { age: 2 * HOUR, inRaw: false });
    }
    for (let run = 0; run < 3; run += 1) await lab.tick();
    await lab.record("late", 10, { key: "a-sorts-first" });
    const count = () => lab.one("SELECT COUNT(*) AS count FROM objects").then((row) => row.count);
    assert.equal(await count(), 1100);
    await lab.tick();
    assert.equal(await count(), 1100);
    await lab.rescan();
    for (let run = 0; run < 3; run += 1) await lab.tick();
    assert.equal(await count(), 1101);
    const complete = "SELECT count_mismatch_since_ms AS since FROM streams";
    assert.equal((await lab.one(complete)).since, null);
    // A row that Control no longer has is a difference.
    await lab.control.prepare("DELETE FROM segment_stream_receipts WHERE segment_name = 's00007.jsonl'").run();
    await lab.rescan();
    for (let run = 0; run < 3; run += 1) await lab.tick();
    assert.ok((await lab.one(complete)).since > 0);
    await lab.run("UPDATE streams SET count_mismatch_since_ms = 1");
    assert.ok((await lab.alerts()).includes("offsite_backup_overdue"));
  },

  async "all streams are scanned in turn and a bad one is skipped"(lab) {
    const streams = ["a-idle", "b-busy", "c-busy"];
    for (const stream of streams) {
      await lab.addStream(stream);
      await lab.record(stream, 10, { stream, inRaw: false, age: 2 * HOUR });
    }
    for (let round = 0; round < 2; round += 1) {
      for (let run = 0; run < 4; run += 1) await lab.tick();
      const { results } = await lab.db.prepare("SELECT scan_completed_at_ms AS at FROM streams").all();
      assert.equal(results.length, 4);
      assert.ok(results.every(({ at }) => at > Date.now() - HOUR), JSON.stringify(results));
      // Every scan took longer than an hour.
      await lab.run("UPDATE streams SET scan_started_at_ms = 1, scan_completed_at_ms = 2 + rowid");
    }
    assert.equal((await lab.one("SELECT COUNT(*) AS count FROM objects")).count, 3);
    // Two rows with one name cannot come from Control. Such a page fails.
    await lab.run(`CREATE TRIGGER broken BEFORE UPDATE OF scan_cursor ON streams
      WHEN NEW.stream_id = 'b-busy' AND NEW.scan_cursor <> '' BEGIN SELECT RAISE(ABORT, 'bad page'); END`);
    const errors = [];
    for (let run = 0; run < 4; run += 1) errors.push((await lab.tick()).last_error);
    assert.equal(errors.filter(Boolean).length, 1, JSON.stringify(errors));
    const done = await lab.one(`SELECT COUNT(*) AS count FROM streams WHERE scan_completed_at_ms > ${Date.now() - HOUR}`);
    assert.equal(done.count, 3);
  },

  async "each dataset needs a decision"(lab) {
    const objects = ["excluded", "undecided", "unsupported", "disabled", "moved"];
    for (const dataset of objects) await lab.addDataset(dataset, dataset === "disabled" ? "disabled" : "active");
    for (const dataset of ["excluded", "undecided", "moved"]) {
      await lab.addStream(dataset, { dataset });
      await lab.record(dataset, 1000, { stream: dataset });
    }
    await lab.record("a", 1000);
    const decide = async (datasets) => {
      lab.variables.OFFSITE_DATASETS = { [DATASET]: { sinks: [SINK] }, ...datasets };
      await lab.restart();
      await lab.rescan();
      for (let run = 0; run < 3; run += 1) await lab.tick();
      await lab.later();
      for (let run = 0; run < 3; run += 1) await lab.tick();
      return (await lab.status()).alerts.map(({ detail }) => detail);
    };
    const details = await decide({
      excluded: { exclude: "the provider still serves it" },
      unsupported: { sinks: [SINK] },
      moved: { sinks: ["nowhere"] },
      unknown: { sinks: [SINK] },
    });
    assert.deepEqual(details, [
      "dataset moved names the unknown sink nowhere",
      "dataset undecided has no backup decision",
      "dataset unsupported has no supported import",
      "dataset unknown is not an active dataset",
    ]);
    assert.equal((await lab.bundle(1)).state, "verified");
    lab.assertRestores(["a.jsonl"]);
    // A decision starts the backup, and a withdrawn one stops it.
    const all = Object.fromEntries(["undecided", "moved"].map((dataset) => [dataset, { sinks: [SINK] }]));
    const excluded = { exclude: "no longer needed" };
    assert.deepEqual(await decide({ ...all, excluded, unsupported: excluded }), []);
    lab.assertRestores(["a.jsonl", "moved.jsonl", "undecided.jsonl"]);
    await lab.record("later", 1000, { stream: "undecided" });
    const before = lab.google.files.size;
    assert.deepEqual(await decide({ excluded, undecided: excluded, unsupported: excluded, moved: { exclude: " " } }),
      ["dataset moved is excluded without a reason"]);
    assert.equal(lab.google.files.size, before);
    // A stream never continues the numbers of another dataset.
    await lab.control.prepare("UPDATE segment_stream_sources SET dataset_id = 'excluded' WHERE stream_id = 'moved'").run();
    assert.deepEqual(
      await decide({ ...all, excluded: { sinks: [SINK] }, unsupported: excluded }),
      [
        "stream moved moved to dataset excluded",
        "dataset moved has no supported import",
        "import of moved/moved is incomplete or overdue",
      ],
    );
  },

  async "objects come from the recorded bucket and keep their versions"(lab) {
    await lab.addStream("europe", { bucket: "raw-europe" });
    await lab.record("2026-a", 1000, { name: "2026/12/a.json" });
    // The stream used another bucket earlier.
    await lab.record("2026-b", 1000, { name: "2026/12/b.json", bucket: "raw-europe" });
    await lab.record("c", 1000, { stream: "europe", bucket: "raw-europe", name: "c" });
    await lab.record("d", 1000, { inRaw: false, name: "d" });
    await lab.recordBucket("batch-d", "raw-brazil");
    for (let run = 0; run < 3; run += 1) await lab.tick();
    await lab.later();
    for (let run = 0; run < 3; run += 1) await lab.tick();
    lab.assertRestores(["2026/12/a.json", "2026/12/b.json", "c"]);
    const { alerts } = await lab.status();
    assert.deepEqual(alerts.map(({ detail }) => detail), [
      "objects wait because bucket raw-brazil has no binding",
      `object ${DATASET}/${STREAM}/d is not backed up: raw`,
    ].slice(0, alerts.length));
    assert.ok(alerts.length >= 1);
    // Only its own objects wait for the bucket.
    assert.equal((await lab.one("SELECT source FROM objects WHERE name = 'd'")).source, "raw");
    // A second version of a name, as a later import may deliver it.
    const second = randomBytes(1000);
    await lab.raw.put("second", second);
    await lab.run(`INSERT INTO objects(stream, name, sha256, bytes, encoding, stored_sha256, stored_bytes,
        discovered_at_ms, import_key, batch_task_id, bucket, object_key, available_at_ms)
      VALUES ((SELECT stream FROM streams WHERE stream_id = '${STREAM}'), '2026/12/a.json', '${sha256(second)}', 1000, 'identity', '${sha256(second)}', 1000,
        1, 'second', 'x', 'raw-asia', 'second', 1)`);
    await lab.tick();
    const { report, output } = lab.restore();
    assert.deepEqual(report.datasets[OWNER].names_with_versions, ["2026/12/a.json"]);
    for (const bytes of [second, lab.objects.get("2026/12/a.json").plain]) {
      const path = join(output, "versions", OWNER, sha256(bytes), "2026/12/a.json");
      assert.ok(fs.readFileSync(path).equals(bytes));
    }
  },

  async "a retry makes the same bytes or a new bundle"(lab) {
    const a = await lab.record("a", 1000);
    await lab.record("b", 1000);
    lab.google.fault = (call, { json }) => {
      if (call.kind !== "download") return false;
      json(500, {});
      return true;
    };
    await lab.tick();
    await lab.later();
    await lab.tick();
    assert.equal((await lab.bundle(1)).state, "pending");
    lab.google.fault = undefined;
    // A new key during the retry does not change the bundle.
    lab.keys[2] = randomBytes(32);
    await lab.restart();
    await lab.later();
    assert.equal((await lab.tick()).last_error, null);
    const verified = await lab.bundle(1);
    assert.deepEqual([verified.state, verified.key_number, verified.attempt], ["verified", 1, 2]);
    const hashes = new Set([...lab.google.files.values()].map(({ bytes }) => sha256(bytes)));
    assert.deepEqual([...hashes], [verified.ciphertext_sha256]);
    // Hawk compressed an object again: other bytes need another number.
    await lab.raw.delete(a.key);
    await lab.hawkUpload(a);
    lab.google.files.get(verified.remote_id).trashed = true;
    await lab.run("UPDATE bundle_copies SET checked_at_ms = 1");
    for (let run = 0; run < 4; run += 1) await lab.tick();
    assert.equal((await lab.bundle(1)).state, "retired");
    const replacement = await lab.bundle(2);
    assert.deepEqual([replacement.state, replacement.replaces, replacement.key_number], ["verified", 1, 2]);
    lab.google.files.delete(verified.remote_id);
    for (const [id, file] of lab.google.files) if (file.name.includes("-00000001-")) lab.google.files.delete(id);
    const { report } = lab.restore();
    assert.deepEqual(lab.archive(report), { highest_bundle: 2, missing_bundles: [] });
    lab.assertRestores(["a.jsonl", "b.jsonl"]);
    await lab.run("UPDATE bundle_copies SET damaged_at_ms = NULL");
    assert.deepEqual(await lab.alerts(), []);
  },

  async "every sink has its own state"(lab) {
    await lab.record("a", 1000);
    await lab.tick();
    await lab.later();
    await lab.tick();
    // A second sink is added later. It refuses files at first.
    lab.variables.OFFSITE_SINKS = {
      [SINK]: { kind: "google", folder_id: FOLDER },
      second: { kind: "google", folder_id: FOLDER_2 },
    };
    lab.variables.OFFSITE_DATASETS = { [DATASET]: { sinks: [SINK, "second"] } };
    await lab.restart();
    lab.google.fault = (call, { json, body }) => {
      if (call.kind !== "session" || !body.includes(FOLDER_2)) return false;
      json(403, {});
      return true;
    };
    await lab.record("b", 1000);
    await lab.rescan();
    await lab.tick();
    await lab.later();
    for (let run = 0; run < 4; run += 1) await lab.tick();
    const states = async (sequence) =>
      [(await lab.bundle(sequence)).state, (await lab.bundle(sequence, "second")).state];
    assert.deepEqual(await states(1), ["verified", "pending"]);
    assert.deepEqual(await states(2), ["verified", "pending"]);
    lab.google.fault = undefined;
    await lab.later();
    for (let run = 0; run < 2; run += 1) await lab.tick();
    assert.deepEqual(await states(1), ["verified", "verified"]);
    assert.deepEqual(await states(2), ["verified", "verified"]);
    // Both sinks hold the same bytes.
    const files = [...lab.google.files.values()];
    assert.deepEqual([files.length, new Set(files.map(({ bytes }) => sha256(bytes))).size], [4, 2]);
    assert.deepEqual(new Set(files.map(({ parents }) => parents[0])), new Set([FOLDER, FOLDER_2]));
    assert.deepEqual(await lab.alerts(), []);
    // A lost copy comes from the other sink, even if the object is gone from R2.
    await lab.raw.delete(lab.objects.get("a.jsonl").key);
    const lost = await lab.bundle(1, "second");
    lab.google.files.delete(lost.remote_id);
    await lab.run("UPDATE bundle_copies SET checked_at_ms = 1 WHERE sequence = 1 AND sink_id = 'second'");
    for (let run = 0; run < 2; run += 1) assert.equal((await lab.tick()).last_error, null);
    const repaired = await lab.bundle(1, "second");
    assert.deepEqual([repaired.state, repaired.ciphertext_sha256], ["verified", lost.ciphertext_sha256]);
    assert.notEqual(repaired.remote_id, lost.remote_id);
    // Many due copies of a sink that refuses them do not stop the other sink.
    lab.google.fault = (call, { json, body }) => {
      if (call.kind !== "session" || !body.includes(FOLDER_2)) return false;
      json(403, {});
      return true;
    };
    await lab.run("UPDATE bundle_copies SET state = 'pending', verified_at_ms = NULL WHERE sink_id = 'second'");
    await lab.record("c", 1000);
    await lab.rescan();
    await lab.tick();
    await lab.later();
    await lab.tick();
    assert.equal((await lab.bundle(3)).state, "verified");
  },

  async "a Worker that never runs is reported"(lab) {
    assert.deepEqual(await lab.alerts(), []);
    await lab.run(`UPDATE worker_state SET enabled_at_ms = enabled_at_ms - ${2 * HOUR}`);
    assert.deepEqual(await lab.alerts(), ["offsite_worker_stalled"]);
  },

  async "one unusable object or many failing bundles do not stop others"(lab) {
    await lab.record("bad", 1000, { name: "../bad" });
    await lab.record("good", 1000, { age: HOUR });
    await lab.tick();
    await lab.later();
    await lab.tick();
    assert.equal((await lab.bundle(1)).state, "verified");
    assert.deepEqual(await lab.alerts(), ["offsite_backup_overdue"]);
    const failing = Array.from({ length: 25 }, (_, index) =>
      `(1, ${index + 100}, 1, 1, 'x', '${"0".repeat(64)}', '${"0".repeat(64)}', 1)`);
    await lab.run(`INSERT INTO bundles(stream, sequence, created_at_ms, key_number, key_id,
      manifest_sha256, plaintext_sha256, plaintext_bytes) VALUES ${failing.join(",")}`);
    await lab.run(`INSERT INTO bundle_copies(stream, sequence, sink_id, state, attempt, failures,
      next_try_at_ms, last_error, created_at_ms)
      SELECT stream, sequence, '${SINK}', 'pending', 1, 1, 9e12, 'x', ${Date.now()}
        FROM bundles WHERE sequence >= 100`);
    await lab.record("next", 1000);
    await lab.rescan();
    await lab.tick();
    await lab.run("UPDATE objects SET available_at_ms = 1");
    await lab.tick();
    assert.equal((await lab.bundle(2)).state, "verified");
  },

  async "a rebuilt bundle cannot outgrow the limit"(lab) {
    for (let index = 0; index < 4; index += 1) await lab.record(`s${index}`, 2 * MIB);
    lab.variables.OFFSITE_BUNDLE_MIB = "8";
    await lab.restart();
    await lab.tick();
    await lab.later();
    await lab.tick();
    assert.equal((await lab.bundle(1)).state, "verified");
    await lab.run("UPDATE objects SET stored_bytes = 12000000 WHERE bundle_sequence = 1");
    await lab.run("UPDATE bundle_copies SET state = 'pending' WHERE sequence = 1");
    assert.equal((await lab.tick()).last_error, "bundle_too_large");
  },

  async "a new key is used for new bundles and old ones stay readable"(lab) {
    await lab.record("a", 1000);
    await lab.tick();
    await lab.later();
    await lab.tick();
    lab.keys[2] = randomBytes(32);
    await lab.restart();
    await lab.record("b", 1000);
    await lab.rescan();
    await lab.tick();
    await lab.later();
    await lab.tick();
    assert.deepEqual([(await lab.bundle(1)).key_number, (await lab.bundle(2)).key_number], [1, 2]);
    await lab.run(`UPDATE bundle_copies SET checked_at_ms = ${Date.now() - 91 * DAY}`);
    await lab.tick();
    await lab.tick();
    const due = await lab.one(`SELECT COUNT(*) AS count FROM bundle_copies WHERE checked_at_ms < ${Date.now() - DAY}`);
    assert.equal(due.count, 0);
    lab.assertRestores(["a.jsonl", "b.jsonl"]);
    const { report } = lab.restore([2]);
    assert.equal(Object.keys(report.unknown_key_files).length, 1);
    assert.deepEqual(lab.archive(report).missing_bundles, ["1"]);
  },
};

async function main() {
  const only = process.env.OFFSITE_TEST;
  for (const [name, test] of Object.entries(tests)) {
    if (only && !name.includes(only)) continue;
    const lab = new Lab(name.replaceAll(/[^a-z0-9]+/g, "-"));
    await lab.start();
    try {
      await test(lab);
      console.log(`ok   ${name}`);
    } catch (error) {
      console.error(`FAIL ${name}`);
      console.error(await lab.db.prepare("SELECT * FROM worker_state").first());
      throw error;
    } finally {
      await lab.stop();
    }
  }
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
