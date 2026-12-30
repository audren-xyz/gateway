/**
 * What anonymous connections can make the Node host hold, keep open or write to its log.
 */
import assert from "node:assert/strict";
import http from "node:http";
import net from "node:net";
import { Duplex } from "node:stream";
import test from "node:test";
import { setFlagsFromString } from "node:v8";
import { runInNewContext } from "node:vm";
import { BytesInFlight } from "../dist/limits.js";
import { createNodeGatewayDepsFromEnv, startNodeGatewayServer } from "../dist/server.js";

const wait = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

setFlagsFromString("--expose-gc");
const gc = runInNewContext("gc");
const heapMb = async () => {
  for (let i = 0; i < 3; i++) {
    gc();
    await wait(20);
  }
  const { heapUsed, external } = process.memoryUsage();
  return (heapUsed + external) / 1_048_576;
};

const rpcDown = async () => Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "mock rpc down" } });
const until = async (condition, what, ms = 8_000) => {
  for (const end = Date.now() + ms; !condition(); await wait(10)) assert.ok(Date.now() < end, what);
};

async function gateway(t, { env = {}, prepare, ...opts } = {}) {
  const deps = createNodeGatewayDepsFromEnv({ CLUSTER: "devnet", SOLANA_RPC_URL: "http://127.0.0.1:8899", ...env }, rpcDown);
  prepare?.(deps);
  const lines = [];
  for (const level of ["error", "warn"]) t.mock.method(console, level, (line) => void lines.push(String(line)));
  const { server, url, stop } = await startNodeGatewayServer(deps, 0, { host: "127.0.0.1", ...opts });
  const sockets = [];
  t.after(() => {
    for (const s of sockets) s.destroy();
    stop();
  });
  /** A raw connection that sends `head` and keeps what comes back in `received`. */
  const connect = (head, { read = true } = {}) => {
    const socket = net.connect(Number(new URL(url).port), "127.0.0.1");
    sockets.push(socket);
    const client = { socket, received: "", closed: false };
    socket.on("error", () => {});
    socket.on("close", () => (client.closed = true));
    if (read) socket.on("data", (d) => (client.received += d.toString("latin1")));
    else socket.pause();
    socket.write(head);
    return client;
  };
  return { deps, server, url, lines, connect };
}

const UPLOAD = "POST /v1/quote HTTP/1.1\r\nHost: gw.test\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n";
/** A ledger whose `/v1/ledger/pages?limit=100` answer is 4.6 MB. */
const largeLedger = (deps) => {
  const pages = (size) => Array.from({ length: 100 }, () => new Uint8Array(size));
  const raw = { epoch: 0, snapshotId: "00".repeat(32), poolData: new Uint8Array(8_432), cfgData: new Uint8Array(512), ckptData: null, leafPages: pages(8_256), nfPages: pages(8_256), memoPages: pages(8_256), ctPages: pages(9_600) };
  deps.sync.syncWithTtl = async () => ({ ...deps.sync.snapshot(), nextSeq: 25_600 });
  deps.sync.readLedgerPages = async () => raw;
};
const PAGES = "GET /v1/ledger/pages?limit=100 HTTP/1.1\r\nHost: gw.test\r\n\r\n";

test("a client that computes a proof between two requests keeps its connection", async (t) => {
  const { connect } = await gateway(t);
  const request = "GET /health HTTP/1.1\r\nHost: gw.test\r\n\r\n";
  const client = connect(request);
  await until(() => client.received.includes("\r\n\r\n"), "first answer");
  await wait(7_000);
  assert.equal(client.closed, false);
  const before = client.received.length;
  client.socket.write(request);
  await until(() => client.received.length > before, "second answer on the same connection");
});

test("F10: a client over its rate limit is answered without waiting for its body", async (t) => {
  const { connect } = await gateway(t, { prepare: (deps) => (deps.policy.checkRateLimit = async () => false) });
  const client = connect(`${UPLOAD}5\r\n{"op"\r\n`);
  await until(() => client.received.includes("RATE_LIMITED"), "answered while the body is still open");
  assert.match(client.received, /^HTTP\/1\.1 429 /);
});

test("F10: a request whose client left before its body was read still comes to an end", async (t) => {
  let client;
  const { connect } = await gateway(t, {
    prepare: (deps) =>
      (deps.policy.checkRateLimit = async () => {
        client.socket.destroy();
        await wait(200);
        return true;
      }),
  });
  const answered = t.mock.method(Response.prototype, "arrayBuffer");
  client = connect(`${UPLOAD}5\r\n{"op"\r\n`);
  await until(() => answered.mock.callCount() === 1, "the request is let go of", 3_000);
});

test("F10: a body cut into one-byte chunks takes the memory of its bytes, not of its chunks", async (t) => {
  const { connect } = await gateway(t);
  const before = await heapMb();
  const client = connect(UPLOAD);
  const piece = Buffer.from("1\r\n \r\n".repeat(4_096));
  for (let i = 0; i < 100; i++) {
    if (!client.socket.write(piece)) await new Promise((resolve) => client.socket.once("drain", resolve));
  }
  await wait(300);
  const held = (await heapMb()) - before;
  assert.equal(client.received, "", "the body is still open");
  assert.ok(held < 8, `400 kB in 409,600 chunks hold ${held.toFixed(1)} MB`);
  client.socket.write(`17\r\n{"operation":"unknown"}\r\n0\r\n\r\n`);
  await until(() => client.received.startsWith("HTTP/1.1 400"), "and is then read as one body");
});

test("F10: connections are limited per address, and a request that never ends is cut off", async (t) => {
  const { server, connect, url } = await gateway(t);
  assert.ok(server.maxConnections > 0 && server.maxConnections <= 4_096);
  assert.ok(server.headersTimeout > 0 && server.headersTimeout <= 15_000);
  assert.ok(server.requestTimeout > 0 && server.requestTimeout <= 60_000);
  server.requestTimeout = 500;
  server.headersTimeout = 500;
  const stalled = [connect(`${UPLOAD}5\r\n{"op"\r\n`), connect("GET /v1/info HTTP/1.1\r\nHost: gw"), connect("")];
  const many = Array.from({ length: 80 }, () => connect(""));
  await until(() => many.filter((c) => c.closed).length === 19, "64 connections stay open for one address");
  await until(() => [...stalled, ...many].every((c) => c.closed), "all of them are closed in the end", 12_000);
  assert.equal((await fetch(`${url}/v1/info`)).status, 200, "and there is room again");
});

test("The holder of a wide IPv6 network does not get more connections or memory by changing address", async (t) => {
  const { server, url } = await gateway(t);
  /** Connections from these addresses, as the operating system would hand them to the server. */
  const arrive = (addresses) => addresses.map((remoteAddress) => {
    const socket = Object.assign(new Duplex({ read() {}, write: (_c, _e, done) => done() }), { remoteAddress, setTimeout() {}, setNoDelay() {}, setKeepAlive() {}, ref() {}, unref() {} });
    socket.on("error", () => {});
    server.emit("connection", socket);
    return socket;
  });
  t.after(() => server.closeAllConnections());
  const open = (sockets) => sockets.filter((s) => !s.destroyed).length;
  const range = (count, address) => Array.from({ length: count }, (_, i) => address(i));
  const one64 = arrive(range(80, (i) => `2001:db8:1:100::${(i + 1).toString(16)}`));
  assert.equal(open(one64), 64);
  const one56 = arrive(range(200, (i) => `2001:db8:1:1${(i + 1).toString(16).padStart(2, "0")}::1`));
  assert.equal(open(one64) + open(one56), 128, "one address in each /64 of a /56");
  const one48 = arrive(range(250, (i) => `2001:db8:1:${(i + 2).toString(16)}00::1`));
  assert.equal(open(one64) + open(one56) + open(one48), 256, "one address in each /56 of a /48");
  assert.equal(open(arrive(["2001:db8:2::1", "198.51.100.7"])), 2, "others are let in");
  assert.equal((await fetch(`${url}/v1/info`)).status, 200);
  for (const s of [...one64, ...one56, ...one48]) s.destroy();
  await wait(50);
  assert.equal(open(arrive(range(100, (i) => `2001:db8:1:1${i.toString(16).padStart(2, "0")}::2`))), 100, "and there is room again");

  const MB = 1024 * 1024;
  const memory = new BytesInFlight();
  const hold = (address) => { const part = memory.open(`v6:2001:db8:${address}`); return { part, fits: part.resize(12 * MB) }; };
  const taken = ["1:100", "1:100", "1:100", "1:101", "1:200", "1:300"].map(hold);
  assert.deepEqual(taken.map(({ fits }) => fits), [true, true, false, false, true, true], "24 MB for a /64, less than 36 for a /56, 48 for a /48");
  assert.equal(hold("1:400").fits, false);
  assert.equal(hold("2:100").fits, true);
  for (const { part } of taken) part.release();
  assert.equal(hold("1:400").fits, true);
});

test("F18: answers nobody reads are limited per client, and their memory comes back", async (t) => {
  const { connect, url, lines } = await gateway(t, { prepare: largeLedger });
  const whole = await fetch(`${url}/v1/ledger/pages?limit=100`);
  assert.equal(whole.status, 200);
  assert.equal((await whole.json()).ctPages.length, 100, "a client that reads gets all of it");
  const before = await heapMb();
  const hoarders = Array.from({ length: 20 }, () => connect(PAGES, { read: false }));
  await wait(1_500);
  const held = (await heapMb()) - before;
  assert.ok(held < 40, `20 unread answers hold ${held.toFixed(1)} MB`);
  const refused = await fetch(`${url}/v1/ledger/pages?limit=100`, { headers: { origin: "https://wallet.test" } });
  const body = await refused.json();
  assert.deepEqual([refused.status, body.error, refused.headers.get("retry-after")], [503, "GATEWAY_BUSY", "5"]);
  assert.ok(refused.headers.get("access-control-allow-origin"), "a browser can read the refusal");
  assert.ok(lines.some((line) => line.includes(body.details.errorId)));
  assert.equal((await fetch(`${url}/v1/info`)).status, 200, "small answers are not held up");
  for (const h of hoarders) h.socket.destroy();
  await until(() => hoarders.every((h) => h.closed), "closed");
  await wait(100);
  assert.equal((await fetch(`${url}/v1/ledger/pages?limit=100`).then(async (r) => (await r.arrayBuffer(), r.status))), 200);
});

test("F18: a client that does not read its answer is disconnected after a deadline that fits the size", async (t) => {
  const { connect } = await gateway(t, { prepare: largeLedger });
  t.mock.timers.enable({ apis: ["setTimeout"] });
  const reader = connect(PAGES, { read: false });
  const real = () => new Promise((resolve) => setImmediate(resolve));
  for (let i = 0; i < 2_000; i++) await real();
  t.mock.timers.tick(60_000);
  for (let i = 0; i < 500; i++) await real();
  assert.equal(reader.closed, false, "a slow connection has time for 4.6 MB");
  t.mock.timers.tick(200_000);
  reader.socket.resume();
  for (let i = 0; i < 20_000 && !reader.closed; i++) await real();
  assert.equal(reader.closed, true);
  t.mock.timers.reset();
});

test("Honest clients keep their connection: several requests, a refused upload and a large answer on one socket", async (t) => {
  const { url } = await gateway(t, { prepare: largeLedger });
  const agent = new http.Agent({ keepAlive: true, maxSockets: 1 });
  t.after(() => agent.destroy());
  const ports = new Set();
  const ask = (path, body) =>
    new Promise((resolve, reject) => {
      const req = http.request(`${url}${path}`, { agent, method: body === undefined ? "GET" : "POST" }, (res) => {
        ports.add(res.socket.localPort);
        let size = 0;
        res.on("data", (d) => (size += d.length));
        res.on("end", () => resolve([res.statusCode, size]));
      });
      req.on("error", reject);
      req.end(body);
    });
  assert.equal((await ask("/v1/info"))[0], 200);
  assert.equal((await ask("/v1/quote", "not json"))[0], 400);
  assert.equal((await ask("/v1/quote", ""))[0], 400);
  assert.equal((await ask("/v1/quote", Buffer.alloc(700_000, 0x20)))[0], 413);
  const [status, size] = await ask("/v1/ledger/pages?limit=100");
  assert.equal(status, 200);
  assert.ok(size > 4_500_000);
  assert.equal((await ask("/v1/info"))[0], 200);
  assert.equal(ports.size, 1, "all on one connection");
});

test("F44: a Host with credentials, a path or a query is a 400 and leaves nothing in the log", async (t) => {
  const { connect, lines } = await gateway(t);
  for (const host of [`a:${'"'.repeat(8_000)}@c`, "user@gw.test", "gw.test/v1/health?x=", "gw.test?x", "gw.test#x", "gw.test\\x"]) {
    const client = connect(`GET /v1/info HTTP/1.1\r\nHost: ${host}\r\nConnection: close\r\n\r\n`);
    await until(() => client.closed, "answered");
    assert.match(client.received, /^HTTP\/1\.1 400 /, host.slice(0, 40));
    assert.match(client.received, /INVALID_REQUEST/);
  }
  const ok = connect("GET /v1/info HTTP/1.1\r\nHost: [::1]:8787\r\nConnection: close\r\n\r\n");
  await until(() => ok.closed, "answered");
  assert.match(ok.received, /^HTTP\/1\.1 200 /);
  assert.deepEqual(lines, []);
});

test("Clients that disconnect are counted in one log line per interval; a failure of the gateway is still logged each time", async (t) => {
  const { deps, connect, lines, url } = await gateway(t, { env: { MAX_REQUESTS_PER_MINUTE: "10" }, disconnectReportIntervalMs: 1_500 });
  let aborted = 0;
  for (let round = 0; round < 10; round++) {
    const batch = Array.from({ length: 30 }, () => connect(`${UPLOAD}5\r\n{"op"\r\n`));
    await wait(40);
    for (const c of batch) c.socket.destroy();
    aborted += batch.length;
    await until(() => batch.every((c) => c.closed), "closed");
  }
  assert.ok(lines.length <= 1, `${aborted} aborted uploads wrote ${lines.length} lines`);
  await wait(1_700);
  assert.ok(lines.length >= 1 && lines.length <= 2, `${lines.length} lines after the interval`);
  const counted = lines.map((line) => Number(/^(\d+) requests ended/.exec(JSON.parse(line).message)?.[1])).reduce((a, b) => a + b, 0);
  assert.ok(counted > 0 && counted <= aborted, `${counted} of ${aborted} counted`);

  lines.length = 0;
  deps.policy.config.corsOrigins = null;
  const ids = [];
  for (let i = 0; i < 3; i++) ids.push((await (await fetch(`${url}/v1/info`)).json()).details.errorId);
  assert.deepEqual(lines.map((line) => JSON.parse(line)).filter((l) => l.level === "error").map((l) => l.errorId), ids);
  assert.ok(lines.every((line) => line.length < 600));
});
