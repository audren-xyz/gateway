import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createNodeGatewayDepsFromEnv, startNodeGatewayServer } from "../dist/server.js";
import { CANONICAL_WASM_BYTES, CANONICAL_WASM_SHA256 } from "@audren-xyz/sdk";
import { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { createHash } from "node:crypto";

test("Node Gateway resolved SDK WASM artifact matches canonical digest and loads with verifyDigest=true", async (t) => {
  const req = createRequire(import.meta.url);
  const wasmPath = req.resolve("@audren-xyz/sdk/wasm/audren_prover.wasm");
  const wasmBytes = new Uint8Array(readFileSync(wasmPath));
  assert.equal(wasmBytes.byteLength, CANONICAL_WASM_BYTES);
  assert.equal(createHash("sha256").update(wasmBytes).digest("hex"), CANONICAL_WASM_SHA256);
  const prover = await AudrenWasmProver.fromBytes(wasmBytes, true);
  assert.ok(prover);

  // A prover that failed to start is tried again; one that started is kept.
  let starts = 0;
  t.mock.method(AudrenWasmProver, "fromBytes", async () => {
    starts += 1;
    if (starts === 1) throw new Error("out of memory");
    return { verifySpend: () => true };
  });
  const { verifyProof } = createNodeGatewayDepsFromEnv({ CLUSTER: "devnet", SOLANA_RPC_URL: "http://127.0.0.1:8899" }, rpcDown);
  await assert.rejects(async () => verifyProof({}), /out of memory/);
  assert.equal(await verifyProof({}), true);
  assert.equal(await verifyProof({}), true);
  assert.equal(starts, 2);
});

const rpcDown = async () =>
  new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "mock rpc down" } }), {
    status: 200,
    headers: { "content-type": "application/json" },
  });

test("Node Gateway server: CLUSTER=localnet never targets Mainnet, HTTP 413 returns CORS without EPIPE, client address resolution, sweep interval", async () => {
  const seenUrls = [];
  const deps = createNodeGatewayDepsFromEnv(
    {
      CLUSTER: "localnet",
      CORS_ORIGINS: "https://app.example",
    },
    async (url) => {
      seenUrls.push(String(url));
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "mock localnet" } }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    },
  );

  // Trigger a sync attempt -> MUST target http://127.0.0.1:8899, NEVER api.mainnet-beta.solana.com!
  await deps.sync.sync().catch(() => {});
  assert.ok(seenUrls.length > 0, "Expected at least one RPC call");
  for (const u of seenUrls) {
    assert.equal(u, "http://127.0.0.1:8899", `CLUSTER=localnet must target localnet RPC, got ${u}`);
  }

  // Invalid CLUSTER records a readiness configBlocker
  const badClusterDeps = createNodeGatewayDepsFromEnv({ CLUSTER: "testnet" });
  assert.ok(
    badClusterDeps.policy.config.configBlockers.some((b) => /Invalid CLUSTER/i.test(b)),
    "Invalid CLUSTER must register a configBlocker",
  );

  // Start real Node HTTP server and test oversized >512 KiB uploads across 10 consecutive requests
  const { url, stop } = await startNodeGatewayServer(deps, 0, { host: "127.0.0.1" });
  try {
    const oversizedPayload = "x".repeat(1_500_000); // ~1.5 MiB
    for (let i = 0; i < 10; i++) {
      const res = await fetch(`${url}/v1/quote`, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          origin: "https://app.example",
        },
        body: oversizedPayload,
      });
      assert.equal(res.status, 413, `Attempt ${i + 1}: expected HTTP 413`);
      assert.equal(res.headers.get("access-control-allow-origin"), "https://app.example");
      assert.equal(res.headers.get("vary"), "Origin");
      const body = await res.json();
      assert.equal(body.error, "PAYLOAD_TOO_LARGE");
    }
  } finally {
    stop();
  }

  // By default the limiter keys on the TCP peer: forwarding headers a client sends are ignored.
  const directDeps = createNodeGatewayDepsFromEnv({ CLUSTER: "devnet", SOLANA_RPC_URL: "http://127.0.0.1:8899" }, rpcDown);
  directDeps.policy.config.maxRequestsPerMinute = 1;
  const { url: directUrl, stop: stopDirect } = await startNodeGatewayServer(directDeps, 0, { host: "127.0.0.1" });
  try {
    assert.equal((await fetch(`${directUrl}/v1/info`, { headers: { "x-forwarded-for": "203.0.113.10", "cf-connecting-ip": "203.0.113.10" } })).status, 200);
    const second = await fetch(`${directUrl}/v1/info`, { headers: { "x-forwarded-for": "203.0.113.11", "cf-connecting-ip": "203.0.113.11" } });
    assert.equal(second.status, 429, "a spoofed forwarding header must not mint a fresh rate-limit bucket");
    assert.equal(second.headers.get("x-content-type-options"), "nosniff");
    assert.equal(second.headers.get("cache-control"), "no-store");
  } finally {
    stopDirect();
  }

  // CLIENT_IP_SOURCE=x-forwarded-for: the client is the right-most entry the trusted proxy did not append.
  const proxyDeps = createNodeGatewayDepsFromEnv(
    { CLUSTER: "devnet", CLIENT_IP_SOURCE: "x-forwarded-for", TRUSTED_PROXY_HOPS: "1", SOLANA_RPC_URL: "http://127.0.0.1:8899" },
    rpcDown,
  );
  proxyDeps.policy.config.maxRequestsPerMinute = 1;
  const { url: proxyUrl, stop: stopProxy } = await startNodeGatewayServer(proxyDeps, 0, { host: "127.0.0.1" });
  try {
    const r1 = await fetch(`${proxyUrl}/v1/info`, { headers: { "x-forwarded-for": "198.51.100.1, 203.0.113.10" } });
    assert.equal(r1.status, 200);
    // The left-most entry is whatever the client typed; rotating it does not change the bucket.
    const r2 = await fetch(`${proxyUrl}/v1/info`, { headers: { "x-forwarded-for": "198.51.100.2, 203.0.113.10" } });
    assert.equal(r2.status, 429, "rotating the client-supplied left-most X-Forwarded-For entry must not bypass the limiter");
    const r3 = await fetch(`${proxyUrl}/v1/info`, { headers: { "x-forwarded-for": "198.51.100.1, 203.0.113.11" } });
    assert.equal(r3.status, 200, "a distinct proxy-appended client address has its own bucket");
  } finally {
    stopProxy();
  }

  const badSource = createNodeGatewayDepsFromEnv({ CLUSTER: "devnet", CLIENT_IP_SOURCE: "trust-everything" }, rpcDown);
  assert.ok(badSource.policy.config.configBlockers.some((b) => /Invalid CLIENT_IP_SOURCE/.test(b)));

  // A malformed operator key is a readiness blocker with a fixed message.
  const badKey = createNodeGatewayDepsFromEnv({ CLUSTER: "devnet", RELAYER_SECRET_KEY: '[1,2,"LEAKED-FRAGMENT"' }, rpcDown);
  assert.ok(badKey.policy.config.configBlockers.some((b) => /RELAYER_SECRET_KEY is malformed/.test(b)));
  assert.doesNotMatch(JSON.stringify(badKey.policy.config.configBlockers), /LEAKED/);

  // The stale proof-account sweep runs on an interval for as long as the server is up.
  let sweeps = 0;
  let ledgerRuns = 0;
  let refundRuns = 0;
  const { stop: stopSweep } = await startNodeGatewayServer(directDeps, 0, {
    host: "127.0.0.1",
    sweepIntervalMs: 15,
    refundIntervalMs: 15,
    ledgerIntervalMs: 15,
    maintenance: {
      proofAccounts: async () => { sweeps += 1; },
      expiredSwaps: async () => { refundRuns += 1; },
      // A run that takes longer than the interval is never overlapped by the next one.
      ledger: async () => {
        ledgerRuns += 1;
        await new Promise((r) => setTimeout(r, 10_000).unref());
      },
    },
  });
  await new Promise((r) => setTimeout(r, 120));
  stopSweep();
  assert.ok(sweeps >= 2, `expected the sweep to run repeatedly, ran ${sweeps} time(s)`);
  assert.ok(refundRuns >= 2, `expected expired swaps to be looked for repeatedly, ran ${refundRuns} time(s)`);
  assert.equal(ledgerRuns, 1);
  const settled = sweeps;
  await new Promise((r) => setTimeout(r, 60));
  assert.equal(sweeps, settled, "stopping the server stops the sweep");
});

const rawRequest = async (url, { method = "GET", headers = {}, body } = {}) => {
  const http = await import("node:http");
  return new Promise((resolve, reject) => {
    const req = http.request(url, { method, headers }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => {
        const text = Buffer.concat(chunks).toString("utf8");
        let json = null;
        try { json = JSON.parse(text); } catch { /* not JSON */ }
        resolve({ status: res.statusCode, headers: res.headers, json, text });
      });
    });
    req.on("error", reject);
    req.end(body);
  });
};

test("Node Gateway server: methods it does not route and a malformed Host are refused by the adapter with a JSON error", async () => {
  const deps = createNodeGatewayDepsFromEnv({ CLUSTER: "devnet", SOLANA_RPC_URL: "http://127.0.0.1:8899" }, rpcDown);
  const { url, stop } = await startNodeGatewayServer(deps, 0, { host: "127.0.0.1" });
  try {
    for (const method of ["TRACE", "PUT", "DELETE", "PATCH"]) {
      const res = await rawRequest(`${url}/v1/info`, { method });
      assert.equal(res.status, 405, method);
      assert.equal(res.json.error, "METHOD_NOT_ALLOWED");
      assert.equal(res.headers.allow, "GET, HEAD, POST, OPTIONS");
      assert.equal(res.headers["x-content-type-options"], "nosniff");
      assert.equal(res.headers["cache-control"], "no-store");
    }
    const badHost = await rawRequest(`${url}/v1/info`, { headers: { host: "bad host name" } });
    assert.equal(badHost.status, 400);
    assert.equal(badHost.json.error, "INVALID_REQUEST");
    assert.equal((await rawRequest(`${url}/v1/info`)).status, 200, "ordinary requests are unaffected");
  } finally {
    stop();
  }
});

test("Node Gateway server: an oversized body that keeps coming is cut off instead of being read to the end", async () => {
  const net = await import("node:net");
  const deps = createNodeGatewayDepsFromEnv({ CLUSTER: "devnet", SOLANA_RPC_URL: "http://127.0.0.1:8899" }, rpcDown);
  const { url, stop } = await startNodeGatewayServer(deps, 0, { host: "127.0.0.1" });
  const { port } = new URL(url);
  try {
    // Chunked upload with no declared length that never ends.
    const outcome = await new Promise((resolve) => {
      const socket = net.connect(Number(port), "127.0.0.1");
      let received = "";
      let sent = 0;
      const chunk = Buffer.alloc(64 * 1024, 0x20);
      const frame = Buffer.concat([Buffer.from(`${chunk.length.toString(16)}\r\n`), chunk, Buffer.from("\r\n")]);
      socket.on("data", (d) => { received += d.toString("utf8"); });
      socket.on("error", () => {});
      socket.on("close", () => resolve({ received, sent }));
      socket.write("POST /v1/quote HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n");
      const pump = () => {
        while (!socket.destroyed && sent < 64 * 1024 * 1024) {
          sent += chunk.length;
          if (!socket.write(frame)) { socket.once("drain", pump); return; }
        }
        if (!socket.destroyed) socket.end();
      };
      pump();
    });
    assert.match(outcome.received, /^HTTP\/1\.1 413 /, "the sender is told the body is too large");
    assert.match(outcome.received, /PAYLOAD_TOO_LARGE/);
    assert.ok(outcome.sent < 32 * 1024 * 1024, `the connection is cut long before the 64 MiB the client meant to send (sent ${outcome.sent} bytes)`);
  } finally {
    stop();
  }
});

test("Node Gateway server: a failure outside the router answers 500 INTERNAL_ERROR with details.errorId and logs the cause under that id", async () => {
  const deps = createNodeGatewayDepsFromEnv({ CLUSTER: "devnet", SOLANA_RPC_URL: "http://127.0.0.1:8899" }, rpcDown);
  const { url, stop } = await startNodeGatewayServer(deps, 0, { host: "127.0.0.1" });
  const logged = [];
  const originalError = console.error;
  console.error = (...args) => { logged.push(args.map(String).join(" ")); };
  try {
    // A configuration object the router cannot read makes it throw before its own error handling.
    deps.policy.config.corsOrigins = null;
    const { status, headers, json: body } = await rawRequest(`${url}/v1/info`);
    assert.equal(status, 500);
    assert.equal(headers["x-content-type-options"], "nosniff");
    assert.equal(headers["cache-control"], "no-store");
    assert.equal(body.error, "INTERNAL_ERROR");
    assert.match(body.details.errorId, /^[0-9a-f]{16}$/);
    assert.equal(body.message, `Internal gateway error (ref ${body.details.errorId}).`);
    const entry = logged.map((line) => { try { return JSON.parse(line); } catch { return null; } }).find((e) => e?.errorId === body.details.errorId);
    assert.ok(entry, "the cause is logged under the returned errorId");
    assert.equal(entry.route, "node-adapter");
    assert.ok(!JSON.stringify(body).includes(entry.message), "the cause itself is not returned to the client");
  } finally {
    console.error = originalError;
    stop();
  }
});

test("Node Gateway configuration: a value that cannot be understood is a readiness blocker, falls back to the restrictive meaning, and is never echoed", async () => {
  const SECRET = "4vJ9JU1bJJE96FWSJKvHsmmFADCg4gpZQff4P3bkLKi-pasted-secret";
  const deps = createNodeGatewayDepsFromEnv(
    {
      CLUSTER: "devnet",
      SOLANA_RPC_URL: "http://127.0.0.1:8899",
      MINT_POLICY: "alowlist",
      AUTO_CREATE_ATAS: "ture",
      PRICING_MODE: "subsidised",
      SOL_PRICE_USD: SECRET,
      MARGIN_BPS: SECRET,
      MAX_TX_SIZE: "4096.5",
      RELAYER_SIGNER_SCHEME: SECRET,
      MINT_RATES_JSON: JSON.stringify({ So11111111111111111111111111111111111111112: { flatFeeAtomic: "-1" } }),
    },
    rpcDown,
  );
  const { config } = deps.policy;
  assert.equal(config.mintPolicy, "allowlist", "a misspelt MINT_POLICY does not open the gateway to every mint");
  assert.equal(config.autoCreateAtas, false, "a misspelt AUTO_CREATE_ATAS does not turn account creation on");
  assert.equal(config.pricingMode, "cost-recovery", "a misspelt PRICING_MODE does not make relays free");
  assert.deepEqual(config.mintRates, {}, "a negative flat fee is not a price");
  for (const name of ["MINT_POLICY", "AUTO_CREATE_ATAS", "PRICING_MODE", "SOL_PRICE_USD", "MARGIN_BPS", "MAX_TX_SIZE", "RELAYER_SIGNER_SCHEME"]) {
    assert.ok(config.configBlockers.some((b) => b.includes(name)), `${name} is reported`);
  }
  assert.ok(config.configBlockers.some((b) => /Mint rate for So1111/.test(b)));
  const { url, stop } = await startNodeGatewayServer(deps, 0, { host: "127.0.0.1" });
  try {
    const health = await fetch(`${url}/v1/health`);
    const text = await health.text();
    assert.equal(JSON.parse(text).ready, false);
    assert.doesNotMatch(text, /pasted-secret|alowlist|ture|subsidised|4096\.5/, "health names the variable, not what was typed");
  } finally {
    stop();
  }

  // The same variables, spelt correctly or left out, produce no blocker of their own.
  const good = createNodeGatewayDepsFromEnv({ CLUSTER: "devnet", SOLANA_RPC_URL: "http://127.0.0.1:8899", MINT_POLICY: "any", AUTO_CREATE_ATAS: "no", PRICING_MODE: "subsidized" }, rpcDown);
  assert.equal(good.policy.config.mintPolicy, "any");
  assert.equal(good.policy.config.autoCreateAtas, false);
  assert.equal(good.policy.config.pricingMode, "subsidized");
  assert.equal(good.policy.config.configBlockers.filter((b) => /MINT_POLICY|AUTO_CREATE_ATAS|PRICING_MODE/.test(b)).length, 0);
});

test("Node Gateway server: importing it starts nothing, whatever arguments the program was given", async () => {
  const run = (...args) =>
    new Promise((resolve, reject) => {
      const child = spawn(process.execPath, ["--input-type=module", "-e", `await import(${JSON.stringify(new URL("../dist/server.js", import.meta.url).href)}); console.log("imported");`, ...args], { env: { PATH: process.env.PATH } });
      let out = "";
      for (const stream of [child.stdout, child.stderr]) stream.on("data", (d) => { out += d; });
      child.on("error", reject);
      child.on("close", () => resolve(out));
    });
  for (const args of [[], ["no-such-input.json"]]) assert.equal(await run(...args), "imported\n");
});

test("Node Gateway server: starts when it is run through a symlink or a path with a space", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "audren gateway "));
  await symlink(fileURLToPath(new URL("../dist", import.meta.url)), path.join(dir, "dist"));
  try {
    const output = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [path.join(dir, "dist", "server.js")], {
        env: { PATH: process.env.PATH, CLUSTER: "localnet", SOLANA_RPC_URL: "http://127.0.0.1:1", HOST: "127.0.0.1", PORT: "0" },
      });
      let out = "";
      const onData = (d) => {
        out += d;
        if (out.includes("listening on")) child.kill();
      };
      child.stdout.on("data", onData);
      child.stderr.on("data", onData);
      child.on("error", reject);
      child.on("close", () => resolve(out));
    });
    assert.match(output, /listening on 127\.0\.0\.1:/);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
