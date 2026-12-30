import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createGmaAddressDeriver,
  DEFAULT_PROGRAM_ID,
  RedundantForestClient,
  SPL_TOKEN_PROGRAM_ID,
  USDC_MINT_DEVNET,
  WSOL_MINT,
} from "@audren-xyz/gateway-core";
import {
  ASSET_KIND,
  CHECKPOINT_RING_SIZE,
  clusterId,
  COMPACT_MEMO_PAGE_SIZE,
  CT_PAGE_HDR,
  CT_PAGE_SIZE,
  deriveNativeSolAssetId,
  digestToBytes,
  ixSpendMasp,
  MAGIC,
  MASP_ACT_BP_OFF,
  MASP_POOL_SIZE,
  MASP_ROOTS_OFF,
  POOL_CFG_AUTH_VERSION_OFF,
  POOL_CFG_CLUSTER_ID_OFF,
  POOL_CONFIG_SIZE,
  SUITE_1IN_UNION,
  SYSTEM_PROGRAM_ID,
} from "@audren-xyz/sdk";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cfDir = path.resolve(__dirname, "..");
const PROGRAM_ID = DEFAULT_PROGRAM_ID;
/** Genesis hash of the local cluster the mock RPC speaks for. */
const LOCAL_GENESIS_HASH = "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T";
const TEST_RELAYER_SECRET_KEY = "44".repeat(32);

function toB64(buf) {
  return Buffer.from(buf).toString("base64");
}

function makeSplMintBytes(decimals) {
  const b = new Uint8Array(82);
  b[44] = decimals;
  b[45] = 1;
  return toB64(b);
}

function buildMockSolanaAccounts() {
  const addrs = createGmaAddressDeriver(PROGRAM_ID, { epoch: 0 });
  const forest = new RedundantForestClient();
  const TE = new TextEncoder();

  const pool = new Uint8Array(MASP_POOL_SIZE);
  pool.set(TE.encode(MAGIC.POOL), 0);
  const pdv = new DataView(pool.buffer);
  for (let i = 0; i < 44; i++) pdv.setUint32(MASP_ACT_BP_OFF + i * 4, forest.activeBasePos[i], true);
  for (let i = 0; i < 256; i++) pool.set(digestToBytes(forest.roots[i]), MASP_ROOTS_OFF + i * 32);

  const cfg = new Uint8Array(POOL_CONFIG_SIZE);
  cfg.set(TE.encode(MAGIC.CFG), 0);
  cfg[POOL_CFG_AUTH_VERSION_OFF] = 1;
  cfg.set(clusterId(LOCAL_GENESIS_HASH), POOL_CFG_CLUSTER_ID_OFF);

  const ckpt = new Uint8Array(CHECKPOINT_RING_SIZE);
  ckpt.set(TE.encode(MAGIC.CKPT), 0);

  const memo0 = new Uint8Array(COMPACT_MEMO_PAGE_SIZE);
  memo0.set(TE.encode(MAGIC.CMP), 0);

  const ct0 = new Uint8Array(CT_PAGE_SIZE);
  ct0.set(TE.encode(MAGIC.CTP), 0);
  new DataView(ct0.buffer).setUint16(16, CT_PAGE_HDR, true);

  return {
    map: new Map([
      [addrs.maspPoolPda, { b64: toB64(pool), owner: PROGRAM_ID }],
      [addrs.poolConfigPda, { b64: toB64(cfg), owner: PROGRAM_ID }],
      [addrs.checkpointRingPda, { b64: toB64(ckpt), owner: PROGRAM_ID }],
      [addrs.memoPagePda(0).address, { b64: toB64(memo0), owner: PROGRAM_ID }],
      [addrs.ctPagePda(0).address, { b64: toB64(ct0), owner: PROGRAM_ID }],
      [WSOL_MINT, { b64: makeSplMintBytes(9), owner: SPL_TOKEN_PROGRAM_ID }],
      [USDC_MINT_DEVNET, { b64: makeSplMintBytes(6), owner: SPL_TOKEN_PROGRAM_ID }],
    ]),
  };
}

async function waitForReady(url, timeoutMs = 25000) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(`${url}/v1/info`);
      if (r.ok) return;
    } catch {
      // wait until wrangler dev binds
    }
    await new Promise((res) => setTimeout(res, 250));
  }
  throw new Error(`wrangler dev did not become ready at ${url} within ${timeoutMs}ms`);
}

test("The Worker boots under wrangler dev with a test operator key, serves the read routes against a mock RPC and refuses malformed relays", async () => {
  const { map } = buildMockSolanaAccounts();
  let rpcSendCount = 0;

  const rpcServer = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    let result = null;
    if (body.method === "getMultipleAccounts") {
      const pubkeys = body.params?.[0] ?? [];
      // Like a real RPC, honour the dataSlice the gateway asks for.
      const slice = body.params?.[1]?.dataSlice;
      result = {
        context: { slot: 123456 },
        value: pubkeys.map((k) => {
          const hit = map.get(k);
          if (!hit) return null;
          const b64 = slice ? toB64(Buffer.from(hit.b64, "base64").subarray(slice.offset, slice.offset + slice.length)) : hit.b64;
          return { data: [b64, "base64"], executable: false, lamports: 1000000, owner: hit.owner };
        }),
      };
    } else if (body.method === "getAccountInfo") {
      const hit = map.get(body.params?.[0]);
      result = {
        context: { slot: 123456 },
        value: hit ? { data: [hit.b64, "base64"], executable: false, lamports: 2039280, owner: hit.owner } : null,
      };
    } else if (body.method === "getBalance") {
      result = { context: { slot: 123456 }, value: 500_000_000 };
    } else if (body.method === "getMinimumBalanceForRentExemption") {
      result = (Number(body.params?.[0] ?? 165) + 128) * 2575;
    } else if (body.method === "getEpochInfo") {
      result = { epoch: 800, slotIndex: 1, slotsInEpoch: 432000 };
    } else if (body.method === "getGenesisHash") {
      result = LOCAL_GENESIS_HASH;
    } else if (body.method === "sendTransaction") {
      rpcSendCount += 1;
      result = `MockCfSig${rpcSendCount}${"1".repeat(40)}`;
    } else if (body.method === "getSignatureStatuses") {
      result = { value: [{ slot: 123456, err: null, confirmationStatus: "confirmed" }] };
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ jsonrpc: "2.0", id: body.id ?? 1, result }));
  });

  await new Promise((resolve) => rpcServer.listen(0, "127.0.0.1", resolve));
  const rpcUrl = `http://127.0.0.1:${rpcServer.address().port}`;
  const workerPort = 18799;
  const wranglerBin = path.join(cfDir, "node_modules/.bin/wrangler");
  const child = spawn(
    wranglerBin,
    [
      "dev",
      "--ip", "127.0.0.1",
      "--port", String(workerPort),
      "--inspector-port", "0",
      "--var", `SOLANA_RPC_URL:${rpcUrl}`,
      "--var", "CLUSTER:localnet",
      "--var", `RELAYER_SECRET_KEY:${TEST_RELAYER_SECRET_KEY}`,
    ],
    {
      cwd: cfDir,
      stdio: ["ignore", "pipe", "pipe"],
      env: { ...process.env, CI: "1", WRANGLER_SEND_METRICS: "false" },
    },
  );

  let logs = "";
  child.stdout.on("data", (d) => (logs += d.toString()));
  child.stderr.on("data", (d) => (logs += d.toString()));

  const baseUrl = `http://127.0.0.1:${workerPort}`;
  try {
    await waitForReady(baseUrl);

    const info = await (await fetch(`${baseUrl}/v1/info`)).json();
    assert.equal(info.protocol, "audren-gateway/v1");
    assert.equal(info.protocolVersion, 2);
    assert.equal(info.zeroIndexerGma, true);
    assert.equal(info.mintPolicy, "any");
    assert.equal(info.maxConcurrentProofs, 4);
    assert.notEqual(info.feePayer, "11111111111111111111111111111111");

    const health = await (await fetch(`${baseUrl}/v1/health`)).json();
    assert.equal(health.ok, true);
    assert.equal(health.ready, true);
    assert.deepEqual(health.blockers, []);
    assert.equal(health.cmRootHex.length, 64);
    assert.equal(health.nfRootHex.length, 64);

    const qUsdc = await (
      await fetch(`${baseUrl}/v1/quote`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ operation: "spend", mint: USDC_MINT_DEVNET, kemCount: 0 }),
      })
    ).json();
    assert.equal(qUsdc.feeDenomination, "micro-usdc");
    assert.equal(qUsdc.feeAtaExists, false);
    assert.ok(BigInt(qUsdc.ataCreationRentLamports) > 0n);

    const wit = await (
      await fetch(`${baseUrl}/v1/witness`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ nf0Hex: "aa".repeat(32), nf1Hex: "bb".repeat(32) }),
      })
    ).json();
    assert.equal(Buffer.from(wit.witness0Base64, "base64").length, 76);

    // A POST over 512 KiB is refused with 413 and the CORS headers.
    const hugeRes = await fetch(`${baseUrl}/v1/quote`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: "https://wallet.example" },
      body: "x".repeat(600_000),
    });
    assert.equal(hugeRes.status, 413, "Cloudflare Worker must reject > 512 KiB payload with HTTP 413");
    assert.equal(hugeRes.headers.get("access-control-allow-origin"), "*");
    assert.equal((await hugeRes.json()).error, "PAYLOAD_TOO_LARGE");

    // The verifier bundled into the Worker rejects a 15 KB junk proof with 422 INVALID_PROOF, and nothing is sent to the RPC.
    const sendCountBeforeJunk = rpcSendCount;
    const junkSpendIx = ixSpendMasp({
      programId: PROGRAM_ID,
      payer: info.feePayer,
      epoch: 0,
      suiteId: SUITE_1IN_UNION,
      targetSeq: 0,
      liveNextSeq: 0,
      liveNfCount: 0,
      nf1: new Uint8Array(32).fill(0x77),
      imtWit1: new Uint8Array(76),
      pubAmount: 1_000_000n,
      relayerFee: 10_000_000n,
      assetKind: ASSET_KIND.NATIVE_SOL,
      assetId: deriveNativeSolAssetId(),
      recipient: info.feePayer,
      feeDest: info.feePayer,
      proofBuf: { address: info.feePayer, autoClose: true },
      proofInline: new Uint8Array(0),
    });
    const junkRes = await fetch(`${baseUrl}/v1/relay/vault`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        kind: "spend",
        suiteId: SUITE_1IN_UNION,
        proofBase64: toB64(new Uint8Array(15_100).fill(0xcd)),
        settlementIxBase64: toB64(junkSpendIx.data),
        settlementAccounts: junkSpendIx.keys,
      }),
    });
    assert.equal(junkRes.status, 422, "Live workerd WASM verifier MUST reject junk proof with HTTP 422");
    assert.equal((await junkRes.json()).error, "INVALID_PROOF");
    assert.equal(rpcSendCount, sendCountBeforeJunk, "Junk proof MUST spend 0 operator SOL (0 sendTransaction calls)!");

    // Live CORS preflight (204), unknown route (404), unknown operation (404), and malformed JSON (400 INVALID_JSON)
    const preflight = await fetch(`${baseUrl}/v1/relay/vault`, {
      method: "OPTIONS",
      headers: { origin: "https://wallet.example" },
    });
    assert.equal(preflight.status, 204);
    assert.equal(preflight.headers.get("access-control-allow-origin"), "*");

    const notFoundRoute = await fetch(`${baseUrl}/v1/nonexistent`, {
      headers: { origin: "https://wallet.example" },
    });
    assert.equal(notFoundRoute.status, 404);
    assert.equal((await notFoundRoute.json()).error, "NOT_FOUND");

    const notFoundOp = await fetch(`${baseUrl}/v1/operations/missing-op-1234`, {
      headers: { origin: "https://wallet.example" },
    });
    assert.equal(notFoundOp.status, 404);

    const badJson = await fetch(`${baseUrl}/v1/quote`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: "https://wallet.example" },
      body: "{not-json",
    });
    assert.equal(badJson.status, 400);
    assert.equal((await badJson.json()).error, "INVALID_JSON");

    // An operator-signed gateway never forwards caller-supplied transaction bytes to its RPC.
    const sendsBeforePassthrough = rpcSendCount;
    const rc = await fetch(`${baseUrl}/v1/relay/card`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ serializedTxBase64: toB64(new Uint8Array(128).fill(5)) }),
    });
    assert.equal(rc.status, 400);
    assert.equal((await rc.json()).error, "INVALID_REQUEST");
    const noAccountsVault = await fetch(`${baseUrl}/v1/relay/vault`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ kind: "spend", proofBase64: "AA==", settlementIxBase64: toB64(new Uint8Array(128).fill(5)) }),
    });
    assert.equal(noAccountsVault.status, 400);
    assert.equal(rpcSendCount, sendsBeforePassthrough, "no caller-supplied bytes reach sendTransaction");

    // Gateway JSON carries nosniff + no-store in live workerd too.
    const infoRes = await fetch(`${baseUrl}/v1/info`);
    assert.equal(infoRes.headers.get("x-content-type-options"), "nosniff");
    assert.equal(infoRes.headers.get("cache-control"), "no-store");
  } catch (err) {
    console.error("wrangler dev logs:\n", logs);
    throw err;
  } finally {
    child.kill("SIGTERM");
    await new Promise((resolve) => setTimeout(resolve, 400));
    if (!child.killed) child.kill("SIGKILL");
    rpcServer.close();
  }
});

test("A Worker deployed without its state object reports that it is not ready", async () => {
  const { createCloudflareGatewayRuntime } = await import("../dist/runtime.js");
  const rpcError = async () => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "mock rpc down" } }));
  const health = async (env) => (await createCloudflareGatewayRuntime({ CLUSTER: "devnet", SOLANA_RPC_URL: "https://rpc.test", ...env }, rpcError).handler(new Request("https://gw.test/v1/health"))).json();
  const missing = await health({});
  assert.equal(missing.ready, false);
  assert.ok(missing.blockers.some((b) => /GATEWAY_STATE Durable Object binding is missing/.test(b)));
  const bound = await health({ GATEWAY_STATE: { getByName: () => ({}) } });
  assert.ok(!bound.blockers.some((b) => /GATEWAY_STATE/.test(b)));
});

test("Cloudflare Worker buildRuntime blocks CLUSTER=localnet without SOLANA_RPC_URL", async () => {
  const { createCloudflareGatewayHandler } = await import("../dist/runtime.js");
  const seenUrls = [];
  const handler = createCloudflareGatewayHandler(
    { CLUSTER: "localnet" },
    async (url) => {
      seenUrls.push(String(url));
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "no local rpc" } }));
    },
  );
  const body = await (await handler(new Request("https://gw.test/v1/health"))).json();
  assert.equal(body.ready, false);
  assert.ok(body.blockers.some((b) => /SOLANA_RPC_URL must be explicitly set when CLUSTER=localnet/i.test(b)));
  for (const u of seenUrls) assert.equal(u, "http://127.0.0.1:8899");
});

test("Cloudflare runtime: relay work is registered with waitUntil, the operator key is derived once, and the limiter keys on CF-Connecting-IP", async () => {
  const { createCloudflareGatewayRuntime, operatorSignerFor, serveAndKeepAlive } = await import("../dist/runtime.js");

  // A relay outlives a client disconnect because its promise is handed to waitUntil.
  let release;
  let finished = false;
  const slowHandler = () => new Promise((resolve) => { release = () => { finished = true; resolve(new Response("{}")); }; });
  const kept = [];
  const pending = serveAndKeepAlive(slowHandler, new Request("https://gw.test/v1/relay/vault", { method: "POST" }), { waitUntil: (p) => kept.push(p) });
  assert.equal(kept.length, 1, "the in-flight request is registered with waitUntil before it completes");
  assert.equal(finished, false);
  release();
  await kept[0];
  assert.equal(finished, true);
  assert.equal((await pending).status, 200);
  // A failing handler must not turn into an unhandled rejection inside waitUntil.
  const failing = serveAndKeepAlive(() => Promise.reject(new Error("boom")), new Request("https://gw.test/"), { waitUntil: (p) => kept.push(p) });
  await kept[1];
  await assert.rejects(failing);

  // Other 6: one key derivation per isolate for a given secret.
  const a = operatorSignerFor(TEST_RELAYER_SECRET_KEY, "ed25519");
  assert.equal(operatorSignerFor(TEST_RELAYER_SECRET_KEY, "ed25519"), a, "the derived signer is reused, not recomputed per request");
  assert.notEqual(operatorSignerFor("45".repeat(32), "ed25519"), a);

  // A malformed key becomes a readiness blocker that carries nothing derived from the secret.
  const rpcError = async () => new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "mock rpc down" } }));
  const badKeyRt = createCloudflareGatewayRuntime(
    { CLUSTER: "devnet", SOLANA_RPC_URL: "https://rpc.test", RELAYER_SECRET_KEY: '[1,2,"LEAKED-FRAGMENT"' },
    rpcError,
  );
  const badKeyHealth = await (await badKeyRt.handler(new Request("https://gw.test/v1/health"))).json();
  assert.ok(badKeyHealth.blockers.some((b) => /RELAYER_SECRET_KEY is malformed/.test(b)));
  assert.doesNotMatch(JSON.stringify(badKeyHealth), /LEAKED|mock rpc down/);
  assert.equal(badKeyHealth.relayMode, "passthrough");

  // The Worker attributes requests to CF-Connecting-IP (set by Cloudflare), per IPv4 address and per IPv6 /64.
  const rt = createCloudflareGatewayRuntime({ CLUSTER: "devnet", SOLANA_RPC_URL: "https://rpc.test" }, rpcError);
  const from = (ip) => new Request("https://gw.test/v1/info", { headers: { "cf-connecting-ip": ip } });
  for (let i = 0; i < 120; i++) assert.equal((await rt.handler(from(`2001:db8:5:6::${(i + 1).toString(16)}`))).status, 200);
  assert.equal((await rt.handler(from("2001:db8:5:6:ffff::1"))).status, 429, "the whole /64 shares one bucket");
  assert.equal((await rt.handler(from("2001:db8:5:7::1"))).status, 200);
  assert.equal((await rt.handler(from("203.0.113.77"))).status, 200);
});

test("The Worker refuses methods the gateway does not route like the Node server does, without reading what they carry", async () => {
  const { createCloudflareGatewayHandler } = await import("../dist/runtime.js");
  const handler = createCloudflareGatewayHandler({ CLUSTER: "devnet", SOLANA_RPC_URL: "https://rpc.test" }, async () => { throw new Error("offline"); });
  for (const method of ["PUT", "PATCH", "DELETE"]) {
    let read = false;
    const body = new ReadableStream({ pull(c) { read = true; c.enqueue(new Uint8Array(1_024)); } }, { highWaterMark: 0 });
    const res = await handler(new Request("https://gw.test/v1/info", { method, body, duplex: "half" }));
    const { error, message } = await res.json();
    assert.deepEqual([res.status, error, message, res.headers.get("allow")], [405, "METHOD_NOT_ALLOWED", "This gateway answers GET, HEAD, POST and OPTIONS.", "GET, HEAD, POST, OPTIONS"], method);
    assert.equal(res.headers.get("x-content-type-options"), "nosniff");
    assert.equal(read, false, method);
  }
});

test("Cloudflare Worker resolved SDK WASM artifact matches canonical digest & compiles cleanly via WebAssembly.Module", async (t) => {
  const { createRequire } = await import("node:module");
  const { readFileSync } = await import("node:fs");
  const { createHash } = await import("node:crypto");
  const { CANONICAL_WASM_BYTES, CANONICAL_WASM_SHA256 } = await import("@audren-xyz/sdk");
  const { AudrenWasmProver } = await import("@audren-xyz/sdk/prover");
  const req = createRequire(import.meta.url);
  const wasmPath = req.resolve("@audren-xyz/sdk/wasm/audren_prover.wasm");
  const wasmBytes = readFileSync(wasmPath);
  assert.equal(wasmBytes.byteLength, CANONICAL_WASM_BYTES, "resolved SDK WASM byte length must match CANONICAL_WASM_BYTES");
  const actualSha = createHash("sha256").update(wasmBytes).digest("hex");
  assert.equal(actualSha, CANONICAL_WASM_SHA256, "resolved SDK WASM SHA-256 must match CANONICAL_WASM_SHA256");
  const mod = await WebAssembly.compile(wasmBytes);
  const prover = await AudrenWasmProver.fromModule(mod);
  assert.ok(prover, "AudrenWasmProver.fromModule must initialize from canonical compiled module");

  // A prover that failed to start is tried again; one that started is kept.
  const { getProverForModule } = await import("../dist/runtime.js");
  let starts = 0;
  t.mock.method(AudrenWasmProver, "fromModule", async () => {
    starts += 1;
    if (starts === 1) throw new Error("out of memory");
    return prover;
  });
  await assert.rejects(getProverForModule(mod), /out of memory/);
  assert.equal(await getProverForModule(mod), prover);
  assert.equal(await getProverForModule(mod), prover);
  assert.equal(starts, 2);
});

test("F47: the wrangler template leaves no public address beside the operator's own route", async () => {
  const { unstable_readConfig: readConfig } = await import("wrangler");
  const config = readConfig({ config: fileURLToPath(new URL("../wrangler.jsonc", import.meta.url)) });
  // Unset, wrangler serves workers.dev only while the Worker has no route. An explicit `true` keeps it on
  // next to the route, where the zone rate-limiting rule does not apply.
  assert.equal(config.workers_dev, undefined);
  assert.equal(config.preview_urls, false);
});
