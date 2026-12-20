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
  COMPACT_MEMO_PAGE_SIZE,
  CT_PAGE_HDR,
  CT_PAGE_SIZE,
  deriveAssetId,
  digestToBytes,
  ixSpendMasp,
  MAGIC,
  MASP_ACT_BP_OFF,
  MASP_POOL_SIZE,
  MASP_ROOTS_OFF,
  POOL_CONFIG_SIZE,
  SUITE_1IN_UNION,
  SYSTEM_PROGRAM_ID,
} from "@audren-xyz/sdk";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cfDir = path.resolve(__dirname, "..");
const PROGRAM_ID = DEFAULT_PROGRAM_ID;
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

test("LIVE Cloudflare Worker (wrangler dev) boots Rung-0 zero-config & passes full conformance", async () => {
  const { map } = buildMockSolanaAccounts();
  let rpcSendCount = 0;

  const rpcServer = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const body = JSON.parse(Buffer.concat(chunks).toString("utf8"));
    let result = null;
    if (body.method === "getMultipleAccounts") {
      const pubkeys = body.params?.[0] ?? [];
      result = {
        context: { slot: 123456 },
        value: pubkeys.map((k) => {
          const hit = map.get(k);
          return hit ? { data: [hit.b64, "base64"], executable: false, lamports: 1000000, owner: hit.owner } : null;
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
    assert.equal(Buffer.from(wit.witness0Base64, "base64").length, 72);

    // Claude M4 REGRESSION: Cloudflare Worker MUST reject > 512 KiB POST with HTTP 413 + CORS headers!
    const hugeRes = await fetch(`${baseUrl}/v1/quote`, {
      method: "POST",
      headers: { "content-type": "application/json", origin: "https://wallet.example" },
      body: "x".repeat(600_000),
    });
    assert.equal(hugeRes.status, 413, "Cloudflare Worker must reject > 512 KiB payload with HTTP 413");
    assert.equal(hugeRes.headers.get("access-control-allow-origin"), "*");
    assert.equal((await hugeRes.json()).error, "PAYLOAD_TOO_LARGE");

    // Claude H1 REGRESSION: Live workerd statically bundled audren_prover.wasm MUST reject a 15 KB junk proof with 422 INVALID_PROOF & 0 RPC sends!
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
      imtWit1: new Uint8Array(72),
      pubAmount: 100_000n,
      relayerFee: 10_000_000n,
      assetKind: ASSET_KIND.NATIVE_SOL,
      assetId: deriveAssetId(SYSTEM_PROGRAM_ID),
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

    const rc = await (
      await fetch(`${baseUrl}/v1/relay/card`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ serializedTxBase64: toB64(new Uint8Array(128).fill(5)) }),
      })
    ).json();
    assert.equal(rc.ok, true);
    assert.ok(rpcSendCount >= 1);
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
