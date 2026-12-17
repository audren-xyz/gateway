import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createGmaAddressDeriver,
  GatewayImtSequencer,
  GatewayCommitmentTree,
  SPL_TOKEN_PROGRAM_ID,
  WSOL_MINT,
  USDC_MINT_DEVNET,
} from "@audren-xyz/gateway-core";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cfDir = path.resolve(__dirname, "..");

const PROGRAM_ID = "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De";
// Deterministic test operator keypair seed (32-byte hex) — ZERO manual FEE_PAYER, FEE_ATA, or POOLED_BUFFERS needed!
const TEST_RELAYER_SECRET_KEY = "44".repeat(32);

function toB64(buf) {
  return Buffer.from(buf).toString("base64");
}

function makeSplMintBytes(decimals) {
  const b = new Uint8Array(82);
  b[44] = decimals;
  b[45] = 1; // is_initialized
  return toB64(b);
}

function buildMockSolanaAccounts() {
  const addrs = createGmaAddressDeriver(PROGRAM_ID);
  const cm = new GatewayCommitmentTree();
  const imt = new GatewayImtSequencer();

  const pool = new Uint8Array(8384);
  pool.set(new TextEncoder().encode("AUDRPOOL"), 0);
  pool[8] = 1;
  pool.set(cm.rootBytes(), 24);
  pool.set(imt.root(), 72);

  const ledger0 = new Uint8Array(10240);
  ledger0.set(new TextEncoder().encode("AUDRLEDG"), 0);
  new DataView(ledger0.buffer).setUint32(8, 0, true);
  new DataView(ledger0.buffer).setUint32(12, 16, true);

  const kem0 = new Uint8Array(10240);
  kem0.set(new TextEncoder().encode("AUDRKEMP"), 0);
  new DataView(kem0.buffer).setUint32(8, 0, true);
  new DataView(kem0.buffer).setUint32(12, 16, true);

  return {
    poolPda: addrs.poolPda,
    map: new Map([
      [addrs.poolPda, { b64: toB64(pool), owner: PROGRAM_ID }],
      [addrs.ledgerPagePda(0), { b64: toB64(ledger0), owner: PROGRAM_ID }],
      [addrs.kemPagePda(0), { b64: toB64(kem0), owner: PROGRAM_ID }],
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

test("LIVE Cloudflare Worker (wrangler dev) boots Rung-0 zero-config (no manual FEE_PAYER/ATAs/BUFFERS) & passes full conformance", async () => {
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
      const k = body.params?.[0];
      const hit = map.get(k);
      result = {
        context: { slot: 123456 },
        value: hit ? { data: [hit.b64, "base64"], executable: false, lamports: 2039280, owner: hit.owner } : null,
      };
    } else if (body.method === "getBalance") {
      result = { context: { slot: 123456 }, value: 500_000_000 };
    } else if (body.method === "getMinimumBalanceForRentExemption") {
      const space = Number(body.params?.[0] ?? 165);
      result = (space + 128) * 2575;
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
  const rpcPort = rpcServer.address().port;
  const rpcUrl = `http://127.0.0.1:${rpcPort}`;

  const workerPort = 18799;
  const wranglerBin = path.join(cfDir, "node_modules/.bin/wrangler");
  const child = spawn(
    wranglerBin,
    [
      "dev",
      "--ip", "127.0.0.1",
      "--port", String(workerPort),
      "--inspector-port", "0",
      // Rung 0: ONLY RPC + RELAYER_SECRET_KEY + CLUSTER — ZERO manual FEE_PAYER, FEE_ATA_*, or POOLED_BUFFERS!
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

    // /v1/info: auto-derived feePayer, auto-derived 2 deterministic proof buffers, mintPolicy=any!
    const infoRes = await fetch(`${baseUrl}/v1/info`);
    assert.equal(infoRes.status, 200);
    const info = await infoRes.json();
    assert.equal(info.protocol, "audren-gateway/v1");
    assert.equal(info.zeroIndexerGma, true);
    assert.equal(info.cluster, "localnet");
    assert.equal(info.mintPolicy, "any");
    assert.equal(info.autoCreateAtas, true);
    assert.equal(info.autoProvisionBuffers, true);
    assert.equal(info.pooledBuffersTotal, 2, "Must auto-derive 2 deterministic ProofBuffers without POOLED_BUFFERS!");
    assert.notEqual(info.feePayer, "11111111111111111111111111111111", "Must auto-derive feePayer from RELAYER_SECRET_KEY!");

    // /v1/health: ready=true with balance check & zero blockers!
    const healthRes = await fetch(`${baseUrl}/v1/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.ok, true);
    assert.equal(health.ready, true);
    assert.deepEqual(health.blockers, []);
    assert.equal(health.cmRootHex.length, 64);
    assert.equal(health.nfRootHex.length, 64);

    // /v1/quote: WSOL + Devnet USDC both auto-derive distinct feeAtas & include missing ATA rent!
    const qCard = await (
      await fetch(`${baseUrl}/v1/quote`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ operation: "card_pay", mint: WSOL_MINT }),
      })
    ).json();
    assert.equal(qCard.amortizedLedgerRentLamports, "0");

    const qWsol = await (
      await fetch(`${baseUrl}/v1/quote`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ operation: "transact", mint: WSOL_MINT, kemCount: 1 }),
      })
    ).json();
    assert.ok(BigInt(qWsol.amortizedKemRentLamports) > 0n);

    const qUsdc = await (
      await fetch(`${baseUrl}/v1/quote`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ operation: "transact", mint: USDC_MINT_DEVNET, kemCount: 0 }),
      })
    ).json();
    assert.equal(qUsdc.feeDenomination, "micro-usdc");
    assert.notEqual(qUsdc.feeAta, qWsol.feeAta);
    assert.equal(qUsdc.feeAtaExists, false);
    assert.ok(BigInt(qUsdc.ataCreationRentLamports) > 0n);

    // /v1/witness
    const witRes = await fetch(`${baseUrl}/v1/witness`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ nf0Hex: "aa".repeat(32), nf1Hex: "bb".repeat(32) }),
    });
    assert.equal(witRes.status, 200);
    const wit = await witRes.json();
    assert.equal(Buffer.from(wit.witness0Base64, "base64").length, 1040);

    // /v1/relay/card + /v1/operations/probe -> 404
    const rc = await (
      await fetch(`${baseUrl}/v1/relay/card`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ serializedTxBase64: toB64(new Uint8Array(128).fill(5)) }),
      })
    ).json();
    assert.equal(rc.ok, true);
    assert.ok(rpcSendCount >= 1);

    const optRes = await fetch(`${baseUrl}/v1/info`, { method: "OPTIONS" });
    assert.equal(optRes.status, 204);
    assert.equal((await fetch(`${baseUrl}/v1/nonexistent`)).status, 404);
    assert.equal((await fetch(`${baseUrl}/v1/operations/probe_missing`)).status, 404);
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

test("Cloudflare Worker buildRuntime blocks CLUSTER=localnet without SOLANA_RPC_URL instead of falling back to Mainnet", async () => {
  const { createCloudflareGatewayHandler } = await import("../dist/index.js");
  const seenUrls = [];
  const handler = createCloudflareGatewayHandler(
    { CLUSTER: "localnet" },
    async (url) => {
      seenUrls.push(String(url));
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "no local rpc" } }), {
        status: 200,
      });
    },
  );
  const res = await handler(new Request("https://gw.test/v1/health"));
  const body = await res.json();
  assert.equal(body.ready, false);
  assert.ok(
    body.blockers.some((b) => /SOLANA_RPC_URL must be explicitly set when CLUSTER=localnet/i.test(b)),
    `Expected explicit localnet RPC blocker, got: ${JSON.stringify(body.blockers)}`,
  );
  for (const u of seenUrls) {
    assert.equal(u, "http://127.0.0.1:8899", `CLUSTER=localnet must NEVER target Mainnet, got ${u}`);
  }
});
