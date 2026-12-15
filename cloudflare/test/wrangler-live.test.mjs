import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createGmaAddressDeriver, GatewayImtSequencer, GatewayCommitmentTree } from "@audren-xyz/gateway-core";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const cfDir = path.resolve(__dirname, "..");

const PROGRAM_ID = "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De";
const FEE_PAYER = "11111111111111111111111111111111";

function toB64(buf) {
  return Buffer.from(buf).toString("base64");
}

function buildMockSolanaAccounts() {
  const addrs = createGmaAddressDeriver(PROGRAM_ID);
  const cm = new GatewayCommitmentTree();
  const imt = new GatewayImtSequencer();

  const pool = new Uint8Array(8384);
  pool.set(new TextEncoder().encode("AUDRPOOL"), 0);
  pool[8] = 1; // PROTOCOL_VERSION = 1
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
      [addrs.poolPda, toB64(pool)],
      [addrs.ledgerPagePda(0), toB64(ledger0)],
      [addrs.kemPagePda(0), toB64(kem0)],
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
      // keep waiting until wrangler dev binds
    }
    await new Promise((res) => setTimeout(res, 250));
  }
  throw new Error(`wrangler dev did not become ready at ${url} within ${timeoutMs}ms`);
}

test("LIVE Cloudflare Worker (wrangler dev) passes full audren-gateway/v1 conformance & relay", async () => {
  const { map } = buildMockSolanaAccounts();
  let rpcSendCount = 0;

  // 1. Start mock Solana JSON-RPC server serving real AUDRPOOL / AUDRLEDG / AUDRKEMP accounts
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
          const b64 = map.get(k);
          return b64 ? { data: [b64, "base64"], executable: false, lamports: 1000000, owner: PROGRAM_ID } : null;
        }),
      };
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

  // 2. Boot REAL Cloudflare Worker inside Miniflare via `wrangler dev --local`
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
      "--var", `PROGRAM_ID:${PROGRAM_ID}`,
      "--var", `FEE_PAYER:${FEE_PAYER}`,
      "--var", `FEE_ATA:${FEE_PAYER}`,
      "--var", `POOLED_BUFFERS:${PROGRAM_ID}`,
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

    // /v1/info
    const infoRes = await fetch(`${baseUrl}/v1/info`);
    assert.equal(infoRes.status, 200);
    const info = await infoRes.json();
    assert.equal(info.protocol, "audren-gateway/v1");
    assert.equal(info.protocolVersion, 1);
    assert.equal(info.zeroIndexerGma, true);
    assert.equal(info.cluster, "localnet");

    // /v1/health (executes real gMA sync from Cloudflare Worker -> mock Solana RPC)
    const healthRes = await fetch(`${baseUrl}/v1/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.ok, true);
    assert.equal(health.cmRootHex.length, 64);
    assert.equal(health.nfRootHex.length, 64);

    // /v1/quote (card_pay = 0 ledger rent; transact w/ 1 KEM > 0 KEM rent)
    const qCard = await (
      await fetch(`${baseUrl}/v1/quote`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ operation: "card_pay", mint: "So11111111111111111111111111111111111111112" }),
      })
    ).json();
    assert.equal(qCard.amortizedLedgerRentLamports, "0");

    const qTx = await (
      await fetch(`${baseUrl}/v1/quote`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ operation: "transact", mint: "So11111111111111111111111111111111111111112", kemCount: 1 }),
      })
    ).json();
    assert.ok(BigInt(qTx.amortizedKemRentLamports) > 0n);

    // /v1/witness (real 1,040 B Depth-30 IMT witnesses computed inside Cloudflare Workers runtime!)
    const witRes = await fetch(`${baseUrl}/v1/witness`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ nf0Hex: "aa".repeat(32), nf1Hex: "bb".repeat(32) }),
    });
    assert.equal(witRes.status, 200);
    const wit = await witRes.json();
    assert.equal(Buffer.from(wit.witness0Base64, "base64").length, 1040);
    assert.equal(Buffer.from(wit.witness1Base64, "base64").length, 1040);

    // /v1/relay/vault + /v1/relay/card
    const rv = await (
      await fetch(`${baseUrl}/v1/relay/vault`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          kind: "transact",
          mode: 2,
          proofBase64: toB64(new Uint8Array(64).fill(7)),
          pubInputsBase64: toB64(new Uint8Array(272).fill(3)),
          settlementIxBase64: toB64(new Uint8Array(96).fill(9)),
        }),
      })
    ).json();
    assert.equal(rv.ok, true);
    assert.ok(rv.finalSignature.startsWith("MockCfSig"));

    const rc = await (
      await fetch(`${baseUrl}/v1/relay/card`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ serializedTxBase64: toB64(new Uint8Array(128).fill(5)) }),
      })
    ).json();
    assert.equal(rc.ok, true);
    assert.ok(rpcSendCount >= 2, `Expected >=2 RPC sendTransaction calls, got ${rpcSendCount}`);

    // CORS & 404
    const optRes = await fetch(`${baseUrl}/v1/info`, { method: "OPTIONS" });
    assert.equal(optRes.status, 204);
    const nfRes = await fetch(`${baseUrl}/v1/nonexistent`);
    assert.equal(nfRes.status, 404);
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
