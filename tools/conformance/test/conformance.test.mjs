import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
  createGatewayHandler,
  createGmaAddressDeriver,
  GatewayCommitmentTree,
  GatewayImtSequencer,
  GatewayPolicyEngine,
  GmaSyncEngine,
  ProofBufferPool,
  POOL_LEN,
  PAGE_LEN,
  PAGE_HDR_LEN,
} from "@audren-xyz/gateway-core";
import { runGatewayConformance } from "../dist/index.js";

test("Live HTTP Gateway v1 server passes 100% of @audren-xyz/gateway-conformance", async () => {
  const pid = "11111111111111111111111111111111";
  const addrs = createGmaAddressDeriver(pid);
  const cmTree = new GatewayCommitmentTree();
  const imt = new GatewayImtSequencer();
  const poolData = new Uint8Array(POOL_LEN);
  poolData.set(new TextEncoder().encode("AUDRPOOL"), 0);
  poolData.set(cmTree.rootBytes(), 24);
  poolData.set(imt.root(), 72);
  const pageData = new Uint8Array(PAGE_LEN);
  pageData.set(new TextEncoder().encode("AUDRLEDG"), 0);
  new DataView(pageData.buffer).setUint32(12, PAGE_HDR_LEN, true);

  const sync = new GmaSyncEngine(
    { async getMultipleAccounts(a) { return a.map((k) => (k === addrs.poolPda ? poolData : k === addrs.ledgerPagePda(0) ? pageData : null)); } },
    addrs,
  );
  const handler = createGatewayHandler({
    sync,
    pool: new ProofBufferPool(["BUF0"]),
    policy: new GatewayPolicyEngine({
      cluster: "devnet",
      programId: pid,
      poolPda: addrs.poolPda,
      feePayer: "PAYER",
      feeAta: "ATA",
      supportedMints: ["So11111111111111111111111111111111111111112"],
    }),
    executor: {
      async relayVault() { return { status: "confirmed", signatures: ["s1"], finalSignature: "s1" }; },
      async relayCard() { return { status: "confirmed", signatures: ["c1"], finalSignature: "c1" }; },
    },
  });

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(Buffer.from(c));
    const webRes = await handler(
      new Request(`http://127.0.0.1${req.url}`, {
        method: req.method,
        headers: req.headers,
        body: chunks.length && req.method !== "GET" ? Buffer.concat(chunks) : undefined,
      }),
    );
    res.writeHead(webRes.status, Object.fromEntries(webRes.headers.entries()));
    res.end(Buffer.from(await webRes.arrayBuffer()));
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  try {
    const report = await runGatewayConformance(`http://127.0.0.1:${port}`);
    assert.equal(report.failed, 0, JSON.stringify(report.checks, null, 2));
    assert.equal(report.passed, 7);
  } finally {
    server.close();
  }
});

test("Token-2022-only allowlist gateway passes 7/7 conformance (accepts 422 CARD_SPL_ONLY on card_pay)", async () => {
  const pid = "11111111111111111111111111111111";
  const t22Mint = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
  const addrs = createGmaAddressDeriver(pid);
  const cmTree = new GatewayCommitmentTree();
  const imt = new GatewayImtSequencer();
  const poolData = new Uint8Array(POOL_LEN);
  poolData.set(new TextEncoder().encode("AUDRPOOL"), 0);
  poolData.set(cmTree.rootBytes(), 24);
  poolData.set(imt.root(), 72);
  const pageData = new Uint8Array(PAGE_LEN);
  pageData.set(new TextEncoder().encode("AUDRLEDG"), 0);
  new DataView(pageData.buffer).setUint32(12, PAGE_HDR_LEN, true);

  const sync = new GmaSyncEngine(
    { async getMultipleAccounts(a) { return a.map((k) => (k === addrs.poolPda ? poolData : k === addrs.ledgerPagePda(0) ? pageData : null)); } },
    addrs,
  );
  const t22MintBytes = new Uint8Array(82);
  t22MintBytes[44] = 6;
  t22MintBytes[45] = 1;
  const { SolanaRpcMintInspector, TOKEN_2022_PROGRAM_ID } = await import("@audren-xyz/gateway-core");
  const inspector = new SolanaRpcMintInspector("https://rpc.test", async (_u, init) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    if (body.method === "getAccountInfo") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: { value: { owner: TOKEN_2022_PROGRAM_ID, lamports: 1_500_000, data: [Buffer.from(t22MintBytes).toString("base64"), "base64"] } },
        }),
        { status: 200 },
      );
    }
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: 1_000_000 }), { status: 200 });
  });

  const handler = createGatewayHandler({
    sync,
    pool: new ProofBufferPool(["BUF0"]),
    policy: new GatewayPolicyEngine({
      cluster: "devnet",
      programId: pid,
      poolPda: addrs.poolPda,
      feePayer: pid,
      feeOwner: pid,
      pricingMode: "subsidized",
      mintPolicy: "allowlist",
      supportedMints: [t22Mint],
      inspector,
    }),
    executor: {
      async relayVault() { return { status: "confirmed", signatures: ["s1"], finalSignature: "s1" }; },
      async relayCard() { return { status: "confirmed", signatures: ["c1"], finalSignature: "c1" }; },
    },
  });

  const server = http.createServer(async (req, res) => {
    const chunks = [];
    for await (const c of req) chunks.push(Buffer.from(c));
    const webRes = await handler(
      new Request(`http://127.0.0.1${req.url}`, {
        method: req.method,
        headers: req.headers,
        body: chunks.length && req.method !== "GET" ? Buffer.concat(chunks) : undefined,
      }),
    );
    res.writeHead(webRes.status, Object.fromEntries(webRes.headers.entries()));
    res.end(Buffer.from(await webRes.arrayBuffer()));
  });

  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  try {
    const report = await runGatewayConformance(`http://127.0.0.1:${port}`);
    assert.equal(report.failed, 0, JSON.stringify(report.checks, null, 2));
    assert.equal(report.passed, 7);
  } finally {
    server.close();
  }
});
