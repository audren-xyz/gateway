import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
  createGatewayHandler,
  createGmaAddressDeriver,
  DEFAULT_PROGRAM_ID,
  GatewayPolicyEngine,
  GmaSyncEngine,
  ProofBufSlotAllocator,
  RedundantForestClient,
  SolanaRpcMintInspector,
  TOKEN_2022_PROGRAM_ID,
} from "@audren-xyz/gateway-core";
import {
  COMPACT_MEMO_PAGE_SIZE,
  CT_PAGE_HDR,
  CT_PAGE_SIZE,
  digestToBytes,
  MAGIC,
  MASP_ACT_BP_OFF,
  MASP_POOL_SIZE,
  MASP_ROOTS_OFF,
  POOL_CONFIG_SIZE,
} from "@audren-xyz/sdk";
import { runGatewayConformance } from "../dist/index.js";

function makeEmptyEpochMap(addrs) {
  const TE = new TextEncoder();
  const forest = new RedundantForestClient();
  const pool = new Uint8Array(MASP_POOL_SIZE);
  pool.set(TE.encode(MAGIC.POOL), 0);
  const pdv = new DataView(pool.buffer);
  for (let i = 0; i < 44; i++) pdv.setUint32(MASP_ACT_BP_OFF + i * 4, forest.activeBasePos[i], true);
  for (let i = 0; i < 256; i++) pool.set(digestToBytes(forest.roots[i]), MASP_ROOTS_OFF + i * 32);

  const cfg = new Uint8Array(POOL_CONFIG_SIZE);
  cfg.set(TE.encode(MAGIC.CFG), 0);
  cfg[14] = 1;

  const memo0 = new Uint8Array(COMPACT_MEMO_PAGE_SIZE);
  memo0.set(TE.encode(MAGIC.CMP), 0);

  const ct0 = new Uint8Array(CT_PAGE_SIZE);
  ct0.set(TE.encode(MAGIC.CTP), 0);
  new DataView(ct0.buffer).setUint16(16, CT_PAGE_HDR, true);

  return new Map([
    [addrs.maspPoolPda, pool],
    [addrs.poolConfigPda, cfg],
    [addrs.memoPagePda(0).address, memo0],
    [addrs.ctPagePda(0).address, ct0],
  ]);
}

async function runServerTest(handler) {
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
    return await runGatewayConformance(`http://127.0.0.1:${port}`);
  } finally {
    server.close();
  }
}

test("Live HTTP Gateway v1 server passes 7/7 @audren-xyz/gateway-conformance", async () => {
  const pid = DEFAULT_PROGRAM_ID;
  const addrs = createGmaAddressDeriver(pid);
  const accMap = makeEmptyEpochMap(addrs);
  const sync = new GmaSyncEngine({ async getMultipleAccounts(a) { return a.map((k) => accMap.get(k) ?? null); } }, addrs);
  const handler = createGatewayHandler({
    sync,
    pool: new ProofBufSlotAllocator({ programId: pid, feePayer: pid }),
    policy: new GatewayPolicyEngine({
      cluster: "devnet",
      programId: pid,
      poolPda: addrs.maspPoolPda,
      poolConfigPda: addrs.poolConfigPda,
      feePayer: pid,
      supportedMints: ["So11111111111111111111111111111111111111112"],
    }),
    executor: {
      async relayVault() { return { status: "confirmed", signatures: ["s1"], finalSignature: "s1" }; },
      async relayCard() { return { status: "confirmed", signatures: ["c1"], finalSignature: "c1" }; },
    },
  });
  const report = await runServerTest(handler);
  assert.equal(report.failed, 0, JSON.stringify(report.checks, null, 2));
  assert.equal(report.passed, 7);
});

test("Token-2022-only allowlist gateway passes 7/7 conformance (incl. 200 OK on Token-2022 card_pay)", async () => {
  const pid = DEFAULT_PROGRAM_ID;
  const t22Mint = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
  const addrs = createGmaAddressDeriver(pid);
  const accMap = makeEmptyEpochMap(addrs);
  const sync = new GmaSyncEngine({ async getMultipleAccounts(a) { return a.map((k) => accMap.get(k) ?? null); } }, addrs);

  const t22MintBytes = new Uint8Array(82);
  t22MintBytes[44] = 6;
  t22MintBytes[45] = 1;
  const inspector = new SolanaRpcMintInspector("https://rpc.test", async (_u, init) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    if (body.method === "getAccountInfo") {
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: { value: { owner: TOKEN_2022_PROGRAM_ID, lamports: 1_500_000, data: [Buffer.from(t22MintBytes).toString("base64"), "base64"] } },
        }),
      );
    }
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: 1_000_000 }));
  });

  const handler = createGatewayHandler({
    sync,
    pool: new ProofBufSlotAllocator({ programId: pid, feePayer: pid }),
    policy: new GatewayPolicyEngine({
      cluster: "devnet",
      programId: pid,
      poolPda: addrs.maspPoolPda,
      poolConfigPda: addrs.poolConfigPda,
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
  const report = await runServerTest(handler);
  assert.equal(report.failed, 0, JSON.stringify(report.checks, null, 2));
  assert.equal(report.passed, 7);
});
