import test from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import {
  base58Decode,
  createGatewayHandler,
  createGmaAddressDeriver,
  DEFAULT_PROGRAM_ID,
  deriveAssociatedTokenAddress,
  GatewayPolicyEngine,
  GmaSyncEngine,
  ProofBufSlotAllocator,
  RedundantForestClient,
  SolanaRpcMintInspector,
  TOKEN_2022_PROGRAM_ID,
} from "@audren-xyz/gateway-core";
import {
  clusterId,
  COMPACT_MEMO_PAGE_SIZE,
  CT_PAGE_HDR,
  CT_PAGE_SIZE,
  digestToBytes,
  MAGIC,
  MASP_ACT_BP_OFF,
  MASP_POOL_SIZE,
  MASP_ROOTS_OFF,
  POOL_CFG_AUTH_VERSION_OFF,
  POOL_CFG_CLUSTER_ID_OFF,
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
  cfg[POOL_CFG_AUTH_VERSION_OFF] = 1;
  cfg.set(clusterId("devnet"), POOL_CFG_CLUSTER_ID_OFF);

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

test("Live HTTP Gateway v1 server passes 10/10 @audren-xyz/gateway-conformance", async () => {
  const pid = DEFAULT_PROGRAM_ID;
  const addrs = createGmaAddressDeriver(pid);
  const accMap = makeEmptyEpochMap(addrs);
  const sync = new GmaSyncEngine({ async getMultipleAccounts(a) { return a.map((k) => accMap.get(k) ?? null); } }, addrs, { cluster: "devnet" });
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
  assert.equal(report.passed, 10);
});

test("A gateway of another protocol version, or one that serves another cluster's pool than it names, does not conform", async () => {
  const gateway = () => mixedMintGateway("2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo");
  const altered = (path, change) => {
    const handler = gateway();
    return async (req) => {
      const res = await handler(req);
      if (new URL(req.url).pathname !== path || res.status !== 200) return res;
      return new Response(JSON.stringify({ ...(await res.json()), ...change }), { status: 200, headers: res.headers });
    };
  };
  const pool = await (await gateway()(new Request("http://gw.test/v1/ledger/pages?limit=1"))).json();
  const config = Buffer.from(pool.configBase64, "base64");
  const onMainnet = Buffer.from(config);
  onMainnet.set(clusterId("mainnet-beta"), POOL_CFG_CLUSTER_ID_OFF);
  for (const [path, change, what] of [
    ["/v1/info", { protocolVersion: 1 }, /unexpected info payload/],
    ["/v1/ledger/pages", { configBase64: onMainnet.toString("base64") }, /names devnet, but the PoolConfig belongs to a pool on another cluster/],
    ["/v1/ledger/pages", { configBase64: config.subarray(0, 256).toString("base64") }, /PoolConfig has 256 B instead of 288/],
  ]) {
    const report = await runServerTest(altered(path, change));
    assert.deepEqual(report.checks.filter((c) => !c.ok).map((c) => what.test(c.detail)), [true], JSON.stringify(report.checks, null, 2));
  }
});

test("Token-2022-only allowlist gateway passes 10/10 conformance (incl. 200 OK on Token-2022 card_pay)", async () => {
  const pid = DEFAULT_PROGRAM_ID;
  const t22Mint = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
  const addrs = createGmaAddressDeriver(pid);
  const accMap = makeEmptyEpochMap(addrs);
  const sync = new GmaSyncEngine({ async getMultipleAccounts(a) { return a.map((k) => accMap.get(k) ?? null); } }, addrs, { cluster: "devnet" });

  const t22MintBytes = new Uint8Array(82);
  t22MintBytes[44] = 6;
  t22MintBytes[45] = 1;
  const inspector = new SolanaRpcMintInspector("https://rpc.test", async (_u, init) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    if (body.method === "getMultipleAccounts") {
      const slice = body.params[1].dataSlice;
      const data = Buffer.from(t22MintBytes.subarray(slice.offset, slice.offset + slice.length)).toString("base64");
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: { value: body.params[0].map(() => ({ owner: TOKEN_2022_PROGRAM_ID, lamports: 1_500_000, data: [data, "base64"] })) },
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
  assert.equal(report.passed, 10);
});

/** A cost-recovery gateway relaying WSOL plus one Token-2022 mint, with the given policy overrides. */
function mixedMintGateway(t22Mint, policyOverrides = {}) {
  const pid = DEFAULT_PROGRAM_ID;
  const addrs = createGmaAddressDeriver(pid);
  const accMap = makeEmptyEpochMap(addrs);
  const sync = new GmaSyncEngine({ async getMultipleAccounts(a) { return a.map((k) => accMap.get(k) ?? null); } }, addrs, { cluster: "devnet" });
  const wsol = "So11111111111111111111111111111111111111112";
  const mintBytes = new Uint8Array(82);
  mintBytes[44] = 6;
  mintBytes[45] = 1;
  const t22Accounts = [policyOverrides.feeAtas?.[t22Mint], deriveAssociatedTokenAddress(pid, t22Mint, TOKEN_2022_PROGRAM_ID)];
  /** The two mints; everything else is an open token account of one of them. */
  const accountAt = (address) => {
    const mint = address === t22Mint || t22Accounts.includes(address) ? t22Mint : wsol;
    const owner = mint === t22Mint ? TOKEN_2022_PROGRAM_ID : "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
    if (address === mint) return { owner, bytes: mintBytes };
    const bytes = new Uint8Array(165);
    bytes.set(base58Decode(mint));
    bytes[108] = 1;
    return { owner, bytes };
  };
  const inspector = new SolanaRpcMintInspector("https://rpc.test", async (_u, init) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    if (body.method === "getMultipleAccounts") {
      const slice = body.params[1].dataSlice;
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: {
            value: body.params[0].map((address) => {
              const { owner, bytes } = accountAt(address);
              return { owner, lamports: 1_500_000, data: [Buffer.from(bytes.subarray(slice.offset, slice.offset + slice.length)).toString("base64"), "base64"] };
            }),
          },
        }),
      );
    }
    return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: 1_000_000 }));
  });
  return createGatewayHandler({
    sync,
    pool: new ProofBufSlotAllocator({ programId: pid, feePayer: pid }),
    policy: new GatewayPolicyEngine({
      cluster: "devnet",
      programId: pid,
      poolPda: addrs.maspPoolPda,
      poolConfigPda: addrs.poolConfigPda,
      feePayer: pid,
      feeOwner: pid,
      pricingMode: "cost-recovery",
      mintPolicy: "allowlist",
      supportedMints: [wsol, t22Mint],
      inspector,
      ...policyOverrides,
    }),
    executor: {
      async relayVault() { return { status: "confirmed", signatures: ["s1"], finalSignature: "s1" }; },
      async relayCard() { return { status: "confirmed", signatures: ["c1"], finalSignature: "c1" }; },
    },
  });
}

test("A relayable mint the operator does not price is conformant when it answers 422 UNPRICED_MINT", async () => {
  const t22Mint = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
  const handler = mixedMintGateway(t22Mint);
  const unpriced = await handler(
    new Request("http://gw.test/v1/quote", { method: "POST", body: JSON.stringify({ operation: "spend", mint: t22Mint }) }),
  );
  assert.equal(unpriced.status, 422);
  assert.equal((await unpriced.json()).error, "UNPRICED_MINT");

  const report = await runServerTest(handler);
  assert.equal(report.failed, 0, JSON.stringify(report.checks, null, 2));
  assert.equal(report.passed, 10);
});

test("A mint the gateway publishes a fee account for must quote: an unpriced fee asset fails conformance", async () => {
  const t22Mint = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
  // The operator configured a fee account for the mint and no price for it.
  const misconfigured = mixedMintGateway(t22Mint, { feeAtas: { [t22Mint]: "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T" } });
  const report = await runServerTest(misconfigured);
  assert.equal(report.failed, 1, JSON.stringify(report.checks, null, 2));
  const failure = report.checks.find((c) => !c.ok);
  assert.match(failure.name, /POST \/v1\/quote/);
  assert.match(failure.detail, new RegExp(`fee asset ${t22Mint} must quote a spend, got 422 UNPRICED_MINT`));

  // The same mint with an operator price is a fee asset that quotes, and conforms.
  const priced = mixedMintGateway(t22Mint, {
    feeAtas: { [t22Mint]: "4Nd1mBQtrMJVYVfKf2PJy9NZUZdTAsp7D4xWLs4gDB4T" },
    mintRates: { [t22Mint]: { tokensPerSol: 150 } },
  });
  const pricedReport = await runServerTest(priced);
  assert.equal(pricedReport.failed, 0, JSON.stringify(pricedReport.checks, null, 2));
});

test("An operator-signed gateway must reject malformed relays itself: 400 passes, a 503 does not", async () => {
  const { parseOperatorSecretKey, SolanaRpcRelayExecutor } = await import("@audren-xyz/gateway-core");
  const pid = DEFAULT_PROGRAM_ID;
  const op = parseOperatorSecretKey("5a".repeat(32));
  const addrs = createGmaAddressDeriver(pid);
  const accMap = makeEmptyEpochMap(addrs);
  const sync = new GmaSyncEngine({ async getMultipleAccounts(a) { return a.map((k) => accMap.get(k) ?? null); } }, addrs, { cluster: "devnet" });
  const rpcMethods = [];
  // The operator's RPC: nothing in a conformance run may reach a transaction send.
  const executor = new SolanaRpcRelayExecutor({
    rpcUrl: "https://rpc.test", programId: pid, operatorSigner: op,
    fetch: async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? "{}"));
      rpcMethods.push(body.method);
      const result = body.method === "getBalance" ? { value: 5_000_000_000 } : body.method === "getSlot" ? 1_000 : { value: [] };
      return new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result }));
    },
  });
  const handler = createGatewayHandler({
    sync,
    pool: new ProofBufSlotAllocator({ programId: pid, feePayer: op.publicKey }),
    policy: new GatewayPolicyEngine({
      cluster: "devnet", programId: pid, poolPda: addrs.maspPoolPda, poolConfigPda: addrs.poolConfigPda, feePayer: op.publicKey,
      supportedMints: ["So11111111111111111111111111111111111111112"],
    }),
    verifyProof: () => true,
    executor,
    logger: () => {},
  });
  const info = await (await handler(new Request("http://gw.test/v1/info"))).json();
  assert.equal(info.relayMode, "operator-signed");
  const report = await runServerTest(handler);
  assert.equal(report.failed, 0, JSON.stringify(report.checks, null, 2));
  assert.equal(report.passed, 10);
  assert.ok(!rpcMethods.includes("sendTransaction"), "a conformance run sends no transaction through the operator's key");

  // A gateway that claims to sign relays and still answers 503 to a malformed one fails the run.
  const evasive = async (req, ctx) => {
    const res = await handler(req, ctx);
    const path = new URL(req.url).pathname;
    if (req.method === "POST" && path.startsWith("/v1/relay/") && res.status === 400) {
      return new Response(JSON.stringify({ error: "RELAY_UNAVAILABLE", message: "later" }), { status: 503, headers: res.headers });
    }
    return res;
  };
  const evasiveReport = await runServerTest(evasive);
  assert.ok(evasiveReport.failed >= 1, JSON.stringify(evasiveReport.checks, null, 2));
  assert.ok(evasiveReport.checks.some((c) => !c.ok && /Relay routes bound/.test(c.name)));
});

test("A run fits the default rate limit of the gateway it tests, and waits out a 429 instead of failing on it", async () => {
  const pid = DEFAULT_PROGRAM_ID;
  const addrs = createGmaAddressDeriver(pid);
  const accMap = makeEmptyEpochMap(addrs);
  const mints = ["So11111111111111111111111111111111111111112", "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU", "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo", "9n4nbM75f5Ui33ZbPYXn59EwSgE8CGsHtAeTH5YFeJ9E", "7xKXtg2CW87d97TXJSDpbD5jBkheTqA83TZRuJosgAsU", "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB"];
  const build = (maxRequestsPerMinute) => createGatewayHandler({
    sync: new GmaSyncEngine({ async getMultipleAccounts(a) { return a.map((k) => accMap.get(k) ?? null); } }, addrs, { cluster: "devnet" }),
    pool: new ProofBufSlotAllocator({ programId: pid, feePayer: pid }),
    policy: new GatewayPolicyEngine({
      cluster: "devnet", programId: pid, poolPda: addrs.maspPoolPda, poolConfigPda: addrs.poolConfigPda, feePayer: pid,
      pricingMode: "subsidized", mintPolicy: "allowlist", supportedMints: mints, ...(maxRequestsPerMinute ? { maxRequestsPerMinute } : {}),
    }),
    executor: {
      async relayVault() { return { status: "confirmed", signatures: ["s1"], finalSignature: "s1" }; },
      async relayCard() { return { status: "confirmed", signatures: ["c1"], finalSignature: "c1" }; },
    },
    logger: () => {},
  });
  // Six advertised mints, default limit of 120 units a minute, one client address for the whole run.
  let limited = 0;
  const counting = (handler) => async (req) => {
    const res = await handler(req, { clientAddress: "198.51.100.77" });
    if (res.status === 429) limited += 1;
    return res;
  };
  const report = await runServerTest(counting(build()));
  assert.equal(report.failed, 0, JSON.stringify(report.checks, null, 2));
  assert.equal(limited, 0, "the run never reached the default limit");
});

test("Time the run waits out a rate limit is not held against the gateway", async (t) => {
  const pid = DEFAULT_PROGRAM_ID;
  let now = Date.UTC(2026, 11, 29, 10, 0, 25);
  t.mock.method(Date, "now", () => now);
  const waits = [];
  let limited = false;
  const { setTimeout: realTimeout } = globalThis;
  t.mock.method(globalThis, "setTimeout", (fn, ms, ...args) => {
    if (!limited) return realTimeout(fn, ms, ...args);
    // The wait that a 429 asked for passes at once.
    limited = false;
    waits.push(ms);
    now += ms;
    return realTimeout(fn, 0);
  });
  const addrs = createGmaAddressDeriver(pid);
  const accMap = makeEmptyEpochMap(addrs);
  const handlerWith = (maxRequestsPerMinute) => createGatewayHandler({
    sync: new GmaSyncEngine({ async getMultipleAccounts(a) { return a.map((k) => accMap.get(k) ?? null); } }, addrs, { cluster: "devnet" }),
    pool: new ProofBufSlotAllocator({ programId: pid, feePayer: pid }),
    policy: new GatewayPolicyEngine({
      cluster: "devnet", programId: pid, poolPda: addrs.maspPoolPda, poolConfigPda: addrs.poolConfigPda, feePayer: pid,
      pricingMode: "subsidized", supportedMints: ["So11111111111111111111111111111111111111112"], maxRequestsPerMinute,
    }),
    executor: {
      async relayVault() { return { status: "confirmed", signatures: ["s1"], finalSignature: "s1" }; },
      async relayCard() { return { status: "confirmed", signatures: ["c1"], finalSignature: "c1" }; },
    },
    logger: () => {},
  });
  let handler;
  t.mock.method(globalThis, "fetch", async (url, init) => {
    const res = await handler(new Request(url, init), { clientAddress: "198.51.100.78" });
    limited = res.status === 429;
    return res;
  });
  // Wherever in the run the limit is reached, also in the middle of the checks that are timed.
  for (let limit = 40; limit <= 80; limit += 2) {
    now = Date.UTC(2026, 11, 29, 10 + limit, 0, 25);
    waits.length = 0;
    handler = handlerWith(limit);
    const report = await runGatewayConformance("https://gw.test");
    assert.ok(waits.some((ms) => ms > 10_000), "the run had to wait");
    assert.equal(report.failed, 0, `${limit} units a minute: ${JSON.stringify(report.checks.filter((c) => !c.ok))}`);
  }
});

test("Health without readiness, and a fee asset's quote without a fee account, do not conform", async () => {
  const t22Mint = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo";
  const good = mixedMintGateway(t22Mint, { maxRequestsPerMinute: 10_000 });
  const failuresWith = async (path, edit) => {
    const report = await runServerTest(async (req) => {
      const res = await good(req);
      if (new URL(req.url).pathname !== path || res.status !== 200) return res;
      const body = await res.json();
      edit(body);
      return Response.json(body, { headers: res.headers });
    });
    return report.checks.filter((c) => !c.ok).map((c) => c.detail).join("; ");
  };
  assert.equal(await failuresWith("/v1/health", () => {}), "");
  assert.match(await failuresWith("/v1/health", (b) => { delete b.ready; }), /boolean ready/);
  assert.match(await failuresWith("/v1/health", (b) => { delete b.blockers; }), /blockers array/);
  assert.match(await failuresWith("/v1/quote", (b) => { delete b.feeAta; }), /names no fee account/);
  for (const bad of ["not-an-address", "1".repeat(31), "1".repeat(33), "z".repeat(44)]) {
    assert.match(await failuresWith("/v1/quote", (b) => { b.feeAta = bad; }), /names no fee account/, bad);
  }
  assert.match(await failuresWith("/v1/quote", (b) => { if (b.operation === "card_pay") delete b.feeAta; }), /card quote .* names no fee account/);
});

/** An HTTP server on a port of its own that records the requests it gets. */
async function listen(t, answer) {
  const seen = [];
  const server = http.createServer((req, res) => {
    seen.push(`${req.method} ${req.url}`);
    answer(req, res);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(() => {
    server.closeAllConnections();
    server.close();
  });
  return { seen, url: `http://127.0.0.1:${server.address().port}` };
}
const json = (res, status, body) => {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(body));
};

test("F51: a redirect from the gateway under test is a failed check and is never followed", async (t) => {
  const internal = await listen(t, (_req, res) => json(res, 200, { secret: "internal-only" }));
  for (const status of [301, 302, 303, 307, 308]) {
    const hostile = await listen(t, (_req, res) => {
      res.writeHead(status, { location: `${internal.url}/admin` });
      res.end();
    });
    const report = await runGatewayConformance(hostile.url);
    assert.equal(report.passed, 0);
    assert.match(report.checks[0].detail, new RegExp(`GET /v1/info answered with a redirect \\(${status}\\)`));
    assert.doesNotMatch(JSON.stringify(report), /internal-only/);
  }
  // The gateway can also answer honestly at first and redirect only a request with a body.
  const later = await listen(t, (req, res) => {
    if (req.method === "GET") return json(res, 200, { protocol: "audren-gateway/v1", protocolVersion: 2, zeroIndexerGma: true, mintPolicy: "any", supportedMints: ["chosen by the gateway"] });
    res.writeHead(307, { location: `${internal.url}/api` });
    res.end();
  });
  const report = await runGatewayConformance(later.url);
  assert.equal(report.checks[0].ok, true);
  assert.match(report.checks[2].detail, /POST \/v1\/quote answered with a redirect \(307\)/);
  assert.deepEqual(internal.seen, [], "nothing else on the runner's network is asked anything");
});

test("F51: the report repeats little of what a gateway sends, and an endless answer ends", async (t) => {
  const chatty = await listen(t, (_req, res) => json(res, 200, { protocol: "x".repeat(100_000) }));
  const report = await runGatewayConformance(chatty.url);
  assert.ok(report.checks.every((c) => (c.detail ?? "").length <= 300));
  const endless = await listen(t, (_req, res) => {
    res.writeHead(200);
    const more = () => {
      while (!res.destroyed && res.write(Buffer.alloc(65_536, 0x20)));
      res.once("drain", more);
    };
    more();
  });
  const big = await runGatewayConformance(endless.url);
  assert.match(big.checks[0].detail, /more than 4 MB/);
});
