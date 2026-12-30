/**
 * What one caller can make the gateway's upstream client spend and hold.
 * F11: what a caller can pick (mints and accounts nobody configured) must not use up the RPC calls that
 * every user's quote and every ledger read need.
 */
import assert from "node:assert/strict";
import test from "node:test";
import { fetchJsonBounded } from "../dist/bounded-fetch.js";
import { ByteCollector, createGmaAddressDeriver, DEFAULT_PROGRAM_ID, JsonRpcClient, SolanaRpcMintInspector, SPL_TOKEN_PROGRAM_ID, TOKEN_2022_PROGRAM_ID, UpstreamBudget, USDC_MINT_MAINNET, WSOL_MINT } from "../dist/index.js";
import { heavySettle, liveGateway, mockChain, nf, relayVault, routerAccounts } from "./relay-harness.mjs";

const addrs = createGmaAddressDeriver(DEFAULT_PROGRAM_ID);
/** The n-th valid address that has no meaning to the gateway. */
const someAddress = (n) => addrs.leafPagePda(n).address;

function plainMint() {
  const data = new Uint8Array(82);
  data[44] = 6;
  data[45] = 1;
  return data;
}
/** A Token-2022 mint that charges 0.5% before epoch 5 and 1% from then on. */
function feeMint() {
  const data = new Uint8Array(166 + 4 + 108);
  data.set(plainMint());
  data[165] = 1;
  const dv = new DataView(data.buffer);
  dv.setUint16(166, 1, true);
  dv.setUint16(168, 108, true);
  for (const [at, epoch, bps] of [[242, 0n, 50], [260, 5n, 100]]) {
    dv.setBigUint64(at, epoch, true);
    dv.setBigUint64(at + 8, 1_000_000n, true);
    dv.setUint16(at + 16, bps, true);
  }
  return data;
}

/** A Solana RPC that knows the given accounts and records the methods it is asked. */
function solana(accounts = {}, everyOther = null) {
  const calls = [];
  const fetch = async (_url, init) => {
    const { method, params, id } = JSON.parse(init.body);
    calls.push(method);
    const answer = {
      getEpochInfo: () => ({ epoch: 5, slotIndex: 10, slotsInEpoch: 432_000 }),
      getMinimumBalanceForRentExemption: () => 2_039_280,
      getMultipleAccounts: () => ({
        value: params[0].map((key) => {
          const account = accounts[key] ?? everyOther;
          if (!account) return null;
          const { offset = 0, length = account.data.length } = params[1].dataSlice ?? {};
          return { data: [Buffer.from(account.data.subarray(offset, offset + length)).toString("base64"), "base64"], owner: account.owner, lamports: 1, space: account.data.length };
        }),
      }),
    }[method];
    return Response.json({ jsonrpc: "2.0", id, result: answer() });
  };
  return { calls, fetch };
}
const classic = { data: plainMint(), owner: SPL_TOKEN_PROGRAM_ID };
const withFee = { data: feeMint(), owner: TOKEN_2022_PROGRAM_ID };
const inspectorOver = (rpc, callsPerMinute, knownMints) =>
  new SolanaRpcMintInspector("https://rpc.test", rpc.fetch, { budget: new UpstreamBudget({ name: "rpc", callsPerMinute }), knownMints });
const busy = { status: 503, code: "UPSTREAM_BUSY" };

test("F11: mints nobody configured can use half of the RPC ceiling, and the rest stays for everybody else", async () => {
  const rpc = solana({}, classic);
  const configured = someAddress(1_000);
  const inspector = inspectorOver(rpc, 20, [configured]);
  let answered = 0;
  for (let i = 0; i < 40; i++) {
    await inspector.inspectMint(someAddress(i)).then(
      () => (answered += 1),
      (err) => assert.equal(err.code, "UPSTREAM_BUSY"),
    );
  }
  assert.equal(answered, 10);
  for (const mint of [WSOL_MINT, USDC_MINT_MAINNET, configured]) assert.equal((await inspector.inspectMint(mint)).decimals, 6);
  assert.equal(await inspector.accountExists(someAddress(2_000)), true);
  assert.equal(await inspector.getMinimumBalanceForRentExemption(165), 2_039_280n);
  // The mints that were answered are remembered, and a relay is never refused.
  assert.equal((await inspector.inspectMint(someAddress(0))).decimals, 6);
  assert.equal((await inspector.inspectMint(someAddress(3_000), "relay")).decimals, 6);
});

test("F11: the ceiling as a whole still holds for the calls everybody needs", async () => {
  const inspector = inspectorOver(solana({}, classic), 4);
  for (let i = 0; i < 4; i++) await inspector.accountExists(someAddress(i));
  await assert.rejects(inspector.accountExists(someAddress(9)), busy);
  await assert.rejects(inspector.inspectMint(someAddress(9)), busy);
});

test("The calls of relays, which are always sent, leave three quarters of the RPC ceiling to everybody else", async (t) => {
  await t.test("counted by call", async () => {
    const rpc = solana({}, classic);
    const inspector = inspectorOver(rpc, 20, [USDC_MINT_MAINNET]);
    for (let i = 0; i < 100; i++) await inspector.inspectMint(someAddress(i), "relay");
    const sent = rpc.calls.length;
    assert.ok(sent >= 100);
    let answered = 0;
    for (let i = 0; i < 40; i++) await inspector.accountExists(someAddress(5_000 + i)).then(() => (answered += 1), (err) => assert.equal(err.code, "UPSTREAM_BUSY"));
    assert.equal(answered, 15);
    await inspector.inspectMint(someAddress(9_000), "relay");
    assert.ok(rpc.calls.length > sent + 15, "a relay is still never refused");
  });
  await t.test("requests to settle tickets that do not exist, from many addresses", async () => {
    const missing = new Set();
    const gw = liveGateway({ chain: mockChain({ missing }) });
    let reads = 0;
    const { fetchImpl } = gw.executor.rpc;
    Object.assign(gw.executor.rpc, { budget: new UpstreamBudget({ name: "rpc", callsPerMinute: 100 }), fetchImpl: (...args) => { reads += 1; return fetchImpl(...args); } });
    const answers = await Promise.all(Array.from({ length: 50 }, async (_, i) => {
      const ix = heavySettle(gw.op, 1 + i, { routerAccs: routerAccounts(nf(1 + i), 8), routerIxData: new Uint8Array(8) });
      missing.add(ix.keys[4].pubkey);
      return (await (await relayVault(gw.handler, "heavy_settle", ix, { proofBase64: undefined })).json()).error;
    }));
    assert.deepEqual([...new Set(answers)], ["TICKET_NOT_OPEN"]);
    assert.ok(reads >= 200, `${reads} reads`);
    assert.equal(gw.chain.sent.length, 0);
    for (let i = 0; i < 75; i++) await gw.executor.getSlot("public");
    await assert.rejects(gw.executor.getSlot("public"), busy);
  });
});

test("F11: quotes for a mint with a transfer fee share one read for five seconds, and a relay reads it live", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const mint = someAddress(1);
  const rpc = solana({ [mint]: withFee });
  const inspector = inspectorOver(rpc, 600);
  for (let i = 0; i < 50; i++) assert.equal((await inspector.inspectMint(mint)).transferFeeBps, 100);
  assert.deepEqual(rpc.calls, ["getMultipleAccounts", "getEpochInfo"]);

  await inspector.inspectMint(mint, "relay");
  assert.deepEqual(rpc.calls.slice(2), ["getMultipleAccounts", "getEpochInfo"]);

  t.mock.timers.setTime(1_800_000_005_000);
  await inspector.inspectMint(mint);
  assert.deepEqual(rpc.calls.slice(4), ["getMultipleAccounts", "getEpochInfo"]);
});

test("F11: an account that does not exist is asked for once in five seconds, except by a relay", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const accounts = {};
  const rpc = solana(accounts);
  const inspector = inspectorOver(rpc, 600);
  const address = someAddress(1);
  for (let i = 0; i < 50; i++) assert.equal(await inspector.accountExists(address), false);
  assert.equal(rpc.calls.length, 1);
  accounts[address] = classic;
  assert.equal(await inspector.accountExists(address, "relay"), true, "a relay sees an account as soon as it exists");
  assert.equal(await inspector.accountExists(address), true);
});

test("F11: what cannot change is answered from memory when the ceiling is reached; a transfer fee is not", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const [plain, charged] = [someAddress(1), someAddress(2)];
  const rpc = solana({ [plain]: classic, [charged]: withFee });
  const inspector = inspectorOver(rpc, 8, [plain, charged]);
  await inspector.inspectMint(plain);
  await inspector.inspectMint(charged);
  // Six minutes later both are due for another read, and others have used up this minute's calls.
  t.mock.timers.setTime(1_800_000_360_000);
  for (let i = 10; i < 18; i++) await inspector.accountExists(someAddress(i));
  assert.equal((await inspector.inspectMint(plain)).decimals, 6);
  await assert.rejects(inspector.inspectMint(charged), busy);
});

test("F10: a stream cut into one-byte chunks takes the memory of its bytes, and never more than its limit", async () => {
  const collector = new ByteCollector(10_000);
  const byte = new Uint8Array(1);
  for (let i = 0; i < 9_000; i++) {
    byte[0] = i % 251;
    assert.equal(collector.push(byte), true);
  }
  assert.ok(collector.heldBytes <= 10_000);
  assert.deepEqual(collector.bytes(), Uint8Array.from({ length: 9_000 }, (_, i) => i % 251), "the caller's buffer can be reused between chunks");
  assert.equal(collector.push(new Uint8Array(1_001)), false);
  assert.equal(collector.heldBytes, 0);

  // An RPC answer goes through the same collector.
  const text = JSON.stringify({ jsonrpc: "2.0", id: 1, result: "x".repeat(3_000) });
  const answer = () => new Response(new ReadableStream({
    start(controller) {
      for (const b of new TextEncoder().encode(text)) controller.enqueue(Uint8Array.of(b));
      controller.close();
    },
  }));
  const rpc = new JsonRpcClient({ url: "https://rpc.test", fetch: async () => answer() });
  assert.equal(await rpc.call("getHealth", []), "x".repeat(3_000));
  await assert.rejects(rpc.call("getHealth", [], { maxBytes: 1_000 }), { kind: "too_large" });
});

test("An answer over the size limit is not left open, whether it says so at the start or not", async () => {
  for (const headers of [{ "content-length": "3" }, {}]) {
    let cancelled = false;
    const stream = new ReadableStream({ start(c) { c.enqueue(new Uint8Array([91, 49, 93])); }, cancel() { cancelled = true; } });
    await assert.rejects(fetchJsonBounded(async () => new Response(stream, { headers }), "https://rpc.test", {}, { upstream: "rpc", maxBytes: 2 }), { kind: "too_large" });
    assert.equal(cancelled, true, JSON.stringify(headers));
  }
});
