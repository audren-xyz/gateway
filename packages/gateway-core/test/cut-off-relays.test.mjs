// A relay can be cut off at any moment: a Worker stops within 30 seconds of its client disconnecting. Whatever
// it left on Solana belongs to the operator, and a sweep gets it back within minutes, on any instance, while
// the proof accounts of a relay that is still running are never touched. While it runs, a relay keeps the time
// of its `ProofBuf` in the shared state; its `ProofState` goes by the same time.
import test from "node:test";
import assert from "node:assert/strict";
import { IX_TAG } from "@audren-xyz/sdk";
import {
  InMemoryCounterStore, InMemoryOperationStore, inspectSerializedTransaction, SolanaRpcRelayExecutor, STALE_PROOF_ACCOUNT_MS, sweepProofAccounts,
} from "../dist/index.js";
import { b64, post, rpcFetch, usedLedger } from "./fixtures.mjs";
import {
  BASE_FEE, directExit, liveGateway, mockChain, newKey, PID, relayCard, relayVault, remoteStore, resumableSpend, until, usdcCard,
} from "./relay-harness.mjs";

/** How long the proof accounts of a relay outlive the last time it wrote. */
const GRACE_MS = 180_000;
const BIG_PROOF = b64(new Uint8Array(15_103).fill(7));
const RELAYS = {
  "in one stage": (gw) => relayVault(gw.handler, "exit", directExit(gw.op, { nfByte: 0x81, recipient: newKey() }), { proofBase64: BIG_PROOF }),
  "in two stages": (gw) => gw.handler(post("/v1/relay/vault", resumableSpend(gw.op))),
};

/** A Solana that knows which proof accounts exist. `instance` is a gateway on it; one with `cutAfter` hears nothing more once that many transactions were sent. */
function proofChain(t, stateStore = remoteStore(new InMemoryCounterStore())) {
  // When the test is over, what was cut off gets an error, so that nothing of it goes on.
  const hung = [];
  let over = false;
  t.after(() => { over = true; hung.forEach((stop) => stop(new Error("cut off"))); });
  const silence = () => (over ? Promise.reject(new Error("cut off")) : new Promise((_, reject) => hung.push(reject)));
  const chain = mockChain();
  const { fetch } = chain;
  /** Open accounts, and the nonce a `ProofState` holds. */
  const open = { bufs: new Map(), states: new Map() };
  const answer = async (url, init) => {
    const { id, method, params } = JSON.parse(String(init.body));
    if (method === "getProgramAccounts") {
      const listed = params[1].filters.some((f) => f.dataSize === 4_288) ? open.states : open.bufs;
      const { offset, length } = params[1].dataSlice;
      assert.deepEqual([offset, length], listed === open.states ? [4_272, 8] : [0, 0], "the nonce of a ProofState, and nothing of a ProofBuf");
      return Response.json({ jsonrpc: "2.0", id, result: [...listed].map(([pubkey, data]) => ({ pubkey, account: { data: [b64(data), "base64"] } })) });
    }
    const res = await fetch(url, init);
    if (method === "sendTransaction") {
      const { tx } = chain.sent.at(-1);
      for (const ix of tx.instructions.filter((i) => i.programId === PID)) {
        const at = (i) => tx.accountKeys[ix.accountIndexes[i]];
        const tag = ix.data[0];
        if (tag === IX_TAG.WriteProofChunk) open.bufs.set(at(1), new Uint8Array());
        else if (tag === IX_TAG.StartResumableSpend) open.states.set(at(5), ix.data.slice(4, 12));
        else if (tag === IX_TAG.CloseProofBuf) open.bufs.delete(at(1));
        else if (tag === IX_TAG.CloseProofState) open.states.delete(at(1));
        else if (chain.settles !== false) { open.bufs.clear(); open.states.clear(); } // a settlement closes both
      }
    }
    return res;
  };
  const instance = ({ cutAfter = Infinity, keepsTime = true } = {}) => {
    const view = { ...chain, fetch: (url, init) => (chain.sent.length >= cutAfter ? silence() : answer(url, init)) };
    const gw = liveGateway({ chain: view, policy: { stateStore } });
    const { relayVault: run } = gw.executor;
    // What the router does for the ProofBuf while a relay runs, however that ends.
    gw.executor.relayVault = async (p) => {
      const keepTime = async () => gw.policy.state.set(`proof-account|${p.bufferAddress}`, Date.now() + GRACE_MS - STALE_PROOF_ACCOUNT_MS, 1_800_000);
      if (keepsTime) await keepTime();
      const timer = keepsTime ? setInterval(() => void keepTime(), 10_000) : undefined;
      timer?.unref?.();
      t.after(() => clearInterval(timer));
      try {
        return await run.call(gw.executor, p);
      } finally {
        clearInterval(timer);
      }
    };
    return { ...gw, sweep: () => sweepProofAccounts({ policy: gw.policy, executor: gw.executor, warn: (m) => assert.fail(m) }) };
  };
  return { chain, instance, left: () => open.bufs.size + open.states.size, open };
}

test("Wherever a relay is cut off, a sweep gets everything back once it has been silent for long enough", async (t) => {
  for (const [how, send] of Object.entries(RELAYS)) {
    const whole = proofChain(t);
    assert.equal((await send(whole.instance())).status, 200);
    const steps = whole.chain.sent.length;
    assert.equal(whole.left(), 0);
    for (let cutAfter = 1; cutAfter <= steps; cutAfter++) {
      await t.test(`${how}, after transaction ${cutAfter} of ${steps}`, async (t2) => {
        t2.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
        const world = proofChain(t2);
        void send(world.instance({ cutAfter }));
        await until(() => world.chain.sent.length === cutAfter);
        assert.equal(world.left(), cutAfter === steps ? 0 : how === "in two stages" && cutAfter === steps - 1 ? 2 : 1);
        const other = world.instance();
        t2.mock.timers.setTime(Date.now() + GRACE_MS - 1_000);
        await other.sweep();
        assert.equal(world.chain.sent.length, cutAfter, "it may still be running, or its last transaction may still land");
        t2.mock.timers.setTime(Date.now() + 2_000);
        await other.sweep();
        assert.equal(world.left(), 0, "one sweep is enough");
      });
    }
  }
});

test("A relay that takes long keeps its proof accounts for as long as it runs", async (t) => {
  t.mock.timers.enable({ apis: ["Date", "setInterval"], now: 1_700_000_000_000 });
  const world = proofChain(t);
  void RELAYS["in two stages"](world.instance({ cutAfter: 6 }));
  await until(() => world.left() === 2);
  const other = world.instance();
  for (let minute = 0; minute < 20; minute++) {
    t.mock.timers.tick(60_000);
    await new Promise((r) => setImmediate(r));
    await other.sweep();
  }
  assert.equal(world.left(), 2, "twenty minutes later, swept every minute by another instance");
});

test("A relay whose settlement may still land, or that could not close its accounts, leaves them alone for that long", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  const world = proofChain(t);
  world.chain.settles = false;
  const gw = world.instance();
  const { sendAndConfirm, closeProofAccount } = gw.executor;
  gw.executor.closeProofAccount = async () => null;
  gw.executor.sendAndConfirm = async function (ixs, ...rest) {
    if (ixs.at(-1).data[0] === IX_TAG.FinishResumableSpend) throw new Error("the node went away");
    return sendAndConfirm.call(this, ixs, ...rest);
  };
  assert.notEqual((await RELAYS["in two stages"](gw)).status, 200);
  assert.equal(world.left(), 2);
  gw.executor.closeProofAccount = closeProofAccount;
  t.mock.timers.setTime(Date.now() + GRACE_MS - 1_000);
  await gw.sweep();
  assert.equal(world.left(), 2);
  t.mock.timers.setTime(Date.now() + 1_000);
  await gw.sweep();
  assert.equal(world.left(), 0);
});

test("The accounts of a relay that kept no time are closed 15 minutes after a sweep first met them", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  const world = proofChain(t);
  void RELAYS["in two stages"](world.instance({ cutAfter: 6, keepsTime: false }));
  await until(() => world.left() === 2);
  const other = world.instance();
  for (const [buf] of world.open.bufs) await other.policy.state.subtract(`proof-account|${buf}`, Number.MAX_SAFE_INTEGER);
  await other.sweep();
  t.mock.timers.setTime(Date.now() + 899_000);
  await other.sweep();
  assert.equal(world.left(), 2);
  t.mock.timers.setTime(Date.now() + 1_000);
  await other.sweep();
  assert.equal(world.left(), 0);
});

test("Proof accounts that cannot be closed cost one fee each, and then wait like any other", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  const world = proofChain(t);
  void RELAYS["in two stages"](world.instance({ cutAfter: 6 }));
  await until(() => world.left() === 2);
  t.mock.timers.setTime(Date.now() + GRACE_MS);
  world.chain.failed.has = () => true;
  const [bufs, states] = [[...world.open.bufs], [...world.open.states]];
  const other = world.instance();
  const sweepAgain = async () => {
    const before = world.chain.sent.length;
    await other.sweep();
    bufs.forEach(([k, v]) => world.open.bufs.set(k, v));
    states.forEach(([k, v]) => world.open.states.set(k, v));
    return world.chain.sent.length - before;
  };
  assert.deepEqual([await sweepAgain(), await sweepAgain(), await sweepAgain()], [2, 0, 0]);
  t.mock.timers.setTime(Date.now() + 900_000);
  assert.equal(await sweepAgain(), 2);
});

/** How to send each kind of relay, any number of times under one operationId, and the instruction that settles it. */
const SETTLING = {
  "in one stage": (gw) => {
    const ix = directExit(gw.op, { nfByte: 0x82, recipient: newKey() });
    return { tag: IX_TAG.SpendMasp, uploads: 4, send: ({ handler }, operationId) => relayVault(handler, "exit", ix, { proofBase64: BIG_PROOF, operationId }) };
  },
  "in two stages": (gw) => {
    const body = resumableSpend(gw.op);
    return { tag: IX_TAG.FinishResumableSpend, uploads: 6, send: ({ handler }, operationId) => handler(post("/v1/relay/vault", { ...body, operationId })) };
  },
  "of a Card": (gw) => {
    const tap = usdcCard(gw.op).tap();
    return { tag: IX_TAG.CardPay, uploads: 0, send: ({ handler }, operationId) => relayCard(handler, tap, { operationId }) };
  },
};

/**
 * Two instances of one gateway. The first hears nothing more once `cut` says so: from its second upload on,
 * when it hands its settlement to a node that never gets it ("lost"), or right after Solana got it ("sent").
 */
function cutOffRelay(t, how, cut, { policy = {}, ...gateway } = {}) {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  const hung = [];
  let over = false;
  t.after(() => { over = true; hung.forEach((stop) => stop(new Error("cut off"))); });
  const chain = mockChain();
  const shared = { operations: new InMemoryOperationStore({ ttlMs: 24 * 3_600_000 }), policy: { stateStore: new InMemoryCounterStore(), ...policy } };
  const other = liveGateway({ chain, ...shared, ...gateway });
  const relay = SETTLING[how](other);
  const cutOff = Promise.withResolvers();
  let off = false;
  const silence = () => { off = true; cutOff.resolve(); return over ? Promise.reject(new Error("cut off")) : new Promise((_, reject) => hung.push(reject)); };
  const fetch = async (url, init) => {
    const { method, params } = JSON.parse(String(init.body));
    if (off) return silence();
    if (method !== "sendTransaction") return chain.fetch(url, init);
    const settles = inspectSerializedTransaction(Buffer.from(params[0], "base64")).instructions.some((ix) => ix.programId === PID && ix.data[0] === relay.tag);
    if (settles ? cut === "lost" : cut === "uploading" && chain.sent.length > 0) return silence();
    const res = await chain.fetch(url, init);
    return settles && cut === "sent" ? silence() : res;
  };
  const first = liveGateway({ chain: { ...chain, fetch }, ...shared, ...gateway });
  let looks = 0;
  const { checkSignatureStatus } = other.executor;
  other.executor.checkSignatureStatus = (...args) => (looks++, checkSignatureStatus.apply(other.executor, args));
  return {
    chain, relay, operations: shared.operations, looks: () => looks,
    spent: async () => (await other.policy.getDailySponsoredLamports("relay")) + (await other.policy.getDailySponsoredLamports("card")),
    ledgerRent: () => other.policy.getDailySponsoredLamports("ledger"),
    async start() { void relay.send(first, "op_cut"); await cutOff.promise; },
    look: async () => (await other.handler(new Request("https://gw.test/v1/operations/op_cut"))).json(),
    later: (ms) => t.mock.timers.setTime(Date.now() + ms),
    again: async () => { const res = await relay.send(other, "op_cut"); return { http: res.status, ...(await res.json()) }; },
  };
}

test("A relay cut off right after it sent its settlement is reported by what Solana made of that settlement", async (t) => {
  for (const how of Object.keys(SETTLING)) {
    await t.test(`${how}, which landed`, async (t2) => {
      const { chain, relay, start, look, later, again, spent } = cutOffRelay(t2, how, "sent");
      await start();
      assert.equal((await look()).status, "confirmed", "stored before it was sent, so what Solana confirmed is known at once, also of a relay that may still run");
      later(GRACE_MS + 1_000);
      const seen = await look();
      assert.deepEqual([seen.status, seen.finalSignature, seen.signatures.length], ["confirmed", chain.sent.at(-1).tx.signature, relay.uploads + 1]);
      assert.equal(await spent(), BASE_FEE * BigInt(relay.uploads + 1));
      assert.deepEqual([(await again()).status, chain.sent.length], ["confirmed", relay.uploads + 1], "sent again, it is answered and not paid for twice");
    });
    await t.test(`${how}, which failed because other payments came first`, async (t2) => {
      const { chain, start, look, later, again } = cutOffRelay(t2, how, "sent");
      await start();
      chain.failed.add(chain.sent.at(-1).tx.signature);
      assert.equal((await look()).status, "submitted", "a relay that may still run can send its settlement again, so nobody else decides that it failed");
      later(GRACE_MS + 1_000);
      const seen = await look();
      assert.deepEqual([seen.status, /was included on Solana and failed/.test(seen.error)], ["failed", true], JSON.stringify(seen));
      chain.failed.clear();
      assert.equal((await again()).http, 200, "nobody waits for that");
    });
  }
});

test("A settlement that was stored and never reached Solana ends once it no longer can, and is then sent again", async (t) => {
  for (const how of Object.keys(SETTLING)) {
    await t.test(how, async (t2) => {
      const { chain, relay, start, look, later, again } = cutOffRelay(t2, how, "lost");
      await start();
      later(GRACE_MS + 1_000);
      const { sent } = chain;
      chain.pending = { has: () => sent.length === relay.uploads, add() {} };
      assert.equal((await look()).status, "submitted", "it may still be on its way");
      chain.slot += 5_000;
      chain.height += 150;
      later(3_600_000);
      assert.equal((await look()).status, "submitted", "neither slots nor time end it: this block can still hold it");
      chain.height += 1;
      const seen = await look();
      assert.deepEqual([seen.status, /did not reach Solana and is no longer valid/.test(seen.error)], ["failed", true], JSON.stringify(seen));
      later(60_000);
      assert.equal((await again()).status, "confirmed");
    });
  }
});

test("A relay cut off before it sent its settlement says that nothing was settled, without asking Solana, and gives back the pages it held", async (t) => {
  for (const how of ["in one stage", "in two stages"]) {
    await t.test(how, async (t2) => {
      const { chain, start, look, looks, later, again, spent, ledgerRent } = cutOffRelay(t2, how, "uploading", { sync: usedLedger({ nfCount: 256 }) });
      await start();
      assert.equal((await look()).status, "in_progress");
      assert.ok(await ledgerRent() > 0n, "this relay would have opened a page");
      later(GRACE_MS + 1_000);
      const seen = await look();
      assert.deepEqual([seen.status, /before it sent this payment, so nothing was settled and your funds are safe/.test(seen.error)], ["failed", true], JSON.stringify(seen));
      assert.deepEqual([looks(), await ledgerRent()], [0, 0n]);
      assert.ok(await spent() >= BASE_FEE * BigInt(chain.sent.length), "what was uploaded had its price");
      assert.equal((await again()).status, "confirmed");
    });
  }
});

test("A settlement whose signature cannot be stored is not sent, which costs its client nothing but the wait", async (t) => {
  for (const [how, away] of Object.keys(SETTLING).flatMap((h) => [[h, "refuses"], [h, "is away"]])) {
    await t.test(`${how}, when the store ${away}`, async () => {
      const operations = new InMemoryOperationStore();
      const { set } = operations;
      let failing = true;
      operations.set = (record) => {
        if (!failing || record.finalSignature === undefined) return set.call(operations, record);
        if (away === "refuses") return false;
        throw new Error("the store is away");
      };
      const gw = liveGateway({ operations });
      const { tag, send } = SETTLING[how](gw);
      const settled = () => gw.chain.sent.filter(({ tx }) => tx.instructions.some((ix) => ix.programId === PID && ix.data[0] === tag)).length;
      const res = await send(gw, "op_store");
      const body = await res.json();
      assert.deepEqual([res.status, body.error, settled()], [503, "GATEWAY_BUSY", 0], JSON.stringify(body));
      assert.match(body.message, /Nothing was settled and your funds are safe/);
      failing = false;
      assert.equal((await send(gw, "op_store")).status, 200, "it can be sent again at once");
      assert.equal(settled(), 1);
    });
  }
});

test("A settlement that Solana does not know is over only when a later block than its last is final, and the node that is asked has seen it", async () => {
  const landed = { slot: 1_310, err: null, confirmationStatus: "confirmed" };
  const look = async ({ height, seen = [null, null], slots = [1_300, 1_300] }) => {
    let looks = 0;
    const executor = new SolanaRpcRelayExecutor({
      rpcUrl: "https://rpc.test",
      fetch: rpcFetch({
        getSignatureStatuses: () => { const i = looks++; return { context: { slot: slots[i] }, value: [seen[i]] }; },
        getEpochInfo: ([{ commitment }]) => { assert.equal(commitment, "finalized"); return { epoch: 3, absoluteSlot: 1_300, blockHeight: height }; },
      }),
    });
    return executor.checkSignatureStatus("sig", 950);
  };
  assert.deepEqual(await look({ height: 950 }), { status: "not_found", expired: false }, "its last block may be the next one");
  assert.deepEqual(await look({ height: 951 }), { status: "not_found", expired: true });
  assert.deepEqual(await look({ height: 951, slots: [1_300, 1_299] }), { status: "not_found", expired: false }, "a node that is behind cannot tell");
  assert.deepEqual(await look({ height: 951, slots: [1_300, undefined] }), { status: "not_found", expired: false });
  assert.deepEqual(await look({ height: 951, seen: [null, landed] }), { status: "confirmed", slot: 1_310 }, "it landed between the two looks");
});

test("A payment is not sent a second time while the first can still land, however many slots had no block", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  const chain = mockChain();
  chain.holdBack = () => true;
  const gw = liveGateway({ chain, confirmTimeoutMs: 0 });
  const tap = usdcCard(gw.op).tap();
  const send = async () => (await (await relayCard(gw.handler, tap, { operationId: "op_slow" })).json()).status;
  const look = async () => (await (await gw.handler(new Request("https://gw.test/v1/operations/op_slow"))).json()).status;
  assert.equal(await send(), "submitted");
  chain.slot += 100_000;
  chain.height += 150;
  t.mock.timers.setTime(Date.now() + 3 * 3_600_000 / 4);
  assert.deepEqual([await look(), await send(), chain.sent.length], ["submitted", "submitted", 1]);
  const anonymous = await relayCard(gw.handler, tap);
  assert.deepEqual([anonymous.status, (await anonymous.json()).error, chain.sent.length], [409, "RELAY_IN_FLIGHT", 1], "nor under another id");
  chain.pending.clear();
  assert.deepEqual([await look(), await send(), chain.sent.length], ["confirmed", "confirmed", 1]);
});

test("What a relay did between two reads of a lookup is not taken for an interruption", async () => {
  const shared = { chain: mockChain(), operations: new InMemoryOperationStore(), policy: { stateStore: new InMemoryCounterStore() } };
  const [first, other] = [liveGateway(shared), liveGateway(shared)];
  const { operations } = shared;
  const [atWork, goOn, read, answer] = Array.from({ length: 4 }, () => Promise.withResolvers());
  const { relayCard: run } = first.executor;
  first.executor.relayCard = async (p) => { atWork.resolve(); await goOn.promise; return run.call(first.executor, p); };
  const sent = relayCard(first.handler, usdcCard(first.op).tap(), { operationId: "op_stale" });
  await atWork.promise;
  // The other instance reads the record while the relay runs, and hears the answer when the relay is done.
  const { get, set } = operations;
  operations.get = async (id) => { const record = get.call(operations, id); if (id === "op_stale") { operations.get = get; read.resolve(); await answer.promise; } return record; };
  const looked = other.handler(new Request("https://gw.test/v1/operations/op_stale"));
  await read.promise;
  goOn.resolve();
  assert.equal((await (await sent).json()).status, "confirmed");
  operations.set = (record) => { if (record.status === "failed") throw new Error("the store is away"); return set.call(operations, record); };
  answer.resolve();
  assert.equal((await (await looked).json()).status, "confirmed");
});

test("Nobody is told how a relay ended, and nothing is sent again, before that is on record", async (t) => {
  const { chain, operations, start, look, later, again } = cutOffRelay(t, "in one stage", "uploading");
  await start();
  later(GRACE_MS + 1_000);
  const { set } = operations;
  const away = { "does not answer": () => { throw new Error("the store is away"); }, "refuses": () => false };
  for (const [how, fail] of Object.entries(away)) {
    operations.set = (record) => (record.status === "failed" ? fail() : set.call(operations, record));
    const sent = chain.sent.length;
    assert.equal((await look()).status, "in_progress", `the store ${how}`);
    const repeated = await again();
    assert.deepEqual([repeated.http, repeated.status, chain.sent.length], [202, "in_progress", sent], `the store ${how}`);
  }
  operations.set = set;
  assert.equal((await look()).status, "failed");
  assert.equal((await again()).status, "confirmed");
});

test("Wherever a relay is cut off, nothing it held is lost once it has been looked up", async (t) => {
  /** A relay that opens a page, on an instance that hears nothing more from its stores from call `cutAt` on. `answered` tells whether that call was still carried out. */
  const run = async (t2, cutAt, answered) => {
    t2.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
    const [chain, counters, records] = [mockChain(), new InMemoryCounterStore(), new InMemoryOperationStore({ ttlMs: 24 * 3_600_000 })];
    const holds = new Set();
    let calls = 0;
    const cut = Promise.withResolvers();
    const silent = (store, methods) => Object.fromEntries(methods.map((m) => [m, async (...args) => {
      const call = ++calls;
      if (m === "apply") for (const { key } of args[0]) if (key.startsWith("hold|")) holds.add(key);
      const result = call < cutAt || (call === cutAt && answered) ? store[m](...args) : undefined;
      if (call < cutAt) return result;
      cut.resolve("cut off");
      return new Promise(() => {});
    }]));
    const shared = { chain, sync: usedLedger({ nfCount: 256 }) };
    const first = liveGateway({ ...shared, operations: silent(records, ["get", "set"]), policy: { stateStore: silent(counters, ["apply", "add", "subtract", "get", "getAll", "set"]) } });
    const other = liveGateway({ ...shared, operations: records, policy: { stateStore: counters } });
    const ix = directExit(first.op, { nfByte: 0x83, recipient: newKey(), extra: { liveNfCount: 256 } });
    const send = async (gw) => { const res = await relayVault(gw.handler, "exit", ix, { proofBase64: BIG_PROOF, operationId: "op_any" }); return (await res.json()).status; };
    const ended = await Promise.race([send(first), cut.promise]);
    if (ended === "confirmed") return { ended, calls, ledger: await other.policy.getDailySponsoredLamports("ledger") };
    t2.mock.timers.setTime(Date.now() + GRACE_MS + 1_000);
    const seen = (await (await other.handler(new Request("https://gw.test/v1/operations/op_any"))).json()).status;
    const repeated = await send(other);
    return { seen, repeated, ledger: await other.policy.getDailySponsoredLamports("ledger"), open: [...holds].filter((key) => counters.get(key) !== 0) };
  };
  let whole;
  await t.test("not at all", async (t2) => { whole = await run(t2, Infinity, true); assert.equal(whole.ended, "confirmed"); });
  assert.ok(whole.ledger > 0n);
  for (let cutAt = 1; cutAt <= whole.calls; cutAt++) {
    for (const answered of [true, false]) {
      await t.test(`at call ${cutAt} of ${whole.calls}, which was ${answered ? "" : "not "}carried out`, async (t2) => {
        const { seen, repeated, ledger, open } = await run(t2, cutAt, answered);
        assert.deepEqual([repeated, ledger, open], ["confirmed", whole.ledger, []], `after a lookup that answered ${seen}`);
      });
    }
  }
});

test("A relay whose end cannot be stored keeps its hold until a lookup finds out what became of it", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  for (const lands of [true, false]) {
    const chain = mockChain();
    const { fetch } = chain;
    let refuses = !lands;
    chain.fetch = async (url, init) => {
      const { id, method } = JSON.parse(String(init.body));
      if (method !== "sendTransaction" || !refuses) return fetch(url, init);
      return Response.json({ jsonrpc: "2.0", id, error: { code: -32002, message: "Transaction simulation failed", data: { err: { InstructionError: [0, { Custom: 17 }] } } } });
    };
    const operations = new InMemoryOperationStore({ ttlMs: 24 * 3_600_000 });
    const gw = liveGateway({ chain, operations });
    const { set } = operations;
    let held;
    operations.set = (record) => {
      if (record.status !== "confirmed" && record.status !== "failed" || record.operationId !== "op_end") return set.call(operations, record);
      held = gw.policy.state.get(`hold|${record.budget.id}`);
      throw new Error("the store is away");
    };
    const tap = usdcCard(gw.op).tap();
    const send = async () => { const body = await (await relayCard(gw.handler, tap, { operationId: "op_end" })).json(); return body.status ?? body.error; };
    const look = async () => (await (await gw.handler(new Request("https://gw.test/v1/operations/op_end"))).json()).status;
    assert.equal(await send(), lands ? "confirmed" : "SETTLEMENT_REJECTED");
    assert.notEqual(held, 0, "nothing is given back before the end is on record");
    const { id } = operations.get("op_end").budget;
    assert.notEqual(gw.policy.state.get(`hold|${id}`), 0);
    operations.set = set;
    refuses = false;
    if (!lands) {
      const { finalSignature } = operations.get("op_end");
      chain.pending.add(finalSignature);
      assert.equal(await look(), "submitted", "the record says that it was signed, and it could be on its way");
      chain.height += 151;
    }
    assert.equal(await look(), lands ? "confirmed" : "failed");
    assert.equal(gw.policy.state.get(`hold|${id}`), 0);
    assert.equal(await gw.policy.getDailySponsoredLamports("card"), BASE_FEE);
    chain.pending.clear();
    t.mock.timers.setTime(Date.now() + 60_000);
    assert.equal(await send(), "confirmed");
    assert.equal(chain.sent.length, 1);
  }
});

test("A relay cut off after it gave up waiting is found confirmed at once, not when its locks run out", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  const chain = mockChain();
  chain.holdBack = () => true;
  const shared = { chain, operations: new InMemoryOperationStore(), policy: { stateStore: new InMemoryCounterStore() } };
  const [first, other] = [liveGateway({ ...shared, confirmTimeoutMs: 0 }), liveGateway(shared)];
  const { operations } = shared;
  const { set } = operations;
  const atEnd = Promise.withResolvers();
  operations.set = (record) => {
    if (record.operationId !== "op_wait" || record.status !== "submitted" || record.pending?.running) return set.call(operations, record);
    atEnd.resolve();
    return new Promise(() => {});
  };
  const tap = usdcCard(first.op).tap();
  void relayCard(first.handler, tap, { operationId: "op_wait" });
  await atEnd.promise;
  operations.set = set;
  chain.pending.clear();
  assert.equal((await (await other.handler(new Request("https://gw.test/v1/operations/op_wait"))).json()).status, "confirmed");
  assert.deepEqual([operations.get("op_wait").budget.state, await other.policy.claimedBalanceLamports()], ["settled", 0n]);
  t.mock.timers.setTime(Date.now() + GRACE_MS);
  assert.equal((await (await relayCard(other.handler, tap, { operationId: "op_wait" })).json()).status, "confirmed");
  assert.equal(chain.sent.length, 1);
});
