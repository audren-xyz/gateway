// What the operator can lose in a day has a limit. These tests change the order, the timing and the
// failures of everything that counts against it, and check that the count stays what was really spent.
import assert from "node:assert/strict";
import { test } from "node:test";
import {
  claimKey,
  GatewayPolicyEngine,
  GmaSyncEngine,
  InMemoryCounterStore,
  InMemoryOperationStore,
  ledgerPageRef,
  maintainLedger,
  OnChainFailureError,
  releaseKey,
  SolanaRpcRelayExecutor,
  SYSTEM_PROGRAM_ID,
} from "../dist/index.js";
import { ixSpendMasp, SUITE_1IN_UNION, WSOL_MINT } from "@audren-xyz/sdk";
import { ledgerSync, post, rentInspector, rpcFetch, usedLedger } from "./fixtures.mjs";
import {
  assetOf, BASE_FEE, CHANGE_BACKUP, DIGEST, directExit, holdLamports, liveGateway, mockChain, newKey, nf, PID, relayVault, remoteStore, routedGateway, until, USDC, usdcAta,
} from "./relay-harness.mjs";

const rentOf = (space) => BigInt(space + 128) * 2575n;
const PAGE_RENT = rentOf(8_256);
const SHARD_RENT = rentOf(1_056);
const LANDED = { status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 4 };
const reverted = () => new OnChainFailureError("s1");
const spentOn = async (policy) => ({ relay: await policy.getDailySponsoredLamports("relay"), ledger: await policy.getDailySponsoredLamports("ledger") });
const transfer = (op, nfByte, { liveNfCount = 0 } = {}) =>
  ixSpendMasp({
    programId: PID, payer: op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, liveNextSeq: 8, liveNfCount, nf1: nf(nfByte),
    imtWit1: new Uint8Array(104), pubAmount: 0n, relayerFee: 0n, cmChg: DIGEST, sb55: CHANGE_BACKUP, memoPage1: 0, ...assetOf(false),
    proofBuf: { address: WSOL_MINT, autoClose: true }, proofInline: new Uint8Array(0),
  });
const quote = async (gw, body) => {
  const res = await gw.handler(post("/v1/quote", { mint: SYSTEM_PROGRAM_ID, ...body }));
  return { ...(await res.json()), http: res.status };
};

test("A store applies all steps of a change or none, in order, and each counter's life starts when it leaves zero", () => {
  let now = 1_000;
  const store = new InMemoryCounterStore({ maxKeys: 3, now: () => now });
  const add = (key, amount, limit = 10, ttlMs = 100) => ({ op: "add", key, amount, limit, ttlMs });
  assert.equal(store.apply([add("a", 4), add("a", 6), { op: "expect", key: "a", value: 10 }]), true);
  assert.equal(store.apply([add("b", 1), add("a", 1)]), false, "the second step goes over its limit");
  assert.deepEqual([store.get("a"), store.get("b"), store.size], [10, 0, 1], "so the first one did not happen either");
  assert.equal(store.apply([{ op: "subtract", key: "a", amount: 10 }, add("b", 1), { op: "expect", key: "a", value: 1 }]), false);
  assert.deepEqual([store.get("a"), store.get("b")], [10, 0]);
  now += 60;
  assert.equal(store.apply([{ op: "subtract", key: "a", amount: 3 }]), true);
  now += 60;
  assert.equal(store.get("a"), 0, "a change does not extend a counter's life");
  store.add("c", 1, 1, 100);
  now += 60;
  assert.equal(store.apply([{ op: "subtract", key: "c", amount: 1 }, add("c", 1)]), true);
  now += 60;
  assert.equal(store.get("c"), 1, "unless it started again from zero");
  // Three keys fit. A change that needs one more than that changes nothing.
  assert.equal(store.apply([{ op: "subtract", key: "c", amount: 1 }, add("w", 1), add("x", 1), add("y", 1), add("z", 1)]), false);
  assert.equal(store.get("c"), 1);
  assert.equal(store.apply([{ op: "subtract", key: "c", amount: 1 }, add("x", 1), add("y", 1), add("z", 1)]), true);
  assert.equal(store.size, 3);
});

test("A page that a relay turns out to need is opened within the budget or not at all", async () => {
  for (const [allowance, status, counted] of [[PAGE_RENT, 200, PAGE_RENT], [PAGE_RENT - 1n, 429, 0n], [0n, 429, 0n]]) {
    const gw = routedGateway({
      policy: { dailyBudgets: { ledger: allowance } },
      sync: usedLedger({ nfCount: 255 }),
      executor: {
        // Another spend fills the nullifier page while this one uploads its proof.
        async relayVault(p) {
          ["s1", "s2"].forEach((s) => p.onBroadcast(s, false));
          await p.onSettlementBuilt(256);
          return LANDED;
        },
      },
    });
    const res = await relayVault(gw.handler, "spend", transfer(gw.op, 0x39, { liveNfCount: 255 }));
    assert.equal(res.status, status, JSON.stringify(await res.clone().json()));
    if (status === 429) assert.equal((await res.json()).error, "DAILY_BUDGET_REACHED");
    assert.equal((await spentOn(gw.policy)).ledger, counted);
  }
});

test("A ledger page several relays need is counted once, in whatever order they end", async () => {
  const permutations = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
  for (const order of permutations) {
    for (let landed = 0; landed < 8; landed++) {
      const gates = [];
      const gw = routedGateway({
        sync: usedLedger({ pages: { activeMemoPageExists: false, activeMemoCount: 0 } }),
        executor: { relayVault() { const g = Promise.withResolvers(); gates.push(g); return g.promise; } },
      });
      const running = [];
      for (let i = 0; i < 3; i++) {
        running.push(relayVault(gw.handler, "spend", transfer(gw.op, 0x36 + i)));
        await until(() => gates.length > i);
      }
      assert.equal((await spentOn(gw.policy)).ledger, PAGE_RENT);
      for (const i of order) {
        if (landed & (1 << i)) gates[i].resolve(LANDED);
        else gates[i].reject(reverted());
        await running[i];
      }
      assert.equal((await spentOn(gw.policy)).ledger, landed ? PAGE_RENT : 0n, `order ${order}, landed ${landed.toString(2)}`);
    }
  }
});

test("Every answer the store can lose leaves the budget as if none was lost", async () => {
  const outcomes = { confirmed: { relay: 2n * BASE_FEE, ledger: SHARD_RENT }, failed: { relay: 4n * BASE_FEE, ledger: 0n }, not_broadcast: { relay: 0n, ledger: 0n } };
  for (const [outcome, expected] of Object.entries(outcomes)) {
    for (let lost = 0; lost < 12; lost++) {
      let call = 0;
      const stateStore = remoteStore(new InMemoryCounterStore(), { after: async () => { if (call++ === lost) throw new Error("the answer was lost"); } });
      const policy = new GatewayPolicyEngine({ programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector(), stateStore });
      const other = 6_000n;
      const terms = { part: "relay", txFee: BASE_FEE, maxTxs: 4, rent: 0n, repaid: 0n, ledgerOpens: [{ address: newKey(), lamports: SHARD_RENT }], ledgerCredit: 0n };
      let held = null;
      try { held = await policy.hold("relay-1", terms); } catch { /* refused: nothing may stay held */ }
      if (held) await policy.settleHold(held, outcome, 2);
      call = Infinity;
      await holdLamports(policy, other);
      const { relay, ledger } = await spentOn(policy);
      assert.deepEqual({ relay: relay - other, ledger }, held ? expected : { relay: 0n, ledger: 0n }, `${outcome}, answer ${lost} lost`);
      if (held) {
        await policy.settleHold(held, "not_broadcast");
        assert.deepEqual(await spentOn(policy), { relay: relay, ledger }, "a hold ends once");
      }
    }
  }
});

test("Upkeep whose refund got no answer does not refund twice", async () => {
  const backing = new InMemoryCounterStore();
  let lose = false;
  const stateStore = remoteStore(backing, { after: async (m) => { if (lose && m === "apply") { lose = false; throw new Error("the answer was lost"); } } });
  const policy = new GatewayPolicyEngine({ programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector(), stateStore });
  await holdLamports(policy, BASE_FEE, "ledger");
  await maintainLedger({
    sync: ledgerSync({ pagesToOpen: [] }), policy, warn: () => {},
    executor: {
      isOperatorSigned: true, async getOperatorBalanceLamports() { return 5_000_000_000n; }, async getSlot() { return 1_000n; },
      async openLedgerPage() { return "sig"; },
      async pinCheckpoint() { lose = true; return null; }, // too early after all: nothing is sent
    },
  });
  assert.equal(lose, false);
  assert.equal(await policy.getDailySponsoredLamports("ledger"), BASE_FEE);
});

test("Everything about a relay is counted on the day it was held, also when midnight passes while it is held or runs", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.UTC(2031, 4, 9, 23, 59, 59) });
  const backing = new InMemoryCounterStore();
  let midnight = true;
  // Midnight passes between the first and the second thing the gateway asks its store.
  const stateStore = remoteStore(backing, { after: async () => { if (midnight) { midnight = false; t.mock.timers.setTime(Date.UTC(2031, 4, 10, 0, 0, 1)); } } });
  const policy = new GatewayPolicyEngine({ programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector(), stateStore });
  const terms = { part: "relay", txFee: BASE_FEE, maxTxs: 2, rent: 0n, repaid: 0n, ledgerOpens: [{ address: newKey(), lamports: PAGE_RENT }], ledgerCredit: 1_000n };
  const yesterday = Date.UTC(2031, 4, 9);
  const totals = async () => [
    await policy.getDailySponsoredLamports("relay", yesterday), await policy.getDailySponsoredLamports("ledger", yesterday),
    await policy.getDailySponsoredLamports("relay"), await policy.getDailySponsoredLamports("ledger"),
  ];
  const held = await policy.hold("late", terms);
  assert.deepEqual(await totals(), [2n * BASE_FEE, PAGE_RENT, 0n, 0n]);
  await policy.settleHold(held, "not_broadcast");
  assert.deepEqual(await totals(), [0n, 0n, 0n, 0n]);
  t.mock.timers.setTime(yesterday + 86_399_000);
  const landing = await policy.hold("later", terms);
  t.mock.timers.setTime(yesterday + 86_401_000);
  await policy.settleHold(landing, "confirmed", 2);
  assert.deepEqual(await totals(), [2n * BASE_FEE, PAGE_RENT - 1_000n, 0n, 0n]);
});

test("A relay whose bookkeeping failed is settled by the next look at its operation", async () => {
  const backing = new InMemoryCounterStore();
  let down = false;
  const stateStore = remoteStore(backing, { before: async (m) => { if (down && m === "apply") throw new Error("state store unreachable"); } });
  let status = "submitted";
  const gw = routedGateway({
    policy: { stateStore },
    executor: {
      async relayVault() { return { ...LANDED, status, slot: undefined }; },
      async checkSignatureStatus() { return { status: "confirmed", slot: 9 }; },
    },
  });
  const look = async (id) => (await gw.handler(new Request(`https://gw.test/v1/operations/${id}`))).json();
  const relay = (id, nfByte) => relayVault(gw.handler, "exit", directExit(gw.op, { nfByte, recipient: newKey() }), { operationId: id });

  assert.equal((await relay("op_sub", 0x41)).status, 200);
  const held = (await spentOn(gw.policy)).relay;
  down = true;
  assert.equal((await look("op_sub")).status, "confirmed", "the answer is Solana's, whatever the store does");
  assert.equal((await spentOn(gw.policy)).relay, held);
  down = false;
  await Promise.all([look("op_sub"), look("op_sub"), look("op_sub")]);
  assert.equal((await spentOn(gw.policy)).relay, BASE_FEE, "one transaction was sent");

  // The same for a relay that confirmed at once while the store was away.
  status = "confirmed";
  gw.executor.relayVault = async () => { down = true; return { ...LANDED, status }; };
  assert.equal((await relay("op_now", 0x42)).status, 200);
  down = false;
  assert.ok((await spentOn(gw.policy)).relay > 2n * BASE_FEE);
  assert.equal((await look("op_now")).status, "confirmed");
  assert.equal((await spentOn(gw.policy)).relay, 2n * BASE_FEE);

  // And for one that Solana refused before anything was sent, which cost nothing.
  gw.executor.relayVault = async () => { down = true; throw new Error("refused in preflight"); };
  assert.ok((await relay("op_refused", 0x43)).status >= 500);
  down = false;
  assert.ok((await spentOn(gw.policy)).relay > 2n * BASE_FEE);
  assert.equal((await look("op_refused")).status, "failed");
  assert.equal((await spentOn(gw.policy)).relay, 2n * BASE_FEE);
});

test("A flat fee pays for transactions, so the rent of accounts it creates counts against the budget", async () => {
  const flat = (extra = {}) => routedGateway({
    pricingMode: "cost-recovery",
    policy: { mintRates: { [USDC]: { flatFeeAtomic: "1" } }, ...extra },
    executor: { async findMissingAccounts(addresses) { return addresses; }, async relayVault() { return { ...LANDED, signatures: ["upload", "s"] }; } },
  });
  const owner = newKey();
  const pay = (gw, nfByte) => relayVault(gw.handler, "exit", directExit(gw.op, { nfByte, token: true, recipient: usdcAta(owner), fee: 1n }), {
    ensureAtas: [{ owner, mint: USDC }],
  });
  const gw = flat();
  const res = await pay(gw, 0x71);
  assert.equal(res.status, 200, JSON.stringify(await res.clone().json()));
  assert.equal((await spentOn(gw.policy)).relay, rentOf(165));
  const capped = flat({ dailyBudgets: { relay: rentOf(165) } });
  const refused = await pay(capped, 0x72);
  assert.deepEqual([refused.status, (await refused.json()).error], [429, "DAILY_BUDGET_REACHED"]);
  // A flat fee of zero would be quoted and then refused as no fee at all.
  const zero = flat({ mintRates: { [USDC]: { flatFeeAtomic: "0" } } });
  assert.match(zero.policy.config.configBlockers.join(), /flatFeeAtomic/);
});

test("A quote is refused once the budget that would carry its relay is used up, and charges only for accounts the relay needs", async () => {
  const spent = routedGateway({ pricingMode: "cost-recovery" });
  assert.equal((await quote(spent, { operation: "exit" })).http, 200);
  await holdLamports(spent.policy, spent.policy.config.dailyBudgets.relay);
  assert.deepEqual([(await quote(spent, { operation: "exit" })).error, (await quote(spent, { operation: "spend" })).error], ["DAILY_BUDGET_REACHED", "DAILY_BUDGET_REACHED"]);

  const charging = (sync) => routedGateway({ pricingMode: "cost-recovery", policy: { dailyBudgets: { ledger: 0n } }, sync });
  const noMemoPage = charging(usedLedger({ pages: { activeMemoPageExists: false, activeMemoCount: 0 } }));
  const rent = async (gw, body) => (await quote(gw, body)).ledgerOpenRentLamports;
  assert.equal(await rent(noMemoPage, { operation: "spend", nOut: 1, newImtShards: 0 }), PAGE_RENT.toString());
  const exitWithChange = await quote(noMemoPage, { operation: "exit", nOut: 1 });
  assert.deepEqual([exitWithChange.http, exitWithChange.error], [400, "INVALID_REQUEST"], "a relay with change is a spend, so an exit quote could not be used for it");
  for (const note of [{ kemCount: 1 }, { hasXwing: true }, { kemCount: 0, hasXwing: true }]) {
    const { http, error } = await quote(noMemoPage, { operation: "exit", ...note });
    assert.deepEqual([http, error], [400, "INVALID_REQUEST"], "nor one for a payment that carries a note");
  }

  // Shards nobody has used: none, one and all of them.
  for (const [unused, expected] of [[0, 0n], [1, SHARD_RENT], [256, 2n * SHARD_RENT]]) {
    const sync = usedLedger();
    const real = sync.getImt();
    const imt = Object.create(real, { shards: { value: real.shards.map((_, i) => ({ nextIdx: () => (i < unused ? 1 : 2), root: () => new Uint8Array(32) })) } });
    assert.equal(await rent(charging({ ...sync, getImt: () => imt }), { operation: "exit", suiteId: 3 }), expected.toString(), `${unused} unused shards`);
  }

  // Before the ledger was ever read there is nothing to price from.
  const unread = new GmaSyncEngine({ rpcUrl: "https://rpc.test", programId: PID, fetch: async () => new Response("down", { status: 503 }) });
  const cold = await quote(charging(unread), { operation: "exit" });
  assert.deepEqual([cold.http, cold.error], [503, "RPC_UNAVAILABLE"], JSON.stringify(cold));
});

test("Releasing a claim never touches the one that replaced it", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const backing = new InMemoryCounterStore();
  let between = async () => {};
  const store = remoteStore(backing, { before: async (m) => { if (m === "apply" || m === "subtract") await between(); } });
  assert.equal(await claimKey(store, "k", "first", 1_000), "claimed");
  // The claim runs out and another relay takes the key while the release is on its way.
  between = async () => {
    between = async () => {};
    t.mock.timers.setTime(Date.now() + 1_001);
    assert.equal(await claimKey(backing, "k", "second", 60_000), "claimed");
  };
  await releaseKey(store, "k", "first");
  assert.equal(await claimKey(store, "k", "second", 60_000), "same");
});

test("A finished settlement makes the gateway read the ledger again, also when its outcome was learned later", async () => {
  let changes = 0;
  const gw = routedGateway({
    sync: { ...usedLedger(), ledgerChanged: () => void changes++ },
    executor: { async relayVault() { return { ...LANDED, status: "submitted" }; }, async checkSignatureStatus() { return { status: "confirmed", slot: 9 }; } },
  });
  await relayVault(gw.handler, "exit", directExit(gw.op, { nfByte: 0x43, recipient: newKey() }), { operationId: "op_seen" });
  assert.equal(changes, 1);
  await gw.handler(new Request("https://gw.test/v1/operations/op_seen"));
  assert.equal(changes, 2);
});

test("Whatever relays overlap, fail, land, need another page or lose an answer, the ledger budget holds the rent of what is open or still needed", async (t) => {
  t.mock.method(globalThis, "setTimeout", (fn) => setImmediate(fn)); // retries do not wait
  let seed = 11;
  // The low bits of such a generator repeat early, so only the high ones are used.
  const random = (n) => ((seed = (Math.imul(seed, 1_103_515_245) + 12_345) >>> 0) >>> 16) % n;
  const accounts = Array.from({ length: 4 }, () => ({ address: newKey(), space: 8_256 }));
  for (let round = 0; round < 250; round++) {
    let lossy = true;
    const lose = async () => { if (lossy && random(15) === 0) throw new Error("the answer was lost"); };
    const limit = BigInt(1 + random(4)) * PAGE_RENT;
    const policy = new GatewayPolicyEngine({
      programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector(),
      dailyBudgets: { ledger: limit }, stateStore: remoteStore(new InMemoryCounterStore(), { before: lose, after: lose }),
    });
    const opened = new Set();
    const running = [];
    const relay = async (id) => {
      const first = accounts.filter(() => random(3) === 0).map(({ address }) => ({ address, lamports: PAGE_RENT }));
      const hold = await policy.hold(id, { part: "relay", txFee: BASE_FEE, maxTxs: 3, rent: 0n, repaid: 0n, ledgerOpens: first, ledgerCredit: 0n }).catch(() => null);
      if (!hold) return;
      const needs = new Set(first.map((o) => o.address));
      running.push(needs);
      let lands = random(2) === 0;
      if (random(2) === 0) {
        const more = accounts[random(accounts.length)];
        // Without room, or without an answer, the relay stops before it opens the page.
        await policy.extendHold(hold, more).then(() => needs.add(more.address), () => { lands = false; });
      }
      for (let i = random(4); i > 0; i--) await new Promise((r) => setImmediate(r));
      // Opened on Solana first, reported afterwards.
      if (lands) for (const address of needs) opened.add(address);
      assert.ok(BigInt(opened.size) * PAGE_RENT <= limit, `round ${round}: more rent spent than budgeted`);
      while (await policy.settleHold(hold, lands ? "confirmed" : "failed", 2).then(() => false, () => true));
    };
    for (let wave = 0; wave < 4; wave++) {
      await Promise.all(Array.from({ length: 1 + random(4) }, (_, i) => relay(`${round}|${wave}|${i}`)));
      lossy = false;
      assert.ok((await spentOn(policy)).ledger >= BigInt(opened.size) * PAGE_RENT);
      assert.ok((await spentOn(policy)).ledger <= limit);
      lossy = true;
    }
    lossy = false;
    // A refused hold whose own undo got no answer can stay counted until midnight; nothing else may.
    assert.equal(((await spentOn(policy)).ledger) % PAGE_RENT, 0n);
  }
});

test("Rent that changes between two holds on one page is given back as it was taken", async () => {
  for (const [first, second] of [[2n * PAGE_RENT, PAGE_RENT], [PAGE_RENT, 2n * PAGE_RENT]]) {
    for (const order of [[0, 1], [1, 0]]) {
      const policy = new GatewayPolicyEngine({ programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector(), dailyBudgets: { ledger: 10n * PAGE_RENT } });
      const page = newKey();
      const hold = (id, address, lamports) => policy.hold(id, { part: "relay", txFee: BASE_FEE, maxTxs: 2, rent: 0n, repaid: 0n, ledgerOpens: [{ address, lamports }], ledgerCredit: 0n });
      await policy.settleHold(await hold("opened", newKey(), PAGE_RENT), "confirmed", 1);
      const both = [await hold("a", page, first), await hold("b", page, second)];
      assert.equal((await spentOn(policy)).ledger, PAGE_RENT + first);
      for (const i of order) await policy.settleHold(both[i], "not_broadcast");
      assert.equal((await spentOn(policy)).ledger, PAGE_RENT, "only the page that was opened is still counted");
      await policy.settleHold(await hold("c", page, second), "not_broadcast");
      assert.equal((await spentOn(policy)).ledger, PAGE_RENT);
    }
  }
});

test("A page counted for a waiting relay stays counted when the relay that counted it fails", async () => {
  const policy = new GatewayPolicyEngine({ programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector(), dailyBudgets: { ledger: PAGE_RENT } });
  const [shared, other] = [newKey(), newKey()];
  const hold = (id, address) => policy.hold(id, { part: "relay", txFee: BASE_FEE, maxTxs: 2, rent: 0n, repaid: 0n, ledgerOpens: [{ address, lamports: PAGE_RENT }], ledgerCredit: 0n });
  const [first, second] = [await hold("first", shared), await hold("second", shared)];
  assert.equal(await policy.isOpening(shared), true);
  await policy.settleHold(first, "failed");
  await assert.rejects(hold("third", other), { code: "DAILY_BUDGET_REACHED" }, "the second relay can still open its page");
  await policy.settleHold(second, "confirmed", 1);
  assert.equal((await spentOn(policy)).ledger, PAGE_RENT);
  assert.equal(await policy.isOpening(shared), false);
  await hold("fourth", shared);
  assert.equal((await spentOn(policy)).ledger, PAGE_RENT, "an open page costs nothing more");
});

test("Relays that need the same page at the same moment share the budget's last page", async () => {
  // All of them look before any of them counts the page.
  const together = (n) => {
    const seen = Promise.withResolvers();
    let looking = 0;
    return async (m, [key]) => { if (m === "get" && String(key).startsWith("opens|") && looking < n) { if (++looking === n) seen.resolve(); await seen.promise; } };
  };
  const page = { address: newKey(), space: 8_256 };
  const terms = (ledgerOpens) => ({ part: "relay", txFee: BASE_FEE, maxTxs: 2, rent: 0n, repaid: 0n, ledgerOpens, ledgerCredit: 0n });
  const engine = (after) => new GatewayPolicyEngine({
    programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector(), dailyBudgets: { ledger: PAGE_RENT },
    stateStore: remoteStore(new InMemoryCounterStore(), { after }),
  });
  const held = engine(together(2));
  await Promise.all(["a", "b"].map((id) => held.hold(id, terms([{ address: page.address, lamports: PAGE_RENT }]))));
  assert.equal((await spentOn(held)).ledger, PAGE_RENT);

  const extended = engine(together(2));
  const holds = await Promise.all(["a", "b"].map((id) => extended.hold(id, terms([]))));
  await Promise.all(holds.map((h) => extended.extendHold(h, page)));
  assert.equal((await spentOn(extended)).ledger, PAGE_RENT);
  await assert.rejects(extended.extendHold(holds[0], { address: newKey(), space: 8_256 }), (e) => e.code === "DAILY_BUDGET_REACHED");

  // Another relay counts the page between the two reads that a refusal would rest on.
  let interrupt = null;
  const late = engine(async (m, [key]) => {
    if (m !== "get" || !interrupt || !String(key).startsWith("opens|")) return;
    const step = interrupt;
    interrupt = null;
    await step();
  });
  interrupt = () => late.hold("first", terms([{ address: page.address, lamports: PAGE_RENT }]));
  const settlement = await late.checkTicketSettlement({ accounts: [page], pages: [] });
  assert.equal(settlement.ledgerOpens.length, 1);
});

test("Two looks at one payment that see different things settle its budget once, by the outcome that is kept", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  let answers = [];
  const gw = routedGateway({
    sync: usedLedger({ pages: { activeMemoPageExists: false, activeMemoCount: 0 } }),
    executor: {
      async relayVault() { return { status: "submitted", signatures: ["s"], finalSignature: "s" }; },
      async checkSignatureStatus() { return answers.shift(); },
    },
  });
  await relayVault(gw.handler, "spend", transfer(gw.op, 0x3a), { operationId: "twice" });
  assert.equal((await spentOn(gw.policy)).ledger, PAGE_RENT);
  t.mock.timers.tick(900_001);
  // The look that finds nothing stores what it found only after the other one is done.
  const set = gw.operations.set.bind(gw.operations);
  let other = null;
  gw.operations.set = async (rec) => { if (rec.status === "failed") await other; return set(rec); };
  const look = async () => (await (await gw.handler(new Request("https://gw.test/v1/operations/twice"))).json()).status;
  answers = [{ status: "not_found" }, { status: "confirmed", slot: 9 }];
  const first = look();
  other = look();
  const seen = await Promise.all([first, other]);
  assert.deepEqual(seen, ["confirmed", "confirmed"]);
  assert.deepEqual(await spentOn(gw.policy), { relay: BASE_FEE, ledger: PAGE_RENT });
});

test("A page added to a running relay is given back when it fails, whether or not the answer to adding it was lost", async () => {
  for (const when of ["before", "after"]) {
    let lose = false;
    const stateStore = remoteStore(new InMemoryCounterStore(), { [when]: async (m) => { if (lose && m === "apply") { lose = false; throw new Error("the answer was lost"); } } });
    const policy = new GatewayPolicyEngine({ programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector(), stateStore });
    const hold = await policy.hold("relay", { part: "relay", txFee: BASE_FEE, maxTxs: 2, rent: 0n, repaid: 0n, ledgerOpens: [{ address: newKey(), lamports: SHARD_RENT }], ledgerCredit: 0n });
    lose = true;
    await assert.rejects(policy.extendHold(hold, { address: newKey(), space: 8_256 }));
    assert.equal((await spentOn(policy)).ledger, SHARD_RENT + (when === "after" ? PAGE_RENT : 0n));
    await policy.settleHold(hold, "failed");
    assert.deepEqual(await spentOn(policy), { relay: 2n * BASE_FEE, ledger: 0n }, when);
  }
});

test("Upkeep opens a page again when its transaction did not land, and pays for a checkpoint that Solana refused", async () => {
  const page = ledgerPageRef(PID, 0, "leaf", 9);
  const chain = mockChain();
  const gw = liveGateway({ chain, confirmTimeoutMs: 50 });
  const upkeep = (snap) => maintainLedger({ sync: ledgerSync(snap), policy: gw.policy, executor: gw.executor, warn: () => {} });
  chain.holdBack = () => true;
  assert.deepEqual((await upkeep({ pagesToOpen: [page], nextSeq: 0 })).opened, []);
  const { ledger } = await spentOn(gw.policy);
  assert.equal(ledger, PAGE_RENT + BASE_FEE, "it may still land, so it counts in full");
  chain.holdBack = () => false;
  chain.pending.clear();
  assert.equal((await upkeep({ pagesToOpen: [page], nextSeq: 0 })).opened.length, 1);
  assert.equal((await spentOn(gw.policy)).ledger, PAGE_RENT + 2n * BASE_FEE, "the page is paid for once");

  for (const [included, cost] of [[true, BASE_FEE], [false, 0n]]) {
    const tooSoon = { InstructionError: [0, { Custom: 7_146 }] };
    const early = mockChain();
    const { fetch } = early;
    early.fetch = async (url, init) => {
      const { method, id } = JSON.parse(init.body);
      if (method === "getSignatureStatuses" && included) return Response.json({ jsonrpc: "2.0", id, result: { value: [{ slot: 5, err: tooSoon, confirmationStatus: "confirmed" }] } });
      if (method === "sendTransaction" && !included) return Response.json({ jsonrpc: "2.0", id, error: { code: -32_002, message: "Transaction simulation failed", data: { err: tooSoon } } });
      return fetch(url, init);
    };
    const pinning = liveGateway({ chain: early });
    const done = await maintainLedger({ sync: ledgerSync({ pagesToOpen: [] }), policy: pinning.policy, executor: pinning.executor, warn: () => {} });
    assert.equal(done.pinned, null);
    assert.equal((await spentOn(pinning.policy)).ledger, cost, included ? "it was included, so its fee is spent" : "nothing was sent");
  }
});

test("A quote is given exactly while the budget has room for the relay it is for", async () => {
  const landed = { async relayVault() { return LANDED; }, async findMissingAccounts() { return []; } };
  for (const pricingMode of ["cost-recovery", "subsidized"]) {
    const probe = routedGateway({ pricingMode, executor: landed });
    const fits = async (relay) => {
      const gw = routedGateway({ pricingMode, policy: { dailyBudgets: { relay } }, executor: landed });
      return (await quote(gw, { operation: "exit" })).http === 200;
    };
    const quoted = await quote(probe, { operation: "exit" });
    const terms = await probe.policy.checkRelay({
      operation: "exit", suiteId: SUITE_1IN_UNION, nOut: 0, proofBytes: 15_103, feeAmount: BigInt(quoted.totalFeeAtomic),
      ...(pricingMode === "cost-recovery" ? { quoteId: quoted.quoteId, quoteUse: "note", feeMint: quoted.feeMint, feeDest: quoted.feeAta } : {}),
    });
    const { lamports } = await probe.policy.hold(`typical-${pricingMode}`, terms);
    assert.ok(lamports > BigInt(quoted.estimatedTxCount) * BASE_FEE, "retries included");
    assert.deepEqual([await fits(lamports), await fits(lamports - 1n)], [true, false], `${pricingMode}: ${lamports}`);
  }
});

test("A quote charges for a new ledger account only while no other relay is paying for it, and its fee opens that one", async () => {
  const gw = routedGateway({
    pricingMode: "cost-recovery", policy: { dailyBudgets: { ledger: (PAGE_RENT * 6n) / 5n } }, executor: { async relayVault() { return LANDED; } },
    sync: usedLedger({ pages: { activeMemoPageExists: false, activeMemoCount: 0, leafPages: 0 } }),
  });
  const both = await quote(gw, { operation: "spend", nOut: 1, newImtShards: 0 });
  assert.equal(both.ledgerOpenRentLamports, (2n * PAGE_RENT).toString());
  const memo = ledgerPageRef(PID, 0, "memo", 0).address;
  const other = await gw.policy.hold("other", { part: "relay", txFee: BASE_FEE, maxTxs: 1, rent: 0n, repaid: 0n, ledgerOpens: [{ address: memo, lamports: PAGE_RENT }], ledgerCredit: 0n });
  const one = await quote(gw, { operation: "spend", nOut: 1, newImtShards: 0 });
  assert.equal(one.ledgerOpenRentLamports, PAGE_RENT.toString(), "the other relay counts the memo page");
  const { fee, ...terms } = { fee: BigInt(one.totalFeeAtomic), operation: "spend", suiteId: SUITE_1IN_UNION, nOut: 1, quoteId: one.quoteId, quoteUse: "note", feeMint: one.feeMint, feeDest: one.feeAta };
  const leaf = ledgerPageRef(PID, 0, "leaf", 0).address;
  const checked = await gw.policy.checkRelay({
    ...terms, feeAmount: fee, proofBytes: 9_000, ledgerOpens: { accounts: [{ address: memo, space: 8_256 }, { address: leaf, space: 8_256 }], pages: [] },
  });
  assert.deepEqual(checked.ledgerOpens.map((o) => o.address), [memo], "the fee opens the page nobody else pays for");
  await gw.policy.settleHold(other, "failed");
});

test("A lagging answer about an operation never replaces what a newer attempt recorded", async () => {
  const operations = new InMemoryOperationStore();
  const gates = [];
  const gw = routedGateway({
    operations,
    executor: {
      async relayVault() { return { ...LANDED, status: "submitted", slot: undefined }; },
      checkSignatureStatus() { const g = Promise.withResolvers(); gates.push(g); return g.promise; },
    },
  });
  const look = async (id) => (await gw.handler(new Request(`https://gw.test/v1/operations/${id}`))).json();
  const exit = directExit(gw.op, { nfByte: 0x51, recipient: newKey() });
  const send = () => relayVault(gw.handler, "exit", exit, { operationId: "op_again" });
  assert.equal((await send()).status, 200);
  const [slow, quick] = [look("op_again"), look("op_again")];
  await until(() => gates.length === 2);
  gates[1].resolve({ status: "failed", slot: 5 });
  assert.equal((await quick).status, "failed");
  gw.executor.relayVault = async () => ({ ...LANDED, signatures: ["s2"], finalSignature: "s2" });
  assert.equal((await (await send()).json()).status, "confirmed", "a failed operation may be sent again");
  gates[0].resolve({ status: "failed", slot: 5 });
  assert.equal((await slow).status, "confirmed", "the slow look reports the newer attempt");
  assert.equal((await look("op_again")).finalSignature, "s2");
});

test("An operation whose outcome could not be recorded is not sent again while it may land", async () => {
  const operations = new InMemoryOperationStore();
  const { set } = operations;
  let relays = 0;
  let failing = false;
  operations.set = (record) => { if (failing && record.status !== "in_progress") throw new Error("the store is away"); return set.call(operations, record); };
  const gw = routedGateway({ operations, executor: { async relayVault() { relays++; return { ...LANDED, status: "submitted", slot: undefined }; } } });
  const exit = directExit(gw.op, { nfByte: 0x52, recipient: newKey() });
  const send = async (ix = exit) => { const res = await relayVault(gw.handler, "exit", ix, { operationId: "op_lost" }); return [res.status, (await res.json()).status]; };
  failing = true;
  assert.deepEqual(await send(), [200, "submitted"]);
  failing = false;
  assert.deepEqual(await send(), [202, "in_progress"]);
  assert.equal((await send(directExit(gw.op, { nfByte: 0x53, recipient: newKey() })))[0], 409, "another request under the same id is a conflict");
  assert.equal(relays, 1);
});

test("An operation claim survives a lost answer and ends only with the request that took it", async () => {
  let lost = 0;
  const backing = new InMemoryCounterStore();
  let lose = false;
  const store = remoteStore(backing, { after: async (m, [steps]) => { if (lose && m === "apply" && steps.some((s) => s.op === "add" && s.key === "operation|op_x")) { lose = false; lost++; throw Object.assign(new Error("lost"), { retryable: true }); } } });
  // As the Cloudflare store does, a change is sent again when its answer is lost.
  const { apply } = store;
  store.apply = (steps) => apply(steps).catch((err) => { if (err.retryable) return apply(steps); throw err; });
  let relays = 0;
  const gw = routedGateway({ policy: { stateStore: store }, executor: { async relayVault() { relays++; return LANDED; } } });
  const exit = directExit(gw.op, { nfByte: 0x54, recipient: newKey() });
  lose = true;
  const res = await relayVault(gw.handler, "exit", exit, { operationId: "op_x" });
  assert.deepEqual([res.status, (await res.json()).status, relays, lost], [200, "confirmed", 1, 1], "its own claim does not make a request wait for itself");
  assert.deepEqual([backing.get("operation|op_x"), backing.get("operation|op_x|request")], [0, 0]);
});

test("Rent that another relay locks while the balance is read is never taken for spare balance", async () => {
  const policy = new GatewayPolicyEngine({ programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector() });
  const [floor, each] = [5_000_000n, 30_000_000n];
  let wallet = 2n * each + floor - 1n; // one lamport short of what two relays need
  const first = await policy.claimWorkingBalance(each, async () => wallet);
  await assert.rejects(
    policy.claimWorkingBalance(each, async () => { const seen = wallet; wallet -= each; await first.locked(each); return seen; }),
    { code: "SLOTS_BUSY" },
  );
});

test("Whatever answers are lost, the claims on the operator's balance add up to what is still needed, and to nothing at the end", async (t) => {
  t.mock.method(globalThis, "setTimeout", (fn) => setImmediate(fn));
  let seed = 5;
  // The low bits of such a generator repeat early, so only the high ones are used.
  const random = (n) => ((seed = (Math.imul(seed, 1_103_515_245) + 12_345) >>> 0) >>> 16) % n;
  for (let round = 0; round < 120; round++) {
    let lossy = true;
    const lose = async () => { if (lossy && random(6) === 0) throw new Error("the answer was lost"); };
    const backing = new InMemoryCounterStore();
    const policy = new GatewayPolicyEngine({
      programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector(), stateStore: remoteStore(backing, { before: lose, after: lose }),
    });
    const reached = (change) => change().then(() => true, () => false);
    const needs = await Promise.all(Array.from({ length: 4 }, async () => {
      let left = BigInt(1 + random(50));
      const claim = await policy.claimWorkingBalance(left, async () => undefined).catch(() => null);
      if (!claim) return null;
      for (let i = random(4); i > 0; i--) {
        const by = BigInt(random(30));
        const grow = random(2) === 0;
        // Tried again until it is known to have been made, as nothing tells the test otherwise.
        lossy = random(3) > 0;
        if (await reached(() => (grow ? claim.extend(by) : claim.locked(by)))) left = grow ? left + by : by < left ? left - by : 0n;
        else return { claim, left: null };
      }
      return { claim, left };
    }));
    lossy = false;
    if (needs.every((n) => n && n.left !== null)) assert.equal(await policy.claimedBalanceLamports(), needs.reduce((sum, n) => sum + n.left, 0n), `round ${round}`);
    for (const n of needs) await n?.claim.release();
    if (needs.every(Boolean)) assert.equal(await policy.claimedBalanceLamports(), 0n, `round ${round}`);
  }
});

test("A claim on the balance whose answer was lost is given back at once when the relay is refused", async () => {
  let lose = 1;
  const policy = new GatewayPolicyEngine({
    programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector(),
    stateStore: remoteStore(new InMemoryCounterStore(), { after: async (m) => { if (m === "apply" && lose-- > 0) throw new Error("the answer was lost"); } }),
  });
  await assert.rejects(policy.claimWorkingBalance(40_000_000n, async () => 41_000_000n), { code: "OPERATOR_BALANCE_LOW" });
  assert.equal(await policy.claimedBalanceLamports(), 0n);
  await (await policy.claimWorkingBalance(40_000_000n, async () => 46_000_000n)).release();
});

test("Upkeep and relays claim the operator's balance from one count, a page found late is claimed too, and so is a payment that may still land", async () => {
  // Upkeep's page is claimed before the balance is read, so a relay that starts meanwhile sees it.
  const gw = routedGateway();
  const page = { kind: "leaf", pageId: 9, address: newKey() };
  const seen = [];
  await maintainLedger({
    sync: ledgerSync({ pagesToOpen: [page], nextSeq: 0 }), policy: gw.policy, warn: () => {},
    executor: {
      isOperatorSigned: true,
      async getOperatorBalanceLamports() { seen.push(await gw.policy.claimedBalanceLamports()); return 10_000_000_000n; },
      async getSlot() { return 1n; },
      async openLedgerPage() { return "sig"; },
    },
  });
  assert.deepEqual([seen, await gw.policy.claimedBalanceLamports()], [[PAGE_RENT + BASE_FEE], 0n]);

  // A relay whose settlement needs one more page than its first check saw.
  let during = 0n;
  const late = routedGateway({
    executor: {
      async getOperatorBalanceLamports() { return 10_000_000_000n; },
      async relayVault({ onSettlementBuilt }) {
        const before = await late.policy.claimedBalanceLamports();
        await onSettlementBuilt(256);
        during = (await late.policy.claimedBalanceLamports()) - before;
        return { ...LANDED, status: "submitted", slot: undefined };
      },
    },
  });
  assert.equal((await relayVault(late.handler, "exit", directExit(late.op, { nfByte: 0x55, recipient: newKey() }))).status, 200);
  assert.equal(during, PAGE_RENT);
  assert.ok((await late.policy.claimedBalanceLamports()) > PAGE_RENT, "until the outcome is known the wallet may still have to pay for it");
});

test("A block that is only processed decides nothing: a payment it shows as failed can still settle", async () => {
  const answers = [{ slot: 5, err: { InstructionError: [0, { Custom: 1 }] }, confirmationStatus: "processed" }, null, { slot: 6, err: null, confirmationStatus: "confirmed" }];
  let next = 0;
  const op = liveGateway().op;
  const executor = new SolanaRpcRelayExecutor({
    rpcUrl: "https://rpc.test", programId: PID, operatorSigner: op, confirmTimeoutMs: 5_000,
    fetch: rpcFetch({ getSignatureStatuses: () => ({ value: [answers[Math.min(next++, answers.length - 1)]] }) }),
  });
  assert.equal(await executor.confirmSignature("sig"), 6);
  next = 0;
  assert.deepEqual([await executor.checkSignatureStatus("sig"), await executor.checkSignatureStatus("sig"), await executor.checkSignatureStatus("sig")], [
    { status: "submitted", slot: 5 }, { status: "not_found" }, { status: "confirmed", slot: 6 },
  ]);
});

test("The rent in a fee opens the accounts that leave the least to the allowance", async () => {
  const gw = routedGateway({
    pricingMode: "cost-recovery", policy: { dailyBudgets: { ledger: 30_000_000n } },
    sync: usedLedger({ pages: { activeMemoPageExists: false, activeMemoCount: 0, leafPages: 0 } }),
  });
  const [leaf, memo, mail] = ["leaf", "memo", "ct"].map((kind) => ledgerPageRef(PID, 0, kind, 0).address);
  const q = await quote(gw, { operation: "spend", nOut: 1, newImtShards: 0 });
  assert.equal(q.ledgerOpenRentLamports, (2n * PAGE_RENT).toString());
  const checked = await gw.policy.checkRelay({
    operation: "spend", suiteId: SUITE_1IN_UNION, nOut: 1, quoteId: q.quoteId, quoteUse: "note", feeMint: q.feeMint, feeDest: q.feeAta, feeAmount: BigInt(q.totalFeeAtomic), proofBytes: 9_000,
    ledgerOpens: { accounts: [{ address: mail, space: 9_600 }, { address: leaf, space: 8_256 }, { address: memo, space: 8_256 }], pages: [] },
  });
  assert.deepEqual(checked.ledgerOpens.map((o) => o.address), [mail], "two pages for the fee, the dearest one for the allowance");
});

test("An operation nobody is running any more is reported as ended and can be sent again", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const operations = new InMemoryOperationStore({ ttlMs: 24 * 3_600_000 });
  let answer = { status: "not_found" };
  let relays = 0;
  let crash = false;
  const gw = routedGateway({
    operations,
    executor: {
      async relayVault() { relays++; if (crash) await new Promise(() => {}); return { ...LANDED, status: "submitted", slot: undefined }; },
      async checkSignatureStatus() { return answer; },
    },
  });
  const look = async (id) => { const { status, error } = await (await gw.handler(new Request(`https://gw.test/v1/operations/${id}`))).json(); return [status, error?.slice(0, 30)]; };
  const send = (id, nfByte) => relayVault(gw.handler, "exit", directExit(gw.op, { nfByte, recipient: gw.op.publicKey }), { operationId: id });

  // Sent, and never seen on Solana.
  await send("op_gone", 0x56);
  t.mock.timers.setTime(Date.now() + 899_000);
  assert.deepEqual(await look("op_gone"), ["submitted", undefined], "it may still land");
  t.mock.timers.setTime(Date.now() + 1_000);
  answer = { status: "submitted", slot: 7 };
  assert.deepEqual(await look("op_gone"), ["submitted", undefined], "it is on Solana, not confirmed yet");
  answer = { status: "not_found" };
  assert.equal((await (await send("op_gone", 0x56)).json()).status, "submitted");
  assert.equal(relays, 2, "a repeated request looks first, and is relayed again because the first try is over");
  t.mock.timers.setTime(Date.now() + 900_000);
  assert.deepEqual(await look("op_gone"), ["failed", "The final transaction did not "]);

  // Cut off in the middle.
  crash = true;
  void send("op_cut", 0x57);
  await until(() => relays === 3);
  assert.deepEqual(await look("op_cut"), ["in_progress", undefined]);
  const { relay: held } = await spentOn(gw.policy);
  t.mock.timers.setTime(Date.now() + 900_001);
  assert.deepEqual(await look("op_cut"), ["failed", "The gateway was interrupted be"]);
  assert.equal((await spentOn(gw.policy)).relay, held, "what it cost is not known, so it stays counted");
  crash = false;
  assert.equal((await send("op_cut", 0x57)).status, 200);
});

test("A record is replaced only by the one that follows it, whoever writes late", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const operations = new InMemoryOperationStore({ ttlMs: 24 * 3_600_000 });
  const { set } = operations;
  let gate = null;
  operations.set = async (record) => { if (gate?.when(record)) await gate.wait.promise; return set.call(operations, record); };
  const runs = [];
  const gw = routedGateway({ operations, executor: { relayVault() { const run = Promise.withResolvers(); runs.push(run); return run.promise; } } });
  const send = () => relayVault(gw.handler, "exit", directExit(gw.op, { nfByte: 0x58, recipient: gw.op.publicKey }), { operationId: "op_late" });
  // The first relay stalls for longer than its claim lasts, and a second one takes over.
  const first = send();
  await until(() => runs.length === 1);
  t.mock.timers.setTime(Date.now() + 900_001);
  const second = send();
  await until(() => runs.length === 2);
  runs[1].resolve({ ...LANDED, signatures: ["s2"], finalSignature: "s2" });
  assert.equal((await second).status, 200);
  runs[0].reject(reverted());
  assert.ok((await first).status >= 400);
  const stored = operations.get("op_late");
  assert.deepEqual([stored.status, stored.finalSignature], ["confirmed", "s2"]);

  // A request that was held up between its claim and its record does not start a second relay.
  gate = { when: (r) => r.status === "in_progress", wait: Promise.withResolvers() };
  const slow = relayVault(gw.handler, "exit", directExit(gw.op, { nfByte: 0x59, recipient: gw.op.publicKey }), { operationId: "op_held" });
  await new Promise((r) => setTimeout(r, 20));
  t.mock.timers.setTime(Date.now() + 900_001);
  const { wait } = gate;
  gate = null;
  const taken = relayVault(gw.handler, "exit", directExit(gw.op, { nfByte: 0x59, recipient: gw.op.publicKey }), { operationId: "op_held" });
  await until(() => runs.length === 3);
  wait.resolve();
  assert.equal((await slow).status, 503);
  assert.equal(runs.length, 3, "only the newer request relays");
  runs[2].resolve(LANDED);
  assert.equal((await taken).status, 200);
});

test("A proof account that cannot be closed is tried again after a wait, not at every sweep", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const stuck = Array.from({ length: 12 }, newKey);
  const chain = mockChain();
  const { fetch } = chain;
  chain.fetch = async (url, init) => {
    const { id, method, params } = JSON.parse(init.body);
    if (method !== "getProgramAccounts") return fetch(url, init);
    return Response.json({ jsonrpc: "2.0", id, result: params[1].filters.some((f) => f.dataSize === 4_288) ? [] : stuck.map((pubkey) => ({ pubkey })) });
  };
  chain.failed.has = () => true;
  const { executor } = liveGateway({ chain });
  const seen = new InMemoryCounterStore();
  const sweep = async () => { const before = chain.sent.length; await executor.sweepStaleProofAccounts(seen); return chain.sent.length - before; };
  assert.equal(await sweep(), 0);
  t.mock.timers.setTime(Date.now() + 900_000);
  assert.deepEqual([await sweep(), await sweep(), await sweep()], [8, 4, 0], "eight at a time, each once");
  t.mock.timers.setTime(Date.now() + 900_000);
  assert.equal(await sweep(), 8);
});
