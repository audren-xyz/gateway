// Who pays for new ledger accounts, what a relay may take from the operator's wallet, and which of a
// gateway's decisions hold across all of its instances.
import test from "node:test";
import assert from "node:assert/strict";
import {
  base58Encode,
  claimKey,
  createGatewayHandler,
  FREE_CARD_TAPS_PER_DAY,
  gatewayQuoteKey,
  GatewayPolicyEngine,
  InMemoryCounterStore,
  InMemoryOperationStore,
  inspectSerializedTransaction,
  ledgerPageRef,
  maintainLedger,
  OnChainFailureError,
  openQuote,
  parseOperatorSecretKey,
  ProofBufSlotAllocator,
  releaseKey,
  SolanaRpcRelayExecutor,
  SUITE_1IN_UNION,
  SYSTEM_PROGRAM_ID,
  WSOL_MINT,
} from "../dist/index.js";
import { IMT_SHARD_SIZE, ixSpendMasp } from "@audren-xyz/sdk";
import { blankWitness, ledgerSync, post, relayExecutorMock, rentInspector, rpcFetch, usedLedger } from "./fixtures.mjs";
import {
  assetOf, audrenIx, BASE_FEE, CHANGE_BACKUP, DIGEST, heavySettle, liveGateway, mockChain, newKey, nf, PID,
  relayCard, relayVault, routedGateway, routerAccounts, USDC, usdcAta, usdcCard,
  remoteStore,
} from "./relay-harness.mjs";

const rentOf = (space) => BigInt(space + 128) * 2575n;
const PAGE_RENT = rentOf(8_256);
const SHARD_RENT = rentOf(IMT_SHARD_SIZE);
const routerIxData = new Uint8Array(24).fill(1);

/** A one-input transfer that appends a change note with a compact memo. */
const transfer = (op, nfByte, { fee = 0n, token = false, liveNextSeq = 8, liveNfCount = 0, memoPage1 = 0 } = {}) =>
  ixSpendMasp({
    programId: PID, payer: op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, liveNextSeq, liveNfCount, nf1: nf(nfByte),
    imtWit1: blankWitness(1), pubAmount: 0n, relayerFee: fee, cmChg: DIGEST, sb55: CHANGE_BACKUP, memoPage1, ...assetOf(token),
    ...(fee > 0n ? { feeDest: token ? usdcAta(op.publicKey) : op.publicKey } : {}),
    proofBuf: { address: WSOL_MINT, autoClose: true }, proofInline: new Uint8Array(0),
  });
const settleOf = (gw, nfByte) => heavySettle(gw.op, nfByte, { routerAccs: routerAccounts(nf(nfByte), 8), routerIxData });
/** The parsed answer of a request, with its HTTP status as `http`. */
const bodyOf = async (res) => ({ ...(await res.json()), http: res.status });

test("A settlement that is the first to need a ledger page opens it in its own transaction, and rent is never spent on one that fails", async () => {
  const memo0 = ledgerPageRef(PID, 0, "memo", 0);
  let changes = 0;
  const sync = { ...usedLedger({ pages: { activeMemoPageExists: false, activeMemoCount: 0 } }), ledgerChanged: () => void changes++ };
  const gw = liveGateway({ sync });
  const res = await relayVault(gw.handler, "spend", transfer(gw.op, 0x21));
  assert.equal(res.status, 200, JSON.stringify(await res.clone().json()));
  const settlement = gw.chain.sent.find((e) => audrenIx(e, 0x04));
  const open = audrenIx(settlement, 0x08);
  assert.ok(open, "InitCompactMemoPage travels inside the settlement transaction");
  assert.equal(open.accounts[2], memo0.address);
  assert.equal(gw.chain.sent.filter((e) => audrenIx(e, 0x08)).length, 1, "and in no transaction of its own");
  assert.equal(await gw.policy.getDailySponsoredLamports("ledger"), PAGE_RENT);
  assert.equal(changes, 1, "the next quote reads the ledger again, so it sees the page this relay opened");

  // The same settlement failing on-chain costs its transaction fees and no page.
  const chain = mockChain();
  chain.failCode = 7_124;
  chain.holdBack = (tx) => {
    if (tx.instructions.some((i) => i.programId === PID && i.data[0] === 0x04)) chain.failed.add(tx.signature);
    return false;
  };
  const failing = liveGateway({ sync, chain });
  assert.equal((await relayVault(failing.handler, "spend", transfer(failing.op, 0x22))).status, 422);
  assert.equal(await failing.policy.getDailySponsoredLamports("ledger"), 0n);
  assert.ok((await failing.policy.getDailySponsoredLamports("relay")) > 0n);

  // A heavy settle opens the memo page it needs the same way.
  const heavy = liveGateway({ sync });
  const settled = await relayVault(heavy.handler, "heavy_settle", settleOf(heavy, 0x23), { proofBase64: undefined });
  assert.equal(settled.status, 200, JSON.stringify(await settled.clone().json()));
  assert.ok(audrenIx(heavy.chain.sent.find((e) => audrenIx(e, 0x0e)), 0x08));

  // A page that is needed but not named by the settlement is refused before anything is sent.
  const full = usedLedger({ pages: { activeMemoCount: 128 } });
  const stale = liveGateway({ sync: full });
  const refused = await bodyOf(await relayVault(stale.handler, "spend", transfer(stale.op, 0x24)));
  assert.deepEqual([refused.http, refused.error], [409, "STALE_LEDGER_ACCOUNTS"]);
  assert.equal(stale.chain.sent.length, 0);
});

test("New shards and pages are opened on the daily allowance; when it is spent the relay that needs them pays, and a subsidized gateway stops", async () => {
  const quoteBody = { operation: "spend", mint: SYSTEM_PROGRAM_ID, nOut: 1 };
  const fresh = () => ledgerSync({ nfCount: 1 }); // every shard is still unused
  const paid = routedGateway({ pricingMode: "cost-recovery", sync: fresh(), policy: { dailyBudgets: { ledger: 2n * SHARD_RENT } } });
  const quote = async (gw, extra = {}) => bodyOf(await gw.handler(post("/v1/quote", { ...quoteBody, ...extra })));
  const pay = (nfByte, q, named = true) =>
    relayVault(paid.handler, "spend", transfer(paid.op, nfByte, { fee: BigInt(q.totalFeeAtomic) }), named ? { quoteId: q.quoteId } : {});

  // Both quotes were promised a free shard while there was room for one; both are honoured.
  const [first, second] = [await quote(paid), await quote(paid)];
  assert.deepEqual([first.ledgerOpenRentLamports, second.ledgerOpenRentLamports], ["0", "0"]);
  assert.notEqual(first.quoteId, second.quoteId, "equal terms given in the same second are still two quotes");
  assert.ok(Math.abs(first.issuedAtMs - Date.now()) < 10_000 && first.expiresAtMs > first.issuedAtMs, "a client can tell its own clock from the gateway's");
  assert.equal((await pay(0x31, first)).status, 200);
  const amortized = BigInt(first.amortizedLedgerRentLamports) + BigInt(first.amortizedKemRentLamports);
  assert.equal(await paid.policy.getDailySponsoredLamports("ledger"), SHARD_RENT - amortized, "the fee's share for ledger rent went back into the allowance");
  const charged = await quote(paid);
  assert.equal(charged.ledgerOpenRentLamports, SHARD_RENT.toString(), "the last quarter of the allowance is kept for quotes already given");
  assert.equal((await pay(0x32, second)).status, 200);

  assert.equal(BigInt(charged.totalFeeAtomic) - BigInt(first.totalFeeAtomic), SHARD_RENT, "the shard's rent is passed on at cost");
  assert.equal((await quote(paid, { newImtShards: 0 })).ledgerOpenRentLamports, "0", "a client that knows its shard is in use pays nothing for one");
  assert.equal((await quote(paid, { newImtShards: 2 })).http, 400, "one input cannot open two shards");

  assert.equal((await pay(0x33, first, false)).status, 402, "without a quote the fee must meet the price that includes the shard");
  const mismatch = await bodyOf(await pay(0x33, await quote(paid, { newImtShards: 0 })));
  assert.deepEqual([mismatch.http, mismatch.error], [422, "QUOTE_SCOPE_MISMATCH"]);
  const before = await paid.policy.getDailySponsoredLamports("ledger");
  assert.equal((await pay(0x33, charged)).status, 200);
  assert.equal(await paid.policy.getDailySponsoredLamports("ledger"), before - amortized, "a shard its fee paid for is not counted against the allowance");

  const free = routedGateway({ pricingMode: "subsidized", sync: fresh(), policy: { dailyBudgets: { ledger: SHARD_RENT } } });
  assert.equal((await relayVault(free.handler, "spend", transfer(free.op, 0x33))).status, 200);
  const stopped = await bodyOf(await relayVault(free.handler, "spend", transfer(free.op, 0x34)));
  assert.deepEqual([stopped.http, stopped.error, stopped.details.budget], [429, "DAILY_BUDGET_REACHED", "ledger"]);
  assert.equal(free.calls.vault, 1);
});

test("Near the end of a ledger page a quote is worked out from the ledger as it is now", async () => {
  // The cached ledger is from before the last payment, which opened the first NullifierPage.
  const before = usedLedger({ nfCount: 0 });
  const after = usedLedger({ nfCount: 1 });
  const askedFor = [];
  const gatewayOn = (current) => {
    let seen = before;
    return routedGateway({
      pricingMode: "cost-recovery",
      policy: { dailyBudgets: { ledger: 0n } },
      sync: {
        ...before,
        snapshot: () => seen.snapshot(),
        async syncWithTtl(maxAgeMs) {
          askedFor.push(maxAgeMs);
          if (maxAgeMs < 30_000) seen = current;
          return seen.snapshot();
        },
      },
    });
  };
  const ask = async (gw) => bodyOf(await gw.handler(post("/v1/quote", { operation: "exit", mint: SYSTEM_PROGRAM_ID, nOut: 0, newImtShards: 0 })));
  assert.equal((await ask(gatewayOn(after))).ledgerOpenRentLamports, "0", "someone else has already paid for the page");
  assert.equal((await ask(gatewayOn(before))).ledgerOpenRentLamports, PAGE_RENT.toString());
  assert.ok(askedFor.some((ms) => ms <= 2_000));

  // The cached ledger has one place left on the mail page; a payment since then has taken it.
  const nextCt = [{ kind: "ct", pageId: 1, address: newKey(), bump: 255 }];
  const oneLeft = usedLedger({ pages: { nextCtPageExists: false }, pagesToOpen: nextCt });
  const full = usedLedger({ ctPageSeq: 1, pages: { activeCtPageExists: false, nextCtPageExists: false }, pagesToOpen: nextCt });
  let seen = oneLeft;
  const mails = routedGateway({
    pricingMode: "cost-recovery",
    policy: { dailyBudgets: { ledger: 0n } },
    sync: { ...oneLeft, snapshot: () => seen.snapshot(), async syncWithTtl(ms) { if (ms < 30_000) seen = full; return seen.snapshot(); } },
  });
  const mail = await bodyOf(await mails.handler(post("/v1/quote", { operation: "spend", mint: SYSTEM_PROGRAM_ID, hasXwing: true, newImtShards: 0 })));
  assert.equal(mail.ledgerOpenRentLamports, rentOf(9_600).toString(), "the relay will need the next page, so the quote says so");
  const free = usedLedger();
  const seenAges = [];
  const none = routedGateway({ pricingMode: "cost-recovery", sync: { ...free, async syncWithTtl(ms) { seenAges.push(ms); return free.snapshot(); } } });
  await ask(none);
  assert.deepEqual(seenAges, [30_000], "a quote that charges for nothing costs no extra ledger read");
});

test("A fee set as a flat amount does not pay for ledger rent, so the allowance does or the relay is refused", async () => {
  const flat = (ledger) => routedGateway({
    pricingMode: "cost-recovery", sync: ledgerSync({ nfCount: 1 }),
    policy: { mintRates: { [USDC]: { flatFeeAtomic: 5_000 } }, dailyBudgets: { ledger } },
  });
  const quoteOn = async (gw) => bodyOf(await gw.handler(post("/v1/quote", { operation: "spend", mint: USDC, nOut: 1 })));
  const open = flat(4n * SHARD_RENT);
  const quote = await quoteOn(open);
  assert.deepEqual([quote.totalFeeAtomic, quote.ledgerOpenRentLamports], ["5000", "0"]);
  assert.equal((await relayVault(open.handler, "spend", transfer(open.op, 0x35, { fee: 5_000n, token: true }), { quoteId: quote.quoteId })).status, 200);
  assert.equal(await open.policy.getDailySponsoredLamports("ledger"), SHARD_RENT, "the whole shard counts, with nothing credited from the fee");
  const spent = await quoteOn(flat(SHARD_RENT));
  assert.deepEqual([spent.http, spent.error, spent.details.budget], [429, "DAILY_BUDGET_REACHED", "ledger"]);
});

test("Relays that need the same new page count its rent once, whichever of them opens it", async () => {
  const gates = [];
  const outcomes = [];
  const gw = routedGateway({
    sync: usedLedger({ pages: { activeMemoPageExists: false, activeMemoCount: 0 } }),
    executor: {
      relayVault() {
        const gate = Promise.withResolvers();
        gates.push(gate);
        return gate.promise;
      },
    },
  });
  const confirmed = { status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 4 };
  const reverted = () => new OnChainFailureError("s1");
  const ledger = () => gw.policy.getDailySponsoredLamports("ledger");
  const start = async (nfByte) => {
    const n = gates.length;
    outcomes.push(relayVault(gw.handler, "spend", transfer(gw.op, nfByte)));
    while (gates.length === n) await new Promise((r) => setImmediate(r));
    return { gate: gates[n], done: outcomes.at(-1) };
  };

  const [a, b, c] = [await start(0x36), await start(0x37), await start(0x38)];
  assert.equal(await ledger(), PAGE_RENT, "three relays wait to open one page");
  a.gate.reject(reverted());
  assert.equal((await a.done).status, 422);
  assert.equal(await ledger(), PAGE_RENT, "the other two still need it");
  b.gate.resolve(confirmed);
  assert.equal((await b.done).status, 200);
  assert.equal(await ledger(), PAGE_RENT);
  c.gate.resolve(confirmed);
  assert.equal((await c.done).status, 200);
  assert.equal(await ledger(), PAGE_RENT);
});

test("A relay counts the nullifier page it turns out to open while it was waiting", async () => {
  const gw = routedGateway({
    sync: usedLedger({ nfCount: 255 }),
    executor: {
      async relayVault(p) {
        // Another spend filled the page while this one uploaded its proof.
        await p.onSettlementBuilt(256);
        return { status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 4 };
      },
    },
  });
  assert.equal((await relayVault(gw.handler, "spend", transfer(gw.op, 0x39, { liveNfCount: 255 }))).status, 200);
  assert.equal(await gw.policy.getDailySponsoredLamports("ledger"), PAGE_RENT);
});

test("Ledger upkeep opens missing pages only from its own budget and never below the balance a relay needs", async () => {
  const pagesToOpen = [ledgerPageRef(PID, 0, "memo", 4), ledgerPageRef(PID, 0, "leaf", 9)];
  const setup = ({ balance = 5_000_000_000n, fail, budgets, stateStore, snap = {} } = {}) => {
    const opened = [];
    let pins = 0;
    const policy = new GatewayPolicyEngine({
      programId: PID, cluster: "devnet", feePayer: newKey(), pricingMode: "subsidized", inspector: rentInspector(), dailyBudgets: budgets, stateStore,
    });
    const deps = {
      sync: ledgerSync({ pagesToOpen, ...snap }),
      policy,
      warn: () => {},
      executor: {
        isOperatorSigned: true,
        async getOperatorBalanceLamports() { return balance; },
        async getSlot() { return 1_000n; },
        async openLedgerPage(p) { if (fail) throw fail; opened.push(`${p.kind}:${p.pageId}`); return "sig"; },
        async pinCheckpoint() { pins += 1; return "pin"; },
        async sweepStaleProofAccounts() { return { closed: [], kept: 0 }; },
      },
    };
    return { deps, policy, opened, pins: () => pins };
  };

  const ok = setup();
  await maintainLedger(ok.deps);
  assert.deepEqual(ok.opened, ["memo:4", "leaf:9"]);
  assert.equal(ok.pins(), 1);
  assert.equal(await ok.policy.getDailySponsoredLamports("ledger"), 2n * PAGE_RENT + 3n * BASE_FEE);
  assert.equal(await ok.policy.getDailySponsoredLamports("relay"), 0n, "relays keep their whole budget");

  // Whoever fills pages to make the gateway buy new ones reaches the ledger budget, not the wallet.
  const capped = setup({ budgets: { ledger: PAGE_RENT + BASE_FEE } });
  for (let i = 0; i < 5; i++) await maintainLedger(capped.deps);
  assert.deepEqual(capped.opened, ["memo:4"]);

  const poor = setup({ balance: PAGE_RENT + 10_000_000n });
  await maintainLedger(poor.deps);
  assert.deepEqual(poor.opened, [], "a page is not bought with the balance relays run on");
  const needed = async (policy) => (await policy.workingBalanceLamports()) + PAGE_RENT + BASE_FEE;
  const busy = setup({ balance: (await needed(poor.policy)) + 1_000_000n });
  const running = await busy.policy.claimWorkingBalance(2_000_000n, async () => undefined);
  await maintainLedger(busy.deps);
  assert.deepEqual(busy.opened, [], "nor with what a running relay has yet to take out");
  await running.release();
  await maintainLedger(busy.deps);
  assert.deepEqual(busy.opened, ["memo:4", "leaf:9"]);

  // Two instances whose upkeep runs at once open each page once, and count it once.
  const stateStore = new InMemoryCounterStore();
  const twins = [setup({ stateStore, snap: { nextSeq: 0 } }), setup({ stateStore, snap: { nextSeq: 0 } })];
  await Promise.all(twins.map((t) => maintainLedger(t.deps)));
  assert.deepEqual(twins.flatMap((t) => t.opened).sort(), ["leaf:9", "memo:4"]);
  assert.equal(await twins[0].policy.getDailySponsoredLamports("ledger"), 2n * (PAGE_RENT + BASE_FEE));

  // A failed open gives back what it did not spend.
  const refused = setup({ fail: new Error("preflight refused"), snap: { nextSeq: 0 } });
  await maintainLedger(refused.deps);
  assert.equal(await refused.policy.getDailySponsoredLamports("ledger"), 0n);
  const reverted = setup({ fail: new OnChainFailureError("s1"), snap: { nextSeq: 0 } });
  await maintainLedger(reverted.deps);
  assert.equal(await reverted.policy.getDailySponsoredLamports("ledger"), 2n * BASE_FEE);

  // Refunds of expired swaps go on in a paused pool, and need somewhere to write.
  const paused = setup({ snap: { paused: 2, nextSeq: 0 } });
  await maintainLedger(paused.deps);
  assert.deepEqual(paused.opened, ["memo:4", "leaf:9"]);
});

test("Budgets, note locks, quotes and operation records hold across instances that share a state store", async () => {
  const stateStore = new InMemoryCounterStore();
  const operations = new InMemoryOperationStore();
  const op = parseOperatorSecretKey("81".repeat(32));
  const gates = [];
  const instance = (scope = {}) => {
    const { executor, calls } = relayExecutorMock({
      async findMissingAccounts() { return []; },
      async relayVault() {
        calls.vault += 1;
        if (gates[0]) await gates[0].promise;
        return { status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 4 };
      },
    });
    const policy = new GatewayPolicyEngine({
      programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "cost-recovery", mintPolicy: "any", solPriceUsd: 150,
      maxRequestsPerMinute: 100_000, inspector: rentInspector(), stateStore, quoteKey: op.quoteKey, ...scope,
    });
    const handler = createGatewayHandler({
      sync: usedLedger(), pool: new ProofBufSlotAllocator({ programId: PID, feePayer: op.publicKey }), policy,
      verifyProof: () => true, executor, operations, logger: () => {},
    });
    return { handler, policy, calls };
  };
  const [a, b] = [instance(), instance()];

  // A quote issued by one instance is honoured by another, once.
  const quote = await bodyOf(await a.handler(post("/v1/quote", { operation: "spend", mint: SYSTEM_PROGRAM_ID, nOut: 1 })));
  assert.ok(quote.quoteId.length <= 128);
  const fee = BigInt(quote.totalFeeAtomic);
  assert.equal((await relayVault(b.handler, "spend", transfer(op, 0x41, { fee }), { quoteId: quote.quoteId })).status, 200);
  const reused = await bodyOf(await relayVault(a.handler, "spend", transfer(op, 0x42, { fee }), { quoteId: quote.quoteId }));
  assert.deepEqual([reused.http, reused.error], [409, "QUOTE_ALREADY_USED"]);

  // Two instances asked to relay one note at once: one does. Same for one operation id.
  gates[0] = Promise.withResolvers();
  const first = relayVault(a.handler, "spend", transfer(op, 0x43, { fee }), { operationId: "op_shared" });
  await new Promise((r) => setTimeout(r, 10));
  assert.ok((await b.policy.getDailySponsoredLamports()) > 0n, "the other instance sees the running relay's hold");
  const copy = await bodyOf(await relayVault(b.handler, "spend", transfer(op, 0x43, { fee })));
  assert.deepEqual([copy.http, copy.error], [409, "NULLIFIER_IN_FLIGHT"]);
  const sameOp = await bodyOf(await relayVault(b.handler, "spend", transfer(op, 0x43, { fee }), { operationId: "op_shared" }));
  assert.deepEqual([sameOp.http, sameOp.operationId], [202, "op_shared"]);
  gates[0].resolve();
  assert.equal((await first).status, 200);
  assert.equal(b.calls.vault, 1, "the second instance relayed only the first quote's payment");
  const replay = await bodyOf(await relayVault(b.handler, "spend", transfer(op, 0x43, { fee }), { operationId: "op_shared" }));
  assert.deepEqual([replay.http, replay.idempotentReplay], [200, true]);
  assert.equal(await b.policy.getDailySponsoredLamports(), 0n);

  // A quote cannot be altered or made up.
  const forged = quote.quoteId.slice(0, -1) + (quote.quoteId.endsWith("A") ? "B" : "A");
  const key = gatewayQuoteKey(op.quoteKey, ["mainnet-beta", PID, "0", "cost-recovery", op.publicKey]);
  assert.notEqual(openQuote(key, quote.quoteId), null);
  for (const [k, id] of [[key, forged], [op.quoteKey, quote.quoteId], [new Uint8Array(32), quote.quoteId]]) assert.equal(openQuote(k, id), null);

  // Nor spent at another gateway of the same operator: one on another cluster, or one that charges no fee.
  gates.length = 0;
  for (const scope of [{ cluster: "devnet" }, { pricingMode: "subsidized" }]) {
    const elsewhere = await bodyOf(await instance(scope).handler(post("/v1/quote", { operation: "spend", mint: SYSTEM_PROGRAM_ID, nOut: 1 })));
    const carried = await bodyOf(await relayVault(a.handler, "spend", transfer(op, 0x44, { fee }), { quoteId: elsewhere.quoteId }));
    assert.deepEqual([carried.http, carried.error], [422, "QUOTE_EXPIRED"]);
  }
});

test("Exactly one of several simultaneous claims on a key wins, and only its owner can release it", async () => {
  const store = new InMemoryCounterStore();
  const slow = remoteStore(store, { before: () => new Promise((r) => setImmediate(r)) });
  const claims = await Promise.all(["x", "y", "z", "x"].map((owner) => claimKey(slow, "k", owner, 60_000)));
  assert.deepEqual(claims, ["claimed", "other", "other", "same"]);
  await releaseKey(slow, "k", "y");
  assert.equal(await claimKey(slow, "k", "y", 60_000), "other");
  await releaseKey(slow, "k", "x");
  assert.equal(await claimKey(slow, "k", "y", 60_000), "claimed");
  const full = new InMemoryCounterStore({ maxKeys: 1 });
  full.add("held", 1, 1, 60_000);
  assert.equal(await claimKey(full, "k", "x", 60_000), "unavailable");
});

test("A proof that does not verify holds nothing: no budget, no note lock, no quote use", async () => {
  const op = parseOperatorSecretKey("82".repeat(32));
  let valid = false;
  const seen = [];
  const policy = new GatewayPolicyEngine({
    programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "cost-recovery", mintPolicy: "any", solPriceUsd: 150,
    maxRequestsPerMinute: 100_000, inspector: rentInspector(),
  });
  const { executor, calls } = relayExecutorMock({ async findMissingAccounts() { return []; } });
  const handler = createGatewayHandler({
    sync: usedLedger(), pool: new ProofBufSlotAllocator({ programId: PID, feePayer: op.publicKey }), policy, executor, logger: () => {},
    verifyProof: async () => { seen.push(await policy.getDailySponsoredLamports()); return valid; },
  });
  const quote = await bodyOf(await handler(post("/v1/quote", { operation: "spend", mint: SYSTEM_PROGRAM_ID, nOut: 1 })));
  const fee = BigInt(quote.totalFeeAtomic);
  const junk = await bodyOf(await relayVault(handler, "spend", transfer(op, 0x51, { fee }), { quoteId: quote.quoteId }));
  assert.deepEqual([junk.http, junk.error], [422, "INVALID_PROOF"]);
  assert.deepEqual(seen, [0n], "nothing is held while the proof is being checked");
  assert.equal(calls.vault, 0);
  valid = true;
  assert.equal((await relayVault(handler, "spend", transfer(op, 0x52, { fee }), { quoteId: quote.quoteId })).status, 200, "the quote was not used up by the junk proof");
});

test("A relay the operator's wallet cannot carry is refused before its first transaction, counting relays that are still starting", async () => {
  const withBalance = (balance, extra = {}) => routedGateway({ executor: { async getOperatorBalanceLamports() { return balance; }, ...extra } });
  const low = withBalance(1_000_000n);
  const refused = await bodyOf(await relayVault(low.handler, "spend", transfer(low.op, 0x61)));
  assert.deepEqual([refused.http, refused.error], [503, "OPERATOR_BALANCE_LOW"]);
  assert.equal(low.calls.vault, 0);
  assert.equal(await low.policy.getDailySponsoredLamports(), 0n);

  // Enough for one relay, not for two at once. Once the first relay's rent is locked it has left the balance itself.
  const gate = Promise.withResolvers();
  const started = Promise.withResolvers();
  let locked = false;
  // The proof account of a 64-byte proof, two transactions and two spares.
  const peak = rentOf(48 + 64) + 4n * BASE_FEE;
  const one = withBalance(peak + 5_000_000n + peak / 2n, {
    async relayVault(p) {
      if (!locked) {
        started.resolve();
        await gate.promise;
        locked = true;
        await p.onRentLocked("proof_buf");
      }
      return { status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 4 };
    },
  });
  const first = relayVault(one.handler, "spend", transfer(one.op, 0x62));
  await started.promise;
  const busy = await bodyOf(await relayVault(one.handler, "spend", transfer(one.op, 0x63)));
  assert.deepEqual([busy.http, busy.error], [503, "SLOTS_BUSY"]);
  gate.resolve();
  assert.equal((await first).status, 200);
  assert.equal((await relayVault(one.handler, "spend", transfer(one.op, 0x63))).status, 200);
});

test("Free card taps have a budget and a per-Card limit of their own, and failed taps and swap settlements wait like failed spends", async () => {
  let fail = false;
  const mkGateway = (policy = {}) => routedGateway({
    pricingMode: "subsidized", policy,
    executor: {
      async relayCard() {
        if (fail) throw new OnChainFailureError("s1");
        return { status: "confirmed", signatures: ["c"], finalSignature: "c", slot: 5 };
      },
      async relayVault() {
        if (fail) throw new OnChainFailureError("s1");
        return { status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 5 };
      },
    },
  });
  const newCard = (gw) => usdcCard(gw.op);

  // Spending the whole card budget leaves vault relays running.
  const drained = mkGateway({ dailyBudgets: { card: 3n * BASE_FEE } });
  for (let i = 0; i < 3; i++) assert.equal((await relayCard(drained.handler, newCard(drained).tap())).status, 200);
  const over = await bodyOf(await relayCard(drained.handler, newCard(drained).tap()));
  assert.deepEqual([over.http, over.error, over.details.budget], [429, "DAILY_BUDGET_REACHED", "card"]);
  assert.equal((await relayVault(drained.handler, "spend", transfer(drained.op, 0x71))).status, 200);

  const gw = mkGateway();
  const busyCard = newCard(gw);
  for (let i = 0; i < FREE_CARD_TAPS_PER_DAY; i++) assert.equal((await relayCard(gw.handler, busyCard.tap())).status, 200);
  const limited = await bodyOf(await relayCard(gw.handler, busyCard.tap()));
  assert.deepEqual([limited.http, limited.error], [429, "CARD_DAILY_LIMIT"]);
  assert.equal((await relayCard(gw.handler, newCard(gw).tap())).status, 200, "another Card is unaffected");

  // A tap that failed at the operator's cost makes its Card wait; so does a settlement for its ticket.
  const card = newCard(gw);
  fail = true;
  assert.equal((await relayCard(gw.handler, card.tap())).status, 422);
  assert.equal((await relayVault(gw.handler, "heavy_settle", settleOf(gw, 0x72), { proofBase64: undefined })).status, 422);
  fail = false;
  const waitingTap = await bodyOf(await relayCard(gw.handler, card.tap()));
  assert.deepEqual([waitingTap.http, waitingTap.error], [429, "RELAY_COOLDOWN"]);
  const waitingSettle = await bodyOf(await relayVault(gw.handler, "heavy_settle", settleOf(gw, 0x72), { proofBase64: undefined }));
  assert.deepEqual([waitingSettle.http, waitingSettle.error], [429, "RELAY_COOLDOWN"]);
  assert.equal((await relayVault(gw.handler, "heavy_settle", settleOf(gw, 0x73), { proofBase64: undefined })).status, 200, "another ticket is unaffected");
});

test("A state store that fails refuses new relays and never changes the answer of one that has landed", async () => {
  const backing = new InMemoryCounterStore();
  let down = false;
  const failing = remoteStore(backing, { before: async () => { if (down) throw new Error("state store unreachable"); } });
  const logged = [];
  const op = parseOperatorSecretKey("83".repeat(32));
  const { executor, calls } = relayExecutorMock({
    async findMissingAccounts() { return []; },
    async relayVault() { calls.vault += 1; down = true; return { status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 4 }; },
  });
  const policy = new GatewayPolicyEngine({
    programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "subsidized", mintPolicy: "any", inspector: rentInspector(), stateStore: failing,
  });
  const handler = createGatewayHandler({
    sync: usedLedger(), pool: new ProofBufSlotAllocator({ programId: PID, feePayer: op.publicKey }), policy, verifyProof: () => true, executor,
    logger: (e) => logged.push(e),
  });
  const landed = await bodyOf(await relayVault(handler, "spend", transfer(op, 0x81), { operationId: "op_landed" }));
  assert.deepEqual([landed.http, landed.status, landed.finalSignature], [200, "confirmed", "s"], JSON.stringify(landed));
  assert.ok(logged.some((l) => l.name === "BOOKKEEPING_FAILED"));
  assert.equal((await relayVault(handler, "spend", transfer(op, 0x82))).status, 500);
  assert.equal(calls.vault, 1, "nothing is relayed while budgets and locks cannot be read");
});

test("An operation whose instance died in the middle runs again once its claim has lapsed", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const gw = liveGateway();
  const ix = transfer(gw.op, 0x91);
  // What a dead instance leaves: a record, and a claim that nobody releases.
  let killed = true;
  const relayVaultReal = gw.executor.relayVault.bind(gw.executor);
  gw.executor.relayVault = (p) => (killed ? new Promise(() => {}) : relayVaultReal(p));
  void relayVault(gw.handler, "spend", ix, { operationId: "op_dead" });
  await new Promise((r) => setTimeout(r, 10));
  killed = false;
  assert.equal((await relayVault(gw.handler, "spend", ix, { operationId: "op_dead" })).status, 202);
  t.mock.timers.setTime(Date.now() + 15 * 60_000 + 1);
  const again = await bodyOf(await relayVault(gw.handler, "spend", ix, { operationId: "op_dead" }));
  assert.deepEqual([again.http, again.status], [200, "confirmed"], JSON.stringify(again));
});

test("The sweep closes a proof account it has known for 15 minutes, on any instance, and never one a relay is using", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const op = parseOperatorSecretKey("84".repeat(32));
  const [buf, state, later] = [newKey(), newKey(), newKey()];
  const listed = { bufs: [buf], states: [state] };
  const closes = [];
  const filters = [];
  const instance = () => new SolanaRpcRelayExecutor({
    rpcUrl: "https://rpc.test", programId: PID, operatorSigner: op,
    fetch: rpcFetch({
      getProgramAccounts: (params) => {
        assert.equal(params[0], PID);
        const forStates = params[1].filters.some((f) => f.dataSize === 4_288);
        assert.deepEqual(params[1].dataSlice, forStates ? { offset: 4_272, length: 8 } : { offset: 0, length: 0 });
        filters.push(params[1].filters);
        return (params[1].filters.some((f) => f.dataSize === 4_288) ? listed.states : listed.bufs)
          .map((pubkey) => ({ pubkey, account: { data: ["", "base64"], owner: PID, lamports: 1 } }));
      },
      getLatestBlockhash: () => ({ value: { blockhash: WSOL_MINT } }),
      sendTransaction: (params) => {
        const { instructions: [ix], accountKeys } = inspectSerializedTransaction(Buffer.from(params[0], "base64"));
        closes.push([ix.data[0], ix.accountIndexes.map((k) => accountKeys[k])]);
        return "sig";
      },
      getSignatureStatuses: () => ({ value: [{ slot: 5, err: null, confirmationStatus: "confirmed" }] }),
    }),
  });
  const seen = new InMemoryCounterStore();
  assert.deepEqual(await instance().sweepStaleProofAccounts(seen), { closed: [], kept: 2 }, "an account seen for the first time may be in use");
  t.mock.timers.setTime(Date.now() + 14 * 60_000);
  listed.bufs.push(later);
  assert.deepEqual(await instance().sweepStaleProofAccounts(seen), { closed: [], kept: 3 });
  t.mock.timers.setTime(Date.now() + 60_000);
  const swept = await instance().sweepStaleProofAccounts(seen);
  assert.deepEqual([swept.closed.length, swept.kept], [2, 1]);
  assert.deepEqual(closes, [[0x15, [op.publicKey, state]], [0x0a, [op.publicKey, buf]]], "0x15 CloseProofState and 0x0A CloseProofBuf, to the operator");

  // Both listings name this operator and the account's own magic.
  const flat = JSON.stringify(filters);
  for (const bytes of [op.publicKey, ...["AUDRPBF2", "AUDRPST2"].map((m) => base58Encode(new TextEncoder().encode(m)))]) assert.ok(flat.includes(bytes));

  // A gateway without an operator key has nothing to sweep and makes no RPC call.
  const keyless = new SolanaRpcRelayExecutor({ rpcUrl: "https://rpc.test", programId: PID, fetch: async () => { throw new Error("no RPC call expected"); } });
  assert.deepEqual(await keyless.sweepStaleProofAccounts(seen), { closed: [], kept: 0 });
});

test("A pool that turns out to be paused when the ledger is read again gets no quote", async () => {
  const sync = usedLedger({ pagesToOpen: [ledgerPageRef(PID, 0, "leaf", 1)] });
  // What was read half a minute ago is not paused; what is read now is.
  sync.syncWithTtl = async (maxAgeMs) => { if (maxAgeMs <= 2_000) sync.snapshot().paused = 2; return sync.snapshot(); };
  const { handler } = routedGateway({ sync });
  const res = await bodyOf(await handler(post("/v1/quote", { operation: "exit", mint: SYSTEM_PROGRAM_ID })));
  assert.deepEqual([res.http, res.error], [503, "POOL_PAUSED"], JSON.stringify(res));
});

test("A store in memory reads all its counters as of one moment", () => {
  let now = 100;
  let ticks = 0;
  const store = new InMemoryCounterStore({ now: () => now + ticks++ });
  for (const key of ["a", "b"]) store.set(key, 42, 10);
  const [first, second] = [100 + 10, 101 + 10]; // when they expire
  for (now = 105; now <= second; now++) {
    ticks = 0;
    assert.deepEqual(store.getAll(["a", "b", "a"]), [now < first ? 42 : 0, now < second ? 42 : 0, now < first ? 42 : 0], `at ${now}`);
    ticks = 0;
    const both = [{ op: "atLeast", key: "b", value: 42 }, { op: "atLeast", key: "b", value: 42 }];
    assert.equal(store.apply(both), now < second, `at ${now}`);
  }
});

test("An operation store without room for a running relay is refused when it is made, with what to do", async () => {
  for (const maxEntries of [1, 0, -5, NaN]) assert.throws(() => new InMemoryOperationStore({ maxEntries }), /at least 2 entries.*Leave maxEntries out/);
  const gw = liveGateway({ operations: new InMemoryOperationStore({ maxEntries: 2 }) });
  assert.equal((await relayCard(gw.handler, usdcCard(gw.op).tap(), { operationId: "op_small" })).status, 200);
});
