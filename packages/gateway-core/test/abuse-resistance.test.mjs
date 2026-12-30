// What one client can take from everyone else, and make the operator pay for: shares of the daily budget,
// relay slots, locks, Solana RPC calls and rate-limit buckets, also when its requests are cut off or its
// settlements stay without a known outcome.
import assert from "node:assert/strict";
import { test } from "node:test";
import { readdirSync, readFileSync } from "node:fs";
import {
  createGatewayHandler,
  envPositiveNumber,
  GatewayPolicyEngine,
  InMemoryCounterStore,
  isAudrenProgramErrorCode,
  parseOperatorSecretKey,
  ProofBufSlotAllocator,
  rateLimitKeyForAddress,
  settlementFailureText,
  SharedReads,
  SolanaRpcRelayExecutor,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  UpstreamError,
  WSOL_MINT,
} from "../dist/index.js";
import {
  ASSET_KIND, assetVaultPda, AUDREN_ERROR, CARD_ACCOUNT_SIZE, CARD_PROOF_LEN, deriveAssetId, deriveNativeSolAssetId, IMT_SHARD_SIZE, ixCardPay, ixExecViaEscrowMasp, leafPagePda, memoPagePda,
  SUITE_1IN_UNION, vaultAuthPda,
} from "@audren-xyz/sdk";
import { blankWitness, b64, cardAccountData, CHAIN_ACCOUNTS, ledgerSync, post, rentInspector, rpcFetch, usedLedger } from "./fixtures.mjs";
import {
  BASE_FEE, directExit, ESCROW_SALT, heavyOpen, heavySettle, newKey, nf, PID, relayCard, relayVault, ROUTER_PROGRAM, routedGateway, routerAccounts, recipientAccountData, until, usdcAta,
  usdcCard, USDC, vaultAccountData,
} from "./relay-harness.mjs";

const NOW = 1_800_000_000_000;
const MINUTE = 60_000;
/** What the gateway holds for a token account it opens: the rent of the largest one it pays for. */
const ATA_RENT = BigInt(187 + 128) * 2_575n;
/** The gateway as one client reaches it. */
const as = (gw, clientAddress) => (req) => gw.handler(req, { clientAddress });
const answer = async (res) => { const body = await res.json(); return [res.status, body.error ?? body.status]; };
const exit = (gw, nfByte, { address = "198.51.100.1", recipient = gw.op.publicKey, id, ...ix } = {}) =>
  relayVault(as(gw, address), "exit", directExit(gw.op, { nfByte, recipient, ...ix }), id ? { operationId: id } : {});
const tapFrom = (gw, card, address = "198.51.100.1", extra = {}) => relayCard(as(gw, address), card.tap(), extra);
/** An executor that pays for uploads and then fails. */
const failing = (extra = {}) => async ({ onBroadcast }) => {
  onBroadcast("upload", false);
  onBroadcast("settlement", true);
  throw Object.assign(new Error("the settlement failed"), extra);
};
/** A shared store as a Durable Object is one: every call takes a turn of its own. */
const asyncStore = () => {
  const backing = new InMemoryCounterStore();
  return Object.fromEntries(["apply", "add", "subtract", "get", "set", ...(backing.getAll ? ["getAll"] : [])].map((m) => [m, async (...args) => {
    await new Promise((r) => setImmediate(r));
    const result = backing[m](...args);
    await new Promise((r) => setImmediate(r));
    return result;
  }]));
};

test("Requests that need the same read share it, a failure is not asked for again at once, and nobody waits for a read that was abandoned", async (t) => {
  t.mock.timers.enable({ apis: ["Date", "setTimeout"], now: NOW });
  const reads = new SharedReads({ capacity: 4, freshMs: () => 10_000, failureMs: 2_000 });
  const runs = [];
  const start = () => { const run = Promise.withResolvers(); runs.push(run); return run.promise; };
  const settled = () => new Promise((r) => setImmediate(r));

  const first = [reads.get("k", start), reads.get("k", start), reads.get("k", start)];
  await settled();
  assert.equal(runs.length, 1);
  runs[0].resolve("a");
  assert.deepEqual(await Promise.all(first), ["a", "a", "a"]);
  assert.equal(await reads.get("k", start), "a");
  t.mock.timers.tick(10_000);
  const second = [reads.get("k", start), reads.get("k", start)];
  await settled();
  runs[1].reject(new Error("down"));
  for (const r of await Promise.allSettled(second)) assert.equal(r.status, "rejected");
  await assert.rejects(reads.get("k", start), /down/);
  assert.equal(runs.length, 2, "the failure answers for a while");

  // The request that started this read is dropped, and the read with it.
  t.mock.timers.tick(2_000);
  void reads.get("k", start);
  const waiting = [reads.get("k", start), reads.get("k", start)];
  await settled();
  assert.equal(runs.length, 3);
  t.mock.timers.tick(5_000);
  await settled();
  assert.equal(runs.length, 4, "one of those that waited reads for all");
  runs[3].resolve("b");
  assert.deepEqual(await Promise.all(waiting), ["b", "b"]);
});

test("Health checks that arrive together cost one balance read, also when it fails", async () => {
  let balance = 0;
  let rent = 0;
  let down = false;
  const gw = routedGateway({
    policy: { inspector: rentInspector({ async getMinimumBalanceForRentExemption(space) { rent++; await new Promise((r) => setImmediate(r)); return BigInt(space + 128) * 2_575n; } }) },
    executor: { async getOperatorBalanceLamports() { balance++; await new Promise((r) => setImmediate(r)); if (down) throw new Error("RPC down"); return 5_000_000_000n; } },
  });
  const health = () => gw.handler(new Request("https://gw.test/v1/health"));
  assert.ok((await Promise.all(Array.from({ length: 50 }, health))).every((r) => r.status === 200));
  const alone = routedGateway({ policy: { inspector: rentInspector({ async getMinimumBalanceForRentExemption(space) { rent--; return BigInt(space + 128) * 2_575n; } }) } });
  await alone.handler(new Request("https://gw.test/v1/health"));
  assert.deepEqual([balance, rent], [1, 0], "fifty checks read what one reads");
  down = true;
  balance = 0;
  const broken = routedGateway({ executor: { getOperatorBalanceLamports: gw.executor.getOperatorBalanceLamports } });
  await Promise.all(Array.from({ length: 50 }, () => broken.handler(new Request("https://gw.test/v1/health"))));
  await broken.handler(new Request("https://gw.test/v1/health"));
  assert.equal(balance, 1);
});

test("Quotes for made-up mints do not use up the RPC calls everyone depends on", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: NOW });
  const looked = [];
  const inspector = rentInspector();
  const { inspectMint } = inspector;
  inspector.inspectMint = async (mint) => { looked.push(mint); return inspectMint(mint); };
  const quote = async (gw, mint, clientAddress) => answer(await gw.handler(post("/v1/quote", { operation: "exit", mint }), { clientAddress }));

  const charging = routedGateway({ pricingMode: "cost-recovery", policy: { inspector } });
  for (let i = 0; i < 30; i++) assert.deepEqual(await quote(charging, newKey(), "198.51.100.1"), [422, "UNPRICED_MINT"]);
  assert.equal(looked.length, 0, "a fee cannot be taken in it, whatever Solana says about it");
  assert.equal((await quote(charging, USDC, "198.51.100.1"))[0], 200);

  const free = routedGateway({ policy: { inspector } });
  looked.length = 0;
  const outcomes = [];
  for (let i = 0; i < 25; i++) outcomes.push((await quote(free, newKey(), "198.51.100.1")).join(" "));
  assert.deepEqual([outcomes.filter((o) => o.startsWith("200")).length, outcomes.at(-1)], [20, "429 RATE_LIMITED"]);
  assert.equal(looked.length, 20);
  assert.equal((await quote(free, USDC, "198.51.100.1"))[0], 200, "known tokens are quoted as before");
  assert.equal((await quote(free, newKey(), "198.51.100.2"))[0], 200, "and so are those of other clients");
  for (let i = 0; i < 100; i++) await quote(free, newKey(), `203.0.113.${i}`);
  assert.deepEqual(await quote(free, newKey(), "192.0.2.1"), [503, "UPSTREAM_BUSY"]);
  assert.ok(looked.length <= 102, `${looked.length} lookups`);
  assert.equal((await quote(free, WSOL_MINT, "192.0.2.1"))[0], 200);
  t.mock.timers.setTime(NOW + MINUTE);
  assert.equal((await quote(free, newKey(), "192.0.2.1"))[0], 200, "a new minute starts fresh");
  looked.length = 0;
  const popular = newKey();
  await Promise.all(Array.from({ length: 30 }, (_, i) => quote(free, popular, `192.0.2.${i + 1}`)));
  assert.equal(looked.length, 1, "one token many ask about is read once");
});

test("An IPv6 allocation is one client, however many of its addresses it uses, and its neighbours are not", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: NOW });
  // Failures before anyone in the network has to wait: in one /64, across the /64s of a /56, across the /56s of a /48.
  const widths = [
    [2, () => "2001:db8:1:1::1"],
    [6, (i) => `2001:db8:2:10${(i + 16).toString(16)}::1`],
    [16, (i) => `2001:db8:3:${(i + 16).toString(16)}00::1`],
  ];
  for (const [free, address] of widths) {
    const gw = routedGateway({ policy: { maxDailySponsoredLamports: 10_000_000_000n }, executor: { relayVault: failing() } });
    for (let i = 0; i <= free; i++) assert.equal((await exit(gw, i + 1, { address: address(i) })).status, 500, `failure ${i + 1}`);
    assert.deepEqual(await answer(await exit(gw, 0x70, { address: address(free + 1) })), [429, "CLIENT_COOLDOWN"], `after ${free + 1} failures`);
    assert.equal((await exit(gw, 0x71, { address: "2001:db8:4:1::1" })).status, 500, "another customer's relay runs");
  }
});

test("Every failure of relays that fail together counts, and makes their client wait as long as one after another", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: NOW });
  const waitAfter = async (stateStore, together) => {
    const gate = Promise.withResolvers();
    let running = 0;
    const gw = routedGateway({
      policy: { maxDailySponsoredLamports: 10_000_000_000n, stateStore },
      executor: { async relayVault(p) { running++; if (together) await gate.promise; return failing()(p); } },
    });
    const sent = [];
    for (let i = 0; i < 3; i++) { sent.push(exit(gw, 0x11 + i)); if (!together) await sent[i]; }
    if (together) { await until(() => running === 3); gate.resolve(); }
    assert.deepEqual((await Promise.all(sent)).map((r) => r.status), [500, 500, 500]);
    const res = await exit(gw, 0x20);
    return (await res.json()).details?.retryAfterMs;
  };
  assert.equal(await waitAfter(new InMemoryCounterStore(), false), MINUTE);
  assert.equal(await waitAfter(asyncStore(), true), MINUTE);
});

test("A settlement without a known outcome keeps its note locked until Solana has decided or can no longer take it", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: NOW });
  let status = { status: "not_found" };
  let height = 800;
  let relays = 0;
  const gw = routedGateway({
    policy: { maxDailySponsoredLamports: 10_000_000_000n },
    executor: {
      async relayVault({ onSettlementSigned }) {
        const finalSignature = `settlement${++relays}`;
        await onSettlementSigned({ signature: finalSignature, lastValidBlockHeight: height + 150 });
        return { status: "submitted", signatures: ["upload", finalSignature], finalSignature };
      },
      async checkSignatureStatus(_signature, lastValid) { return status.status === "not_found" ? { ...status, expired: height > lastValid } : status; },
    },
  });
  assert.deepEqual(await answer(await exit(gw, 0x21, { id: "op_first" })), [200, "submitted"]);
  const record = await (await gw.handler(new Request("https://gw.test/v1/operations/op_first"))).json();
  assert.deepEqual([record.pending, record.budget], [undefined, undefined], "what the gateway remembers about it is internal");
  assert.equal((await gw.handler(new Request(`https://gw.test/v1/operations/${encodeURIComponent("pending|note|21")}`))).status, 400);

  // The same note again, from anyone, with or without its operation id.
  const again = await exit(gw, 0x21, { address: "203.0.113.9" });
  const body = await again.json();
  assert.deepEqual([again.status, body.error, body.details], [409, "NULLIFIER_IN_FLIGHT", { status: "submitted", signature: "settlement1" }]);
  t.mock.timers.setTime(NOW + 100_000);
  height = 950;
  assert.deepEqual(await answer(await exit(gw, 0x21)), [409, "NULLIFIER_IN_FLIGHT"], "it may still land");
  assert.equal(relays, 1);

  // Its blockhash has run out: it cannot land any more. The operator paid for the upload, so the note waits like after any failure.
  height = 951;
  assert.deepEqual(await answer(await exit(gw, 0x21)), [429, "NULLIFIER_COOLDOWN"]);
  t.mock.timers.setTime(NOW + 100_000 + MINUTE);
  assert.deepEqual(await answer(await exit(gw, 0x21)), [200, "submitted"]);

  // This one lands. The next relay of the note finds that out by itself.
  status = { status: "confirmed", slot: 1_301 };
  gw.executor.relayVault = async () => { relays++; return { status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 5 }; };
  assert.equal((await exit(gw, 0x21)).status, 200, "nothing is locked any more; whether the note is spent the ledger tells");
  assert.equal(relays, 3);
});

test("A failure that is learned late counts like any other, once, and only a dropped settlement is not held against the client", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: NOW });
  const run = async (late) => {
    const gw = routedGateway({
      policy: { maxDailySponsoredLamports: 10_000_000_000n },
      executor: {
        async relayVault() { return { status: "submitted", signatures: ["upload", "s"], finalSignature: "s" }; },
        async checkSignatureStatus() { return late; },
      },
    });
    for (let i = 0; i < 3; i++) assert.equal((await exit(gw, 0x31 + i, { id: `op_${i}` })).status, 200);
    t.mock.timers.setTime(Date.now() + 900_000);
    const look = async (i) => (await gw.handler(new Request(`https://gw.test/v1/operations/op_${i}`))).json();
    for (let i = 0; i < 3; i++) for (const seen of await Promise.all([look(i), look(i), look(i)])) assert.equal(seen.status, "failed");
    const res = await exit(gw, 0x31);
    const note = await res.json();
    return [note.error, note.details?.retryAfterMs, (await answer(await exit(gw, 0x3f)))[1], await gw.policy.getDailySponsoredLamports("relay", NOW)];
  };
  const [note, wait, client] = await run({ status: "failed", slot: 7, programErrorCode: 7_112 });
  assert.deepEqual([note, wait, client], ["NULLIFIER_COOLDOWN", MINUTE, "CLIENT_COOLDOWN"]);
  assert.deepEqual((await run({ status: "not_found" })).slice(0, 3), ["NULLIFIER_COOLDOWN", MINUTE, "submitted"]);
  // F64: the executor marks a settlement that only lost a race for the ledger.
  assert.deepEqual((await run({ status: "failed", slot: 7, ledgerMoved: true })).slice(0, 3), [undefined, undefined, "submitted"]);
});

test("A settlement that failed only because the ledger moved costs budget and makes nobody wait", async () => {
  const gw = routedGateway({ executor: { relayVault: failing({ ledgerMoved: true }) } });
  for (let i = 0; i < 5; i++) assert.equal((await exit(gw, 0x41)).status, 500, "the same note may try again at once");
  assert.ok(await gw.policy.getDailySponsoredLamports("relay") >= 10n * BASE_FEE, "two transactions each");
  gw.executor.relayVault = failing();
  assert.equal((await exit(gw, 0x41)).status, 500);
  assert.deepEqual(await answer(await exit(gw, 0x41)), [429, "NULLIFIER_COOLDOWN"], "without the mark a failure counts");
});

test("Relays whose requests were dropped keep counting: the client can only have so many, and the slots come back", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: NOW });
  let running = 0;
  const gw = routedGateway({
    policy: { maxDailySponsoredLamports: 10_000_000_000n },
    executor: { relayVault() { running++; return new Promise(() => {}); }, relayCard() { running++; return new Promise(() => {}); } },
  });
  const drop = async (send) => { const before = running; const res = send(); await Promise.race([res, until(() => running > before)]); return running > before ? "running" : (await answer(await res))[1]; };
  // Four Vault slots, of which one client gets three at a time.
  const vault = [];
  for (let i = 0; i < 4; i++) vault.push(await drop(() => exit(gw, 0x51 + i)));
  assert.deepEqual(vault, ["running", "running", "running", "SLOTS_BUSY"]);
  assert.equal(await drop(() => exit(gw, 0x59, { address: "203.0.113.7" })), "running", "the last slot is somebody else's");
  // Sixteen Card slots, twelve for one client; but only eight of its relays may be open.
  const cards = [];
  for (let i = 0; i < 9; i++) cards.push(await drop(() => tapFrom(gw, usdcCard(gw.op))));
  assert.deepEqual(cards.slice(7), ["running", "TOO_MANY_OPEN_RELAYS"]);
  // Nobody gave the slots back. They return when no relay can still be using them.
  t.mock.timers.setTime(NOW + MINUTE);
  for (let i = 0; i < 12; i++) assert.equal(await drop(() => tapFrom(gw, usdcCard(gw.op), `203.0.113.${i}`)), "running");
  t.mock.timers.setTime(NOW + 900_001);
  assert.equal(await drop(() => tapFrom(gw, usdcCard(gw.op))), "running", "and after 15 minutes the client may go on");
});

test("Each relay whose end is never learned stops counting by itself, and takes no other with it", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: NOW });
  let sent = 0;
  const gw = routedGateway({ executor: {
    async relayVault() { const finalSignature = `settlement${sent++}`; return { status: "submitted", signatures: [finalSignature], finalSignature }; },
    async checkSignatureStatus(signature) { return signature === "settlement0" ? { status: "confirmed", slot: 7 } : { status: "not_found" }; },
  } });
  let nfByte = 1;
  const sendUntilRefused = async () => { for (let n = 0; ; n++) { const [, what] = await answer(await exit(gw, nfByte, { id: `op_open_${nfByte++}` })); if (what !== "submitted") return [n, what]; } };
  for (let i = 0; i < 7; i++) assert.equal((await answer(await exit(gw, nfByte, { id: `op_open_${nfByte++}` })))[1], "submitted");
  t.mock.timers.setTime(NOW + 14 * MINUTE);
  assert.deepEqual(await sendUntilRefused(), [1, "TOO_MANY_OPEN_RELAYS"], "the eighth is the last");
  t.mock.timers.setTime(NOW + 15 * MINUTE);
  assert.deepEqual(await sendUntilRefused(), [7, "TOO_MANY_OPEN_RELAYS"], "seven of them are over; the one of a minute ago is not");
  // The outcome of the very first one is learned now. It no longer counts, so nothing is taken off the others.
  await gw.handler(new Request("https://gw.test/v1/operations/op_open_1"));
  assert.deepEqual(await sendUntilRefused(), [0, "TOO_MANY_OPEN_RELAYS"]);
});

test("Card slots: one client leaves some for others, and a slot is lent for a minute unless it is renewed", () => {
  const pool = new ProofBufSlotAllocator({ programId: PID, feePayer: newKey(), maxConcurrentCard: 4 });
  const mine = [1, 2, 3].map(() => pool.leaseCard("me", NOW));
  assert.ok(mine.every(Boolean));
  assert.equal(pool.leaseCard("me", NOW), null);
  assert.ok(pool.leaseCard("you", NOW));
  assert.equal(pool.leaseCard("you", NOW + 1), null, "all are in use");
  pool.releaseCard(mine[0]);
  pool.releaseCard(mine[0]);
  assert.ok(pool.leaseCard("you", NOW + 1));
  assert.equal(pool.leaseCard("you", NOW + 1), null, "one given back twice is one");
  const again = pool.leaseCard("me", NOW + 60_000);
  assert.ok(again);
  pool.renewCard(again, NOW + 110_000);
  assert.deepEqual([1, 2, 3, 4].map(() => pool.leaseCard("you", NOW + 125_000) !== null), [true, true, true, false], "a renewed one is still in use");
  const single = new ProofBufSlotAllocator({ programId: PID, feePayer: newKey(), maxConcurrentCard: 1 });
  assert.equal(single.acquireCard(), true);
  assert.equal(single.acquireCard(), false);
  single.releaseCard();
  assert.equal(single.acquireCard(), true);
});

test("One client cannot use up the day's free taps with many Cards, and a holder of several Cards is not stopped", async () => {
  const budget = 40n * BASE_FEE;
  const gw = routedGateway({ policy: { dailyBudgets: { card: budget } } });
  const taps = [];
  // Each tap is another self-funded Card.
  for (let i = 0; i < 30; i++) taps.push((await answer(await tapFrom(gw, usdcCard(gw.op, { cardAta: newKey() })))).join(" "));
  assert.deepEqual([taps.filter((s) => s === "200 confirmed").length, taps.at(-1)], [10, "429 CLIENT_DAILY_LIMIT"]);
  assert.equal(await gw.policy.getDailySponsoredLamports("card"), budget / 4n);
  assert.equal((await tapFrom(gw, usdcCard(gw.op), "203.0.113.1")).status, 200, "everyone else still taps for free");
  const quoted = await gw.handler(post("/v1/quote", { operation: "card_pay", mint: USDC }), { clientAddress: "198.51.100.1" });
  assert.deepEqual(await answer(quoted), [429, "CLIENT_DAILY_LIMIT"], "nor is it quoted what it cannot have");

  // With the default budget: five Cards in one household, twenty taps each.
  const home = routedGateway();
  const cards = Array.from({ length: 5 }, () => usdcCard(home.op));
  for (let i = 0; i < 100; i++) assert.equal((await tapFrom(home, cards[i % 5])).status, 200);
});

test("The rent of token accounts opened for free has its own small allowance, for the day, a client and a Card", async () => {
  const opens = (gw, card, address) => tapFrom(gw, card, address, { ensureAtas: [card.recipientHint] });
  const budget = 64n * ATA_RENT;
  const gateway = () => routedGateway({ policy: { dailyBudgets: { card: budget } }, executor: { async findMissingAccounts(a) { return a; } } });
  const until429 = async (send) => { for (let n = 0; ; n++) { const [status, code] = await answer(await send(n)); if (status !== 200) return [n, status, code]; } };
  let gw = gateway();
  const card = usdcCard(gw.op);
  assert.deepEqual(await until429((n) => opens(gw, card, `203.0.113.${n}`)), [4, 429, "CARD_DAILY_LIMIT"]);
  assert.equal((await tapFrom(gw, card)).status, 200, "the Card still pays accounts that exist");
  gw = gateway();
  assert.deepEqual(await until429(() => opens(gw, usdcCard(gw.op))), [4, 429, "CLIENT_DAILY_LIMIT"]);
  gw = gateway();
  assert.deepEqual(await until429((n) => opens(gw, usdcCard(gw.op), `203.0.113.${n}`)), [16, 429, "DAILY_BUDGET_REACHED"]);
  assert.equal((await tapFrom(gw, usdcCard(gw.op))).status, 200, "three quarters of the budget are left for taps");
});

test("One client cannot use up what the operator pays for new ledger accounts in a day", async () => {
  // Every spend here is the first one in its nullifier shard, which the operator has to open.
  const shardRent = BigInt(IMT_SHARD_SIZE + 128) * 2_575n;
  const budget = 16n * shardRent;
  const gw = routedGateway({ policy: { dailyBudgets: { ledger: budget } }, sync: ledgerSync({ nfCount: 1 }) });
  const spend = (nfByte, address) => exit(gw, nfByte, { address, extra: { imtWit1: blankWitness(0) } });
  const until429 = async (from, address) => { for (let n = 0; ; n++) { const [status, code] = await answer(await spend(from + n, address(n))); if (status !== 200) return [n, status, code]; } };
  const [mine, status, code] = await until429(1, () => "198.51.100.1");
  assert.deepEqual([status, code], [429, "CLIENT_DAILY_LIMIT"]);
  assert.ok(mine >= 3 && mine <= 4, `${mine} of 16`);
  const [others] = await until429(50, (n) => `203.0.113.${n}`);
  assert.equal(mine + others, 12, "everybody else has the rest, but for the quarter that is kept for upkeep");
});

test("Every refusal that ends by itself says when, also in the header clients wait by", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: NOW + 25_000 });
  const gw = routedGateway({ policy: { maxRequestsPerMinute: 120 }, executor: { relayVault: failing() } });
  const quote = () => as(gw, "198.51.100.1")(post("/v1/quote", { operation: "card_pay", mint: newKey() }));
  let res;
  do res = await quote(); while (res.status === 200);
  assert.deepEqual([...(await answer(res)), res.headers.get("retry-after")], [429, "RATE_LIMITED", "35"], "mints nobody knows, looked up by one client");
  assert.equal((await exit(gw, 0x41, { address: "203.0.113.9" })).status >= 400, true);
  const again = await exit(gw, 0x41, { address: "203.0.113.9" });
  const wait = again.headers.get("retry-after");
  const { error, details } = await again.json();
  assert.deepEqual([again.status, error, wait], [429, "NULLIFIER_COOLDOWN", String(Math.ceil(details.retryAfterMs / 1_000))]);
});

test("A tap counts against its Card in the step that pays for it, also when its request is dropped", async () => {
  const gw = routedGateway({ policy: { maxDailySponsoredLamports: 10_000_000_000n, stateStore: asyncStore() }, executor: { relayCard: () => new Promise(() => {}) } });
  const card = usdcCard(gw.op);
  let day;
  const { apply } = gw.policy.state;
  gw.policy.state.apply = async (steps) => { day ??= steps.find((s) => s.key.startsWith("taps|"))?.key; return apply(steps); };
  void tapFrom(gw, card);
  await until(() => day !== undefined);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(await gw.policy.state.get(day), 1);
  assert.ok(await gw.policy.getDailySponsoredLamports("card") > 0n);
});

test("Made-up checkpoints cost no ledger reads of their own", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: NOW });
  let reads = 0;
  let pinned = false;
  const spent = new Set();
  const sync = usedLedger({ checkpointSeqs: [4] });
  const ledger = { ...sync, lastReadAgeMs: () => 2_000, async sync() { throw new Error("only reads that others share are allowed"); }, async syncWithTtl() { reads++; return sync.snapshot(); } };
  ledger.getForestSnapshotAt = (seq, opts) => (!opts?.useCheckpoint || seq === 4 || (pinned && reads > 1) ? sync.getForestSnapshotAt() : null);
  ledger.isNullifierSpent = (n) => spent.has(n[0]);
  const gw = routedGateway({ sync: ledger });
  const relay = async (nfByte, targetSeq) => { reads = 0; const res = await exit(gw, nfByte, { extra: { useCheckpoint: true, targetSeq } }); return [...(await answer(res)), reads]; };
  assert.deepEqual(await relay(0x61, 3), [422, "INVALID_PROOF", 1], "older than the newest pinned one, so it is not new");
  assert.deepEqual(await relay(0x61, 8 + 5_000), [422, "INVALID_PROOF", 1], "far behind the end of the ledger");
  assert.deepEqual(await relay(0x61, 8), [422, "INVALID_PROOF", 2], "it could be new: read once more, and it is not");
  spent.add(0x62);
  assert.deepEqual(await relay(0x62, 8), [409, "NULLIFIER_ALREADY_SPENT", 1]);
  pinned = true;
  assert.deepEqual(await relay(0x61, 8), [200, "confirmed", 2]);
});

test("A payout nobody could receive, or spend, is refused before the operator pays for the proof", async () => {
  const card = (state) => cardAccountData({ assetKind: ASSET_KIND.NATIVE_SOL, ...state });
  const audren = (size, magic) => ({ owner: PID, lamports: 1n, data: Object.assign(new Uint8Array(size), { ...new TextEncoder().encode(magic) }) });
  const memo = (required) => recipientAccountData({ tokenProgram: SPL_TOKEN_PROGRAM_ID, extensions: [[7, new Uint8Array(0)], [8, new Uint8Array([required])]] });
  const confidential = (plain) => recipientAccountData({ extensions: [[5, Object.assign(new Uint8Array(295), { 262: plain })]] });
  const other = newKey();
  const cases = [
    // [what it is, token payout, account, may be paid]
    ["a token account", true, recipientAccountData(), true],
    ["another token's account", true, recipientAccountData({ mint: WSOL_MINT }), false],
    ["a frozen account", true, recipientAccountData({ state: 2 }), false],
    ["an account nobody initialized", true, recipientAccountData({ state: 0 }), false],
    ["a wallet instead of a token account", true, { owner: SYSTEM_PROGRAM_ID, lamports: 1n, data: new Uint8Array(0) }, false],
    ["an account of the other token program", true, recipientAccountData({ tokenProgram: TOKEN_2022_PROGRAM_ID }), false],
    ["a mint", true, { owner: SPL_TOKEN_PROGRAM_ID, lamports: 1n, data: new Uint8Array(82) }, false],
    ["one that takes no transfer without a memo", true, memo(1), false],
    ["one that once did", true, memo(0), true],
    ["one that takes only confidential transfers", true, confidential(0), false],
    ["one that takes both", true, confidential(1), true],
    ["a wallet", false, { owner: SYSTEM_PROGRAM_ID, lamports: 1n, data: new Uint8Array(0) }, true],
    ["a new wallet", false, null, true],
    ["an account of some other program", false, { owner: other, lamports: 1n, data: new Uint8Array(9) }, true],
    ["a program", false, { owner: "BPFLoaderUpgradeab1e11111111111111111111111", lamports: 1n, data: new Uint8Array(36) }, false],
    ["an open Card", false, card({}), true],
    ["a closed Card", false, { ...card({}), data: Object.assign(card({}).data, new TextEncoder().encode("AUDRCDCL")) }, false],
    ["the pool", false, audren(256, "AUDRPOOL"), false],
    ["something of Audren's of a Card's size", false, audren(CARD_ACCOUNT_SIZE, "AUDRVLT2"), false],
  ];
  const gw = routedGateway();
  for (const [i, [what, token, account, ok]] of cases.entries()) {
    const recipient = newKey();
    if (account) CHAIN_ACCOUNTS.set(recipient, account);
    const [status, code] = await answer(await exit(gw, 0x80 + i, { token, recipient, address: `203.0.113.${i}` }));
    assert.deepEqual([status, code], ok ? [200, "confirmed"] : [422, "RECIPIENT_CANNOT_RECEIVE"], what);
  }
  const vault = { sol: vaultAuthPda(PID, 0, deriveNativeSolAssetId()).address, token: directExit(gw.op, { nfByte: 1, token: true, recipient: newKey() }).keys };
  for (const recipient of [vault.sol, "SysvarC1ock11111111111111111111111111111111", "SysvarRent111111111111111111111111111111111", PID]) {
    assert.deepEqual(await answer(await exit(gw, 0xa0, { recipient })), [422, "RECIPIENT_CANNOT_RECEIVE"], recipient);
  }
  const vaultTokenAccount = vault.token.find((k, i) => vault.token[i + 1]?.pubkey === USDC).pubkey;
  assert.deepEqual(await answer(await exit(gw, 0xa1, { token: true, recipient: vaultTokenAccount })), [422, "RECIPIENT_CANNOT_RECEIVE"], "the vault itself");
  const paid = cases.filter(([, , , ok]) => ok).length;
  assert.equal(gw.calls.vault, paid);
  assert.equal(await gw.policy.getDailySponsoredLamports("relay") > 0n, true);
});

test("Nobody can lock a stranger's swap ticket with a settlement that names wrong accounts", async () => {
  const gw = routedGateway();
  const routerIxData = new Uint8Array([1, 2, 3]);
  const build = (nfByte, extra) => heavySettle(gw.op, nfByte, { routerAccs: routerAccounts(nf(nfByte), 8), routerIxData, ...extra });
  const locks = [];
  const { apply } = gw.policy.state;
  gw.policy.state.apply = (steps) => { locks.push(...steps.filter((s) => s.op === "add" && s.key.startsWith("lock|ticket"))); return apply.call(gw.policy.state, steps); };
  const send = async (ix) => answer(await relayVault(as(gw, "198.51.100.1"), "heavy_settle", ix, { proofBase64: undefined }));
  const wrong = (index, change) => { const ix = build(0x91); ix.keys[index] = { ...ix.keys[index], ...change }; return ix; };
  for (const index of [1, 2, 3, 5, 6, 9, 10, 11, 12, 13]) {
    assert.deepEqual(await send(wrong(index, { pubkey: newKey() })), [400, "INVALID_SETTLEMENT_ACCOUNTS"], `account #${index}`);
  }
  for (const index of [1, 2, 3, 4, 5, 6, 10, 11, 12, 13, 16, 17]) {
    assert.deepEqual(await send(wrong(index, { isWritable: false })), [400, "INVALID_SETTLEMENT_ACCOUNTS"], `account #${index} read-only`);
  }
  for (const index of [7, 14]) assert.equal((await send(wrong(index, { pubkey: newKey() })))[0], 400, `mint #${index}`);
  for (const [index, page] of [[16, leafPagePda], [17, memoPagePda]]) {
    assert.deepEqual(await send(wrong(index, { pubkey: page(PID, 0, 7).address })), [409, "STALE_LEDGER_ACCOUNTS"], `page #${index}`);
  }
  const twoPages = build(0x92, { memoPage2: 1 });
  const bad = { ...twoPages, keys: twoPages.keys.map((k, i) => (i === 18 ? { ...k, pubkey: newKey() } : k)) };
  assert.deepEqual(await send(bad), [409, "STALE_LEDGER_ACCOUNTS"], "the second memo page");
  assert.deepEqual([locks.length, gw.calls.vault], [0, 0]);
  assert.deepEqual(await send(twoPages), [200, "confirmed"]);
  assert.deepEqual(await send(build(0x93)), [200, "confirmed"]);
});

test("A client whose settlements of strangers' tickets Solana keeps refusing has to wait, and the tickets do not", async () => {
  const refused = () => { throw new UpstreamError({ upstream: "rpc", method: "sendTransaction", kind: "rpc", rpcCode: -32_002, programErrorCode: 7_112 }); };
  const gw = routedGateway({ executor: { relayVault: async () => refused() } });
  const routerIxData = new Uint8Array([1, 2, 3]);
  const ix = heavySettle(gw.op, 0x95, { routerAccs: routerAccounts(nf(0x95), 8), routerIxData });
  const send = async (address) => answer(await relayVault(as(gw, address), "heavy_settle", ix, { proofBase64: undefined }));
  const codes = [];
  for (let i = 0; i < 10; i++) codes.push((await send("198.51.100.1"))[1]);
  assert.deepEqual([codes.filter((c) => c !== "CLIENT_COOLDOWN").length, codes.at(-1)], [9, "CLIENT_COOLDOWN"]);
  assert.equal(await gw.policy.getDailySponsoredLamports("relay"), 0n, "nothing was sent, so nothing was spent");
  gw.executor.relayVault = async () => ({ status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 5 });
  assert.deepEqual(await send("203.0.113.4"), [200, "confirmed"]);
});

/** Lets everything that waits for a store or a mocked call go on. */
const settle = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setImmediate(r)); };
const lookUp = async (gw, id) => (await gw.handler(new Request(`https://gw.test/v1/operations/${id}`))).json();
/** The sweep of proof accounts as another instance runs it, finding these on the chain. */
const sweeper = (op, address) => new SolanaRpcRelayExecutor({
  rpcUrl: "https://rpc.test", programId: PID, operatorSigner: op,
  fetch: rpcFetch({
    getProgramAccounts: (params) => (params[1].filters.some((f) => f.dataSize) ? [] : [{ pubkey: address, account: { data: ["", "base64"], owner: PID, lamports: 1 } }]),
    getLatestBlockhash: () => ({ value: { blockhash: WSOL_MINT } }),
    sendTransaction: () => "sig",
    getSignatureStatuses: () => ({ value: [{ slot: 5, err: null, confirmationStatus: "confirmed" }] }),
  }),
});
const LARGE_PROOF = { proofBase64: b64(new Uint8Array(14_000).fill(7)) };

test("A relay that was cut off frees its slot and the operator's balance within a minute, its note within three, and its proof account for the sweep", async (t) => {
  // Only the clock is mocked, so nothing is renewed: Cloudflare drops a request with all its timers.
  t.mock.timers.enable({ apis: ["Date"], now: NOW });
  let buffer;
  const gw = routedGateway({
    executor: {
      async getOperatorBalanceLamports() { return 70_000_000n; },
      relayVault({ bufferAddress, onBroadcast }) {
        if (buffer) { onBroadcast("settlement", true); return { status: "confirmed", signatures: ["settlement"], finalSignature: "settlement", slot: 9 }; }
        buffer = bufferAddress;
        onBroadcast("upload", false);
        return new Promise(() => {});
      },
    },
  });
  const relay = (nfByte, address, id) => relayVault(as(gw, address), "exit", directExit(gw.op, { nfByte, recipient: gw.op.publicKey }), { ...LARGE_PROOF, operationId: id });
  void relay(0xe1, "198.51.100.1", "cut-off");
  await until(() => buffer);
  assert.deepEqual(await answer(await relay(0xe2, "203.0.113.1", "other-relay-1")), [503, "SLOTS_BUSY"], "the balance carries one relay at a time");
  assert.equal((await lookUp(gw, "cut-off")).status, "in_progress");
  t.mock.timers.setTime(NOW + MINUTE);
  assert.deepEqual(await answer(await relay(0xe2, "203.0.113.1", "other-relay-2")), [200, "confirmed"]);
  // What was sent last can land for a while, so the note itself stays locked, and its proof account where it is.
  const sweep = sweeper(parseOperatorSecretKey("72".repeat(32)), buffer);
  assert.deepEqual(await answer(await relay(0xe1, "203.0.113.2", "other-relay-3")), [409, "NULLIFIER_IN_FLIGHT"]);
  t.mock.timers.setTime(NOW + 3 * MINUTE - 1_000);
  assert.deepEqual(await answer(await relay(0xe1, "203.0.113.2", "other-relay-4")), [409, "NULLIFIER_IN_FLIGHT"]);
  assert.equal((await sweep.sweepStaleProofAccounts(gw.policy.state)).kept, 1);
  t.mock.timers.setTime(NOW + 3 * MINUTE);
  assert.equal((await sweep.sweepStaleProofAccounts(gw.policy.state)).closed.length, 1);
  assert.equal((await lookUp(gw, "cut-off")).status, "failed");
  assert.deepEqual(await answer(await relay(0xe1, "203.0.113.2", "other-relay-5")), [200, "confirmed"]);
});

test("A relay that is slow but alive keeps its slot, its balance, its note and its proof account for as long as it runs", async (t) => {
  t.mock.timers.enable({ apis: ["Date", "setInterval"], now: NOW });
  let finish;
  let buffer;
  const gw = routedGateway({
    executor: {
      async getOperatorBalanceLamports() { return 70_000_000n; },
      relayVault({ bufferAddress, onBroadcast }) {
        buffer = bufferAddress;
        onBroadcast("upload", false);
        return new Promise((resolve) => { finish = resolve; });
      },
    },
  });
  const slow = relayVault(as(gw, "198.51.100.1"), "exit", directExit(gw.op, { nfByte: 0xe3, recipient: gw.op.publicKey }), { ...LARGE_PROOF, operationId: "slow" });
  await until(() => finish);
  const sweep = sweeper(parseOperatorSecretKey("72".repeat(32)), buffer);
  const claimed = await gw.policy.claimedBalanceLamports();
  assert.ok(claimed > 30_000_000n);
  for (let second = 10; second <= 600; second += 10) {
    t.mock.timers.tick(10_000);
    await settle();
    assert.equal(await gw.policy.claimedBalanceLamports(), claimed, `after ${second} s`);
    if (second % 60 !== 0) continue;
    assert.deepEqual(await answer(await relayVault(as(gw, "203.0.113.1"), "exit", directExit(gw.op, { nfByte: 0xe3, recipient: gw.op.publicKey }))), [409, "NULLIFIER_IN_FLIGHT"]);
    assert.deepEqual(await answer(await relayVault(as(gw, "203.0.113.1"), "exit", directExit(gw.op, { nfByte: 0xe4, recipient: gw.op.publicKey }), LARGE_PROOF)), [503, "SLOTS_BUSY"]);
    assert.equal((await sweep.sweepStaleProofAccounts(gw.policy.state)).kept, 1);
    assert.equal((await lookUp(gw, "slow")).status, "in_progress");
  }
  finish({ status: "confirmed", signatures: ["upload", "settlement"], finalSignature: "settlement", slot: 9 });
  assert.deepEqual(await answer(await slow), [200, "confirmed"]);
  assert.equal(await gw.policy.claimedBalanceLamports(), 0n);
  assert.equal((await lookUp(gw, "slow")).status, "confirmed");
});

test("A relay cut off after its settlement was sent keeps the note locked until that has landed or can no longer land", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: NOW });
  let sent = 0;
  let status = { status: "not_found" };
  let slot = 1_000n;
  // An executor that does not say up to which block its settlement is valid.
  const gw = routedGateway({
    executor: {
      async checkSignatureStatus() { return status; },
      async getSlot() { return slot; },
      relayVault({ onBroadcast }) { sent++; onBroadcast(`settlement-${sent}`, true); return new Promise(() => {}); },
    },
  });
  const spent = async () => gw.policy.getDailySponsoredLamports("relay");
  const cutOff = async (nfByte, id) => { const before = sent; void exit(gw, nfByte, { id }); await until(() => sent > before); await settle(); };

  await cutOff(0xe5, "dropped");
  assert.equal((await lookUp(gw, "dropped")).finalSignature, "settlement-1", "its signature is stored as soon as it is sent");
  t.mock.timers.setTime(NOW + 4 * MINUTE);
  assert.deepEqual(await answer(await exit(gw, 0xe5, { address: "203.0.113.1" })), [409, "NULLIFIER_IN_FLIGHT"], "past the lock's own time");
  t.mock.timers.setTime(NOW + 15 * MINUTE - 1);
  slot += 100_000n;
  assert.deepEqual(await answer(await exit(gw, 0xe5, { address: "203.0.113.1" })), [409, "NULLIFIER_IN_FLIGHT"], "slots do not tell");
  assert.equal(sent, 1);
  t.mock.timers.setTime(NOW + 15 * MINUTE);
  assert.deepEqual(await answer(await exit(gw, 0xe5, { address: "203.0.113.1" })), [429, "NULLIFIER_COOLDOWN"], "it cannot land any more, and cost the operator fees");
  assert.equal((await lookUp(gw, "dropped")).status, "failed");

  const before = await spent();
  await cutOff(0xe6, "landed");
  const held = (await spent()) - before;
  t.mock.timers.setTime(NOW + 19 * MINUTE);
  status = { status: "confirmed", slot: 1_200 };
  assert.equal((await lookUp(gw, "landed")).status, "confirmed");
  assert.ok((await spent()) - before < held, "and its hold shrinks to what it cost");
});

test("A relay refused because the operator's wallet is short asks for a sweep of proof accounts, once", async () => {
  const gw = routedGateway({ executor: { async getOperatorBalanceLamports() { return 1_000n; } } });
  assert.equal(await gw.policy.takeSweepRequest(), false);
  assert.deepEqual(await answer(await exit(gw, 0xe7)), [503, "OPERATOR_BALANCE_LOW"]);
  assert.deepEqual([await gw.policy.takeSweepRequest(), await gw.policy.takeSweepRequest()], [true, false]);
  assert.equal(await gw.policy.claimedBalanceLamports(), 0n);
});

/** `0x05 ExecViaEscrowMasp` from USDC to WSOL. */
const oneStepSwap = (gw, i) => {
  const nf1 = nf(0x51);
  nf1.set([i >> 8, i & 255], 30);
  const routerAccs = routerAccounts(nf1, 8);
  const ix = ixExecViaEscrowMasp({
    programId: PID, payer: gw.op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: 8, liveNextSeq: 8, liveNfCount: 1, nf1, imtWit1: blankWitness(0),
    swapInAmount: 50_000_000n, relayerFee: 0n, minOut: 1n, refundLeftover: false, srcAssetId: deriveAssetId(USDC, 6), srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: routerAccs[0].pubkey, escrowDstAta: routerAccs[1].pubkey, dstAssetId: deriveAssetId(WSOL_MINT, 9), dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: ROUTER_PROGRAM, routerAccs, routerIxData: new Uint8Array(8).fill(1), recBundle: new Uint8Array(146).fill(1), escrowSalt: ESCROW_SALT, memoPage1: 0, proofInline: new Uint8Array(0),
  });
  return { ix, escrows: [routerAccs[0].pubkey, routerAccs[1].pubkey] };
};

test("The escrow accounts of a one-step swap are paid back in its own transaction: they cost no budget and no fee, only balance while it runs", async () => {
  const escrows = new Set();
  const gw = routedGateway({ executor: { async findMissingAccounts(addresses) { return addresses.filter((a) => escrows.has(a)); } } });
  for (let i = 1; i <= 80; i++) {
    const swap = oneStepSwap(gw, i);
    swap.escrows.forEach((a) => escrows.add(a));
    assert.deepEqual(await answer(await relayVault(as(gw, `203.0.113.${i % 20}`), "escrow", swap.ix)), [200, "confirmed"], `swap ${i}`);
  }
  const terms = (operation, missingAtaCount) => gw.policy.checkRelay({ operation, suiteId: 1, feeAmount: 0n, missingAtaCount, proofBytes: 64, assetMints: [USDC] });
  const [plain, withEscrows] = [await terms("swap", 0), await terms("swap", 2)];
  assert.deepEqual([withEscrows.rent, withEscrows.sponsoredRent], [plain.rent, plain.sponsoredRent]);
  assert.equal(withEscrows.peakLamports - plain.peakLamports, 2n * ATA_RENT, "the wallet still has to front it");

  const charging = routedGateway({ pricingMode: "cost-recovery" });
  const quoted = async (operation, createEscrowAta) => BigInt((await charging.policy.quoteAsync({ operation, mint: USDC, nOut: 2, createEscrowAta })).quotedLamportsTotal);
  assert.equal(await quoted("swap", true), await quoted("swap", false));
  // The escrow of a two-step swap is paid back to whoever settles it, which may be somebody else.
  assert.ok((await quoted("heavy_swap", true)) - (await quoted("heavy_swap", false)) >= ATA_RENT);
});

test("The executor learns how many transactions are paid for, and counts a page it has to open late", async () => {
  const passed = [];
  let reserve = async () => {};
  const PAGE = { address: newKey(), space: 8_192 + 128 };
  const gw = routedGateway({
    policy: { dailyBudgets: { ledger: 30_000_000n } },
    executor: { async relayVault(p) { passed.push([p.kind, p.maxTxs]); await reserve(p); p.onBroadcast("settlement", true); return { status: "confirmed", signatures: ["settlement"], finalSignature: "settlement", slot: 9 }; } },
  });
  reserve = (p) => p.reserveLedgerAccount(PAGE);
  assert.deepEqual(await answer(await exit(gw, 0xe8)), [200, "confirmed"]);
  const counted = await gw.policy.getDailySponsoredLamports("ledger");
  assert.ok(counted > 0n);
  assert.deepEqual(await answer(await exit(gw, 0xe9)), [200, "confirmed"]);
  assert.equal(await gw.policy.getDailySponsoredLamports("ledger"), counted, "the same page is counted once");
  reserve = (p) => p.reserveLedgerAccount({ ...PAGE, address: newKey() });
  assert.deepEqual(await answer(await exit(gw, 0xea)), [429, "DAILY_BUDGET_REACHED"]);
  reserve = async () => {};
  const routerAccs = routerAccounts(nf(0xeb), 8);
  assert.equal((await relayVault(as(gw, "203.0.113.5"), "heavy_settle", heavySettle(gw.op, 0xeb, { routerAccs, routerIxData: new Uint8Array(8) }), { proofBase64: "" })).status, 200);
  assert.deepEqual(passed.map(([kind, max]) => [kind, Number.isInteger(max) && max >= 1]), [["exit", true], ["exit", true], ["exit", true], ["heavy_settle", true]]);
});

test("Relays leave the rent of a page in the ledger budget, so that an expired swap can still be refunded", async () => {
  const pageRent = BigInt(8_192 + 128) * 2_575n;
  const policy = routedGateway({ policy: { dailyBudgets: { ledger: 8n * pageRent } } }).policy;
  const open = (part) => policy.hold(newKey(), {
    part, txFee: BASE_FEE, maxTxs: 1, rent: 0n, repaid: 0n, ledgerCredit: 0n, peakLamports: 0n, ledgerOpens: [{ address: newKey(), lamports: pageRent }],
  });
  for (let i = 0; i < 6; i++) await open("relay");
  await assert.rejects(open("relay"), (err) => err.code === "DAILY_BUDGET_REACHED" && err.details.budget === "ledger");
  await open("ledger");
});

test("A client address that comes with a port is that client, not everybody whose proxy adds one", () => {
  for (const [raw, key] of [
    ["1.2.3.4:5678", "v4:1.2.3.4"], [" 1.2.3.4:5 ", "v4:1.2.3.4"], ["[2001:db8:1:2::1]:443", "v6:2001:db8:1:2"], ["::ffff:1.2.3.4:5678", "v4:1.2.3.4"], ["[::ffff:1.2.3.4]:5678", "v4:1.2.3.4"],
    ["2001:db8:1:2::1", "v6:2001:db8:1:2"], ["1.2.3.4:", "unknown"], ["1.2.3.4:567890", "unknown"], ["1.2.3.999:80", "unknown"], ["host:80", "unknown"],
  ]) assert.equal(rateLimitKeyForAddress(raw), key, raw);
});

test("With an unreadable SOL_PRICE_USD nothing is priced from it, whatever the oracle says, and SOL fees go on", async () => {
  const blockers = [];
  const solPriceUsd = envPositiveNumber("15O", "SOL_PRICE_USD", blockers);
  assert.deepEqual(blockers, ["SOL_PRICE_USD must be a positive number."]);
  assert.deepEqual([envPositiveNumber(undefined, "X", blockers), envPositiveNumber(" ", "X", blockers), envPositiveNumber("150", "X", blockers), blockers.length], [undefined, undefined, 150, 1]);
  const gw = routedGateway({ pricingMode: "cost-recovery", policy: { solPriceUsd, configBlockers: blockers, priceOracle: { async getUsdPrices() { return { [WSOL_MINT]: { priceUsd: 9_999, timestampMs: Date.now() } }; } } } });
  const quote = async (mint) => answer(await gw.handler(post("/v1/quote", { operation: "spend", mint })));
  assert.deepEqual(await quote(USDC), [503, "SOL_PRICE_UNAVAILABLE"]);
  assert.equal((await quote(SYSTEM_PROGRAM_ID))[0], 200);
});

test("A list of browser origins that names none allows none and says so", async () => {
  const gw = routedGateway({ policy: { corsOrigins: [] } });
  const get = (path, headers) => gw.handler(new Request(`https://gw.test${path}`, { headers }));
  const refused = await get("/v1/info", { origin: "https://app.example" });
  assert.deepEqual([...(await answer(refused)), refused.headers.get("access-control-allow-origin")], [403, "ORIGIN_NOT_ALLOWED", null]);
  assert.match((await (await get("/v1/health")).json()).blockers.join(), /CORS_ORIGINS names no origin/);
  assert.deepEqual(routedGateway().policy.config.corsOrigins, ["*"], "unset still means all");
});

test("Every error of the program is told with what happened to the funds and what to do next", () => {
  const codes = Object.values(AUDREN_ERROR);
  assert.ok(codes.includes(7_150) && codes.includes(7_151));
  const texts = codes.map((code) => {
    assert.equal(isAudrenProgramErrorCode(code), true, `${code}`);
    const text = settlementFailureText(code);
    assert.match(text, /^Nothing was settled by it and your funds are safe\. [A-Z].{30,}\.$/, `${code}`);
    return text;
  });
  assert.equal(new Set(texts).size, codes.length, "one of its own for each");
  assert.match(settlementFailureText(7_151), /again.*makes room first.*proof stays valid/);
  assert.match(settlementFailureText(7_150), /never changes to other keys.*long address/);
  // Numbers in the range that no error has, another program's error, and no number at all.
  for (const other of [7_100, 7_107, 7_123, 7_152, 1, -1, 7_101.5, "7101", null, undefined]) assert.equal(isAudrenProgramErrorCode(other), false, `${other}`);
  assert.match(settlementFailureText(undefined), /not an Audren program error/);
});

test("Every error code the gateway answers with is in the API description, with its one status", () => {
  const { description } = JSON.parse(readFileSync(new URL("../../../spec/openapi.json", import.meta.url), "utf8")).info;
  const listed = new Map();
  let status;
  for (const [, word] of description.split("**Error codes.**")[1].split("`PAYLOAD_TOO_LARGE` is a request body")[0].matchAll(/`([A-Z0-9_]+)`/g)) {
    if (/^\d{3}$/.test(word)) status = word;
    else listed.set(word, status);
  }
  const sources = ["../src/", "../../../node/src/", "../../../cloudflare/src/"].flatMap((dir) => {
    const url = new URL(dir, import.meta.url);
    return readdirSync(url).filter((f) => f.endsWith(".ts")).map((f) => readFileSync(new URL(f, url), "utf8"));
  }).join("\n");
  const used = [
    ...[...sources.matchAll(/(?:GatewayHttpError|super|refuse)\(\s*(?:(\d{3}),\s*)?"([A-Z][A-Z0-9_]+)"/g)].map((m) => [m[2], m[1]]),
    ...[...sources.matchAll(/(?:error: |usedUp\()"([A-Z][A-Z0-9_]+)"/g)].map((m) => [m[1]]),
  ];
  assert.ok(used.length > 100);
  assert.deepEqual([...new Set(used.filter(([code, at]) => !listed.has(code) || (at && listed.get(code) !== at)).map(([code, at]) => `${at ?? ""} ${code}`))], []);
  assert.deepEqual([...listed.keys()].filter((code) => !sources.includes(`"${code}"`)), [], "and none that it never gives");
});
