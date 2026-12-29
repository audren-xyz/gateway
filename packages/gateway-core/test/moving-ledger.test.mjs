// The ledger moves on while the operator is already paying for a relay: other spends make its witness stale
// and fill the pages it writes to. The relay is built again and sent again, within bounds, and when that is
// not enough it ends as nobody's fault.
import test from "node:test";
import assert from "node:assert/strict";
import {
  COMPACT_MEMO_PAGE_SIZE, CT_PAGE_SIZE, ctPagePda, IX_TAG, ixSpendMasp, LEAF_PAGE_SIZE, leafPagePda, MAGIC, MASP_POOL_SIZE, maspPoolPda,
  memoPagePda, nfPagePda, POOL_CONFIG_SIZE, poolConfigPda,
} from "@audren-xyz/sdk";
import {
  GatewayHttpError, InMemoryCounterStore, InMemoryOperationStore, inspectSerializedTransaction, LedgerContentionError, parseSettlementPlan, SUITE_1IN_UNION, verifySettlementAccounts, WSOL_MINT,
} from "../dist/index.js";
import { b64, OPEN_PAGES, post, usedLedger } from "./fixtures.mjs";
import {
  assetOf, atomicSwap, audrenIx, BASE_FEE, CHANGE_BACKUP, COMPACT_MEMO, DIGEST, heavyOpen, heavySettle, liveGateway, mockChain, nf, PID, relayVault, resumableSpend, routerAccounts, XWING_MAIL,
} from "./relay-harness.mjs";

const PAGE = { leaf: leafPagePda, memo: memoPagePda, ct: ctPagePda };
const PAGE_SIZE = { leaf: LEAF_PAGE_SIZE, memo: COMPACT_MEMO_PAGE_SIZE, ct: CT_PAGE_SIZE };
const OPEN_TAG = { leaf: 0x0b, memo: 0x08, ct: 0x07 };
const page = (kind, id) => PAGE[kind](PID, 0, id).address;
const account = (size, magic, u32s = {}, u16s = {}) => {
  const data = new Uint8Array(size);
  data.set(new TextEncoder().encode(magic));
  const view = new DataView(data.buffer);
  for (const [at, v] of Object.entries(u32s)) view.setUint32(Number(at), v, true);
  for (const [at, v] of Object.entries(u16s)) view.setUint16(Number(at), v, true);
  return { owner: PID, lamports: 1n, data };
};
const SETTLEMENTS = [0x04, 0x05, 0x0d, 0x14];

/**
 * A Solana with a ledger that other payments move on. Like the program, it refuses a settlement that names
 * other pages than the ones its outputs go to now, or whose witness is not the current one. `onTx(tag, chain)`
 * runs before each transaction is looked at.
 */
function movingChain({ notes, memos, mails, onTx = () => {}, slot = 1_000, ...start }) {
  const accounts = new Map();
  const chain = mockChain({ accounts });
  const { fetch } = chain;
  const ledger = { nextSeq: 8, memoPage: 0, memoCount: 8, ctPage: 0, witness: 1, closed: new Set(), ...start };
  chain.ledger = ledger;
  chain.refused = [];
  chain.failWith = new Map();
  chain.slot = slot;
  chain.move = (changes) => {
    Object.assign(ledger, changes);
    accounts.set(maspPoolPda(PID, 0).address, account(MASP_POOL_SIZE, MAGIC.POOL, { 16: ledger.nextSeq }));
    accounts.set(poolConfigPda(PID, 0).address, account(POOL_CONFIG_SIZE, MAGIC.CFG, { 160: ledger.memoPage, 164: ledger.ctPage }));
    for (const kind of ["leaf", "memo", "ct"]) {
      for (let id = 0; id < 6; id++) {
        // One that is closed does not exist yet: the mock's stand-in for an unknown account is not the program's.
        if (ledger.closed.has(`${kind}${id}`)) accounts.delete(page(kind, id));
        else accounts.set(page(kind, id), account(PAGE_SIZE[kind], MAGIC.LEAF, {}, { 16: kind === "memo" && id === ledger.memoPage ? ledger.memoCount : 0 }));
      }
    }
  };
  chain.move({});
  // Told apart by its first byte, and unlike anything else in these instructions.
  chain.witness = () => new Uint8Array(104).fill(0xa5).fill(ledger.witness, 0, 1);
  chain.pagesNow = () => {
    const leaf = ledger.nextSeq >>> 8;
    return [
      ...(notes > 0 ? [page("leaf", leaf)] : []),
      ...((ledger.nextSeq & 255) + notes > 256 ? [page("leaf", leaf + 1)] : []),
      ...(memos > 0 ? [page("memo", ledger.memoPage)] : []),
      ...(memos > 1 && ledger.memoCount + memos > 128 ? [page("memo", ledger.memoPage + 1)] : []),
      ...(mails > 0 ? [page("ct", ledger.ctPage)] : []),
    ];
  };
  /** The error the program gives this settlement now, if any. */
  const problem = (ix, entry) => {
    const named = ix.accounts;
    const pages = [0, 1, 2, 3, 4, 5].flatMap((id) => [page("leaf", id), page("memo", id), page("ct", id)]);
    const got = named.filter((a) => pages.includes(a));
    const want = chain.pagesNow();
    if (got.join() !== want.join()) return got[0] !== want[0] ? 7_134 : 7_142;
    const opened = entry.tx.instructions.filter((i) => i.programId === PID && Object.values(OPEN_TAG).includes(i.data[0])).map((i) => entry.tx.accountKeys[i.accountIndexes.at(-2)]);
    const closed = [...ledger.closed].map((k) => page(k.slice(0, -1), Number(k.at(-1))));
    if (want.some((p) => closed.includes(p) && !opened.includes(p))) return 7_104;
    if (!Buffer.from(ix.data).includes(Buffer.from(chain.witness()))) return 7_141;
    return undefined;
  };
  let blockhash = 0;
  chain.fetch = async (url, init) => {
    const { id, method, params } = JSON.parse(String(init.body));
    if (method === "getSlot") return Response.json({ jsonrpc: "2.0", id, result: chain.slot });
    // Every transaction gets a signature of its own.
    if (method === "getLatestBlockhash") return Response.json({ jsonrpc: "2.0", id, result: { value: { blockhash: ctPagePda(PID, 9, blockhash++).address } } });
    if (method === "getSignatureStatuses" && chain.failWith.has(params[0][0])) {
      const err = { InstructionError: [0, { Custom: chain.failWith.get(params[0][0]) }] };
      return Response.json({ jsonrpc: "2.0", id, result: { value: [{ slot: chain.slot, err, confirmationStatus: "confirmed" }] } });
    }
    if (method !== "sendTransaction") return fetch(url, init);
    const res = await fetch(url, init);
    const entry = chain.sent.at(-1);
    const tag = entry.tx.instructions.filter((i) => i.programId === PID).at(-1).data[0];
    await onTx(tag, chain, entry);
    const code = SETTLEMENTS.includes(tag) ? problem(audrenIx(entry, tag), entry) : undefined;
    if (code === undefined) return res;
    chain.refused.push(code);
    if (chain.landsAnyway) {
      chain.failWith.set(entry.tx.signature, code);
      return res;
    }
    chain.sent.pop();
    return Response.json({ jsonrpc: "2.0", id, error: { code: -32_002, message: "Transaction simulation failed", data: { err: { InstructionError: [0, { Custom: code }] } } } });
  };
  return chain;
}

/** The ledger as the router saw it when it accepted the request. */
const seen = (ledger = {}) => usedLedger({ ...ledger, pages: { ...OPEN_PAGES, nextLeafPageExists: true, nextMemoPageExists: true, ...ledger.pages } });
const gatewayOn = (chain, extra = {}) => liveGateway({ chain, sync: seen(), imt: { buildWitness: () => chain.witness() }, ...extra });

const transfer = (op, nfByte, { liveNextSeq = 8, ...extra } = {}) => ixSpendMasp({
  programId: PID, payer: op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, liveNextSeq, liveNfCount: 1, nf1: nf(nfByte), imtWit1: new Uint8Array(104),
  cmChg: DIGEST, cmBob: DIGEST, sb55: CHANGE_BACKUP, bobCh55: COMPACT_MEMO, memoPage1: 0, ...assetOf(false),
  proofBuf: { address: WSOL_MINT, autoClose: true }, proofInline: new Uint8Array(0), ...extra,
});
const BIG_PROOF = b64(new Uint8Array(15_103).fill(7));

const relay = (gw, body) => gw.handler(post("/v1/relay/vault", body));
const json = async (res) => ({ http: res.status, ...(await res.json()) });
const tagsSent = (chain) => chain.sent.map((e) => e.tx.instructions.filter((i) => i.programId === PID).at(-1).data[0]);

const routerIxData = new Uint8Array(8).fill(3);
/** Every kind of settlement that uploads a proof, with what it appends. */
const KINDS = {
  "0x04 transfer": { appends: { notes: 2, memos: 2, mails: 0 }, tag: 0x04, send: (gw) => relayVault(gw.handler, "spend", transfer(gw.op, 0x11), { proofBase64: BIG_PROOF }) },
  "0x04 with a mail": {
    appends: { notes: 2, memos: 1, mails: 1 }, tag: 0x04,
    send: (gw) => relayVault(gw.handler, "spend", transfer(gw.op, 0x12, { bobCh55: undefined, bobXwing: XWING_MAIL, ctPage: 0 }), { proofBase64: BIG_PROOF }),
  },
  "0x05 swap": { appends: { notes: 3, memos: 3, mails: 0 }, tag: 0x05, send: (gw) => relayVault(gw.handler, "escrow", atomicSwap(gw.op, 0x13), { proofBase64: BIG_PROOF }) },
  "0x0D open": {
    appends: { notes: 1, memos: 1, mails: 0 }, tag: 0x0d, pricingMode: "cost-recovery",
    async send(gw) {
      const routerAccs = routerAccounts(nf(0x14), 8);
      return relayVault(gw.handler, "heavy_open", heavyOpen(gw.op, 0x14, { routerAccs, routerIxData, relayerFee: 50_000_000n }), { proofBase64: BIG_PROOF });
    },
  },
  "0x14 with memos": { appends: { notes: 2, memos: 2, mails: 0 }, tag: 0x14, send: (gw) => relay(gw, resumableSpend(gw.op)) },
  "0x14 with a mail": { appends: { notes: 2, memos: 1, mails: 1 }, tag: 0x14, send: (gw) => relay(gw, resumableSpend(gw.op, { xwing: true })) },
};

test("A page that fills up while the proof is uploaded does not cost the relay: every kind of settlement moves to the next page", async (t) => {
  const moves = {
    "the leaf page is full": { nextSeq: 256 },
    "one place is left on the leaf page": { nextSeq: 255 },
    "the memo page is full": { memoPage: 1, memoCount: 0 },
    "one place is left on the memo page": { memoCount: 127 },
    "the mail page is full": { ctPage: 1 },
    "the nullifier's shard was written to": { witness: 2 },
    "all of it": { nextSeq: 511, memoPage: 2, memoCount: 127, ctPage: 3, witness: 9 },
  };
  for (const [kind, { appends, tag, send, pricingMode }] of Object.entries(KINDS)) {
    for (const [what, move] of Object.entries(moves)) {
      await t.test(`${kind}: ${what}`, async () => {
        let moved = false;
        // Another payment lands right behind this relay's first upload.
        const chain = movingChain({ ...appends, onTx: (_, c) => { if (!moved) { moved = true; c.move(move); } } });
        const gw = gatewayOn(chain, pricingMode ? { pricingMode } : {});
        const body = await json(await send(gw));
        assert.equal(body.http, 200, JSON.stringify(body));
        assert.deepEqual(chain.refused, [], "built once, from the ledger as it is after the upload");
        const settled = audrenIx(chain.sent.at(-1), tag);
        const pages = chain.pagesNow();
        assert.deepEqual(settled.accounts.filter((a) => pages.includes(a)), pages);
      });
    }
  }
});

test("A settlement that other payments get ahead of is built and sent again until it lands", async (t) => {
  for (const [kind, { appends, tag, send, pricingMode }] of Object.entries(KINDS)) {
    await t.test(kind, async () => {
      // Five times in a row another payment lands between the look at the ledger and the settlement.
      const moves = [{ witness: 2 }, { nextSeq: 256 }, { witness: 3 }, { memoPage: 1, memoCount: 0 }, { nextSeq: 511, memoCount: 127, ctPage: 1, witness: 4 }];
      let step = 0;
      const chain = movingChain({ ...appends, onTx: (sent, c) => { if (sent === tag && step < moves.length) c.move(moves[step++]); } });
      const gw = gatewayOn(chain, pricingMode ? { pricingMode } : {});
      const body = await json(await send(gw));
      assert.equal(body.http, 200, JSON.stringify(body));
      assert.equal(chain.refused.length, 5);
      assert.equal(tagsSent(chain).filter((x) => x === tag).length, 1, "the refused ones were never sent, and cost nothing");
      assert.equal(chain.sent.length, body.signatures.length);
    });
  }
});

test("A relay the ledger never lets through ends as nobody's fault, at a bounded cost, and leaves no proof account behind", async (t) => {
  for (const [kind, { appends, tag, send, pricingMode }] of Object.entries(KINDS)) {
    for (const lands of [false, true]) {
      await t.test(`${kind}, ${lands ? "each settlement lands and fails" : "each settlement is refused before it is sent"}`, async () => {
        const chain = movingChain({ ...appends, onTx: (sent, c) => { if (sent === tag) c.move({ witness: c.ledger.witness + 1 }); } });
        chain.landsAnyway = lands;
        const gw = gatewayOn(chain, pricingMode ? { pricingMode } : {});
        const { relayVault: run } = gw.executor;
        let thrown;
        gw.executor.relayVault = async (p) => { try { return await run.call(gw.executor, { ...p, maxTxs: undefined }); } catch (err) { thrown = err; throw err; } };
        const body = await json(await send(gw));
        assert.deepEqual([body.http, body.error], [409, "LEDGER_CONTENTION"], JSON.stringify(body));
        assert.match(body.message, /funds are safe/);
        assert.ok(thrown instanceof LedgerContentionError);
        assert.equal(thrown.ledgerMoved, true, "what the router tells it by");
        const settlements = tagsSent(chain).filter((x) => x === tag).length;
        assert.equal(settlements, lands ? 2 : 0, "two that cost a fee at most");
        assert.ok(chain.refused.length <= 8, "and a bounded number that cost nothing");
        assert.deepEqual(tagsSent(chain).slice(-(tag === 0x14 ? 2 : 1)), tag === 0x14 ? [IX_TAG.CloseProofState, IX_TAG.CloseProofBuf] : [IX_TAG.CloseProofBuf]);
      });
    }
  }
});

test("A settlement that lands and fails for a ledger that moved is nobody's fault, whenever the gateway learns of it", async () => {
  const { executor } = liveGateway();
  const statusOf = async (code) => {
    executor.rpc.call = async () => ({ value: [{ slot: 9, err: code === null ? null : { InstructionError: [2, { Custom: code }] }, confirmationStatus: "confirmed" }] });
    return executor.checkSignatureStatus("sig");
  };
  for (const code of [7_126, 7_134, 7_141, 7_142]) assert.deepEqual(await statusOf(code), { status: "failed", slot: 9, programErrorCode: code, ledgerMoved: true });
  for (const code of [7_101, 7_104, 7_124, 7_136, 1]) assert.equal((await statusOf(code)).ledgerMoved, undefined, `${code} can be the request's own doing`);
  assert.equal((await statusOf(null)).ledgerMoved, undefined);

  // Solana's preflight accepted it, so its witness was the current one then, even if the node that is asked next shows no change.
  for (const [failCode, ledgerMoved] of [[7_141, true], [7_134, true], [7_124, undefined]]) {
    const chain = mockChain();
    chain.failCode = failCode;
    chain.holdBack = (tx) => { if (audrenIx({ tx }, 0x04)) chain.failed.add(tx.signature); return false; };
    const gw = liveGateway({ chain });
    const { relayVault: run } = gw.executor;
    let thrown;
    gw.executor.relayVault = async (p) => { try { return await run.call(gw.executor, p); } catch (err) { thrown = err; throw err; } };
    const body = await json(await relayVault(gw.handler, "spend", transfer(gw.op, 0x51), { proofBase64: BIG_PROOF }));
    assert.deepEqual([body.error, thrown.ledgerMoved], ledgerMoved ? ["LEDGER_CONTENTION", true] : ["SETTLEMENT_FAILED", undefined]);
  }
});

test("A budget hold with room for more lets more settlements land, and never more than it covers", async () => {
  for (const [maxTxs, settlements] of [[undefined, 2], [6, 2], [11, 3], [60, 8]]) {
    const { appends } = KINDS["0x14 with memos"];
    const chain = movingChain({ ...appends, onTx: (sent, c) => { if (sent === 0x14) c.move({ witness: c.ledger.witness + 1 }); } });
    chain.landsAnyway = true;
    const gw = gatewayOn(chain);
    const { relayVault: run } = gw.executor;
    gw.executor.relayVault = (p) => run.call(gw.executor, { ...p, maxTxs });
    assert.equal((await json(await relay(gw, resumableSpend(gw.op)))).error, "LEDGER_CONTENTION");
    assert.equal(tagsSent(chain).filter((x) => x === 0x14).length, settlements);
    // Five uploads and `0x13`, the settlements, and the two that close the proof accounts.
    if (maxTxs >= 10) assert.ok(chain.sent.length <= maxTxs, `${chain.sent.length} of ${maxTxs}`);
  }
});

test("A settlement the program refuses while the ledger stands still is not put down to other payments", async () => {
  for (const code of [7_101, 7_124, 7_141]) {
    const chain = movingChain({ notes: 2, memos: 2, mails: 0 });
    const { fetch } = chain;
    chain.fetch = async (url, init) => {
      const { id, method, params } = JSON.parse(String(init.body));
      const isSettlement = method === "sendTransaction" && Buffer.from(params[0], "base64").includes(Buffer.from(nf(0x21))) ;
      if (!isSettlement) return fetch(url, init);
      return Response.json({ jsonrpc: "2.0", id, error: { code: -32_002, message: "Transaction simulation failed", data: { err: { InstructionError: [0, { Custom: code }] } } } });
    };
    const gw = gatewayOn(chain);
    const { relayVault: run } = gw.executor;
    let thrown;
    gw.executor.relayVault = async (p) => { try { return await run.call(gw.executor, p); } catch (err) { thrown = err; throw err; } };
    const body = await json(await relayVault(gw.handler, "spend", transfer(gw.op, 0x21), { proofBase64: BIG_PROOF }));
    assert.equal(body.http, 422, JSON.stringify(body));
    assert.notEqual(thrown.ledgerMoved, true, `a client cannot make ${code} look like bad luck`);
  }
});

test("A page that is needed only after the upload is opened inside the settlement when the budget can take its rent, and otherwise ends the relay with the reason", async () => {
  const run = async (reserve) => {
    const chain = movingChain({ notes: 2, memos: 2, mails: 0, onTx: (tag, c) => { if (tag === 0x13) c.move({ nextSeq: 256, closed: new Set(["leaf1"]) }); } });
    const gw = gatewayOn(chain);
    const { relayVault: execute } = gw.executor;
    gw.executor.relayVault = (p) => execute.call(gw.executor, { ...p, reserveLedgerAccount: reserve });
    return { chain, body: await json(await relay(gw, resumableSpend(gw.op))) };
  };
  const reserved = [];
  const opened = await run(async (a) => { reserved.push(a); });
  assert.equal(opened.body.http, 200, JSON.stringify(opened.body));
  assert.deepEqual(reserved, [{ address: page("leaf", 1), space: LEAF_PAGE_SIZE }], "counted once, before it is paid for");
  assert.equal(audrenIx(opened.chain.sent.at(-1), OPEN_TAG.leaf).accounts.includes(page("leaf", 1)), true);

  for (const [reserve, answer] of [
    [undefined, [409, "LEDGER_CONTENTION"]],
    [async () => { throw new GatewayHttpError(429, "DAILY_BUDGET_REACHED", "used up"); }, [429, "DAILY_BUDGET_REACHED"]],
  ]) {
    const { chain, body } = await run(reserve);
    assert.deepEqual([body.http, body.error], answer, JSON.stringify(body));
    assert.equal(tagsSent(chain).includes(0x14), false, "no rent is spent that nobody counted");
  }
});

test("A page nobody counted that is missing before the upload ends the relay while that is free", async () => {
  // The router saw page 0 with room; by the time the executor looks, the ledger is at the start of a page that is not open.
  const chain = movingChain({ notes: 2, memos: 2, mails: 0, nextSeq: 256, closed: new Set(["leaf1"]) });
  const gw = gatewayOn(chain);
  const { relayVault: execute } = gw.executor;
  gw.executor.relayVault = (p) => execute.call(gw.executor, { ...p, reserveLedgerAccount: undefined });
  const body = await json(await relay(gw, resumableSpend(gw.op)));
  assert.deepEqual([body.http, body.error], [409, "LEDGER_CONTENTION"]);
  assert.equal(chain.sent.length, 0);
});

test("The gateway decides how long the ProofState it pays for lives, and stops trying when it is about to expire", async () => {
  const ttlOf = (chain) => new DataView(Uint8Array.from(audrenIx(chain.sent.find((e) => audrenIx(e, 0x13)), 0x13).data).buffer).getBigUint64(13, true);
  for (const [asked, given] of [[1n, 1_500n], [600n, 1_500n], [3_000n, 3_000n], [3_600n, 3_600n]]) {
    const chain = movingChain({ notes: 2, memos: 2, mails: 0 });
    const gw = gatewayOn(chain);
    const body = await json(await relay(gw, resumableSpend(gw.op, { ttlSlots: asked })));
    assert.equal(body.http, 200, JSON.stringify(body));
    assert.equal(ttlOf(chain), given, `${asked} slots asked for`);
  }
  // `0x13` confirmed at slot 77 (as the mock says), so its account expires at 1,577.
  for (const [slot, sends] of [[1_500, 8], [1_560, 1]]) {
    const chain = movingChain({ notes: 2, memos: 2, mails: 0, slot, onTx: (sent, c) => { if (sent === 0x14) c.move({ witness: c.ledger.witness + 1 }); } });
    const gw = gatewayOn(chain);
    assert.equal((await json(await relay(gw, resumableSpend(gw.op)))).error, "LEDGER_CONTENTION");
    assert.equal(chain.refused.length, sends, `at slot ${slot}`);
  }
});

test("A direct settlement keeps room for the pages that can fill up while its proof is uploaded", async () => {
  // Both pages roll over at once and neither next page is open, so the settlement grows by two accounts and two instructions.
  const chain = movingChain({ notes: 2, memos: 2, mails: 0, onTx: (tag, c) => { if (tag === 0x09) c.move({ nextSeq: 255, memoCount: 127, closed: new Set(["leaf1", "memo1"]) }); } });
  const gw = gatewayOn(chain);
  const { relayVault: execute } = gw.executor;
  gw.executor.relayVault = (p) => execute.call(gw.executor, { ...p, reserveLedgerAccount: async () => {} });
  const body = await json(await relayVault(gw.handler, "spend", transfer(gw.op, 0x31), { proofBase64: BIG_PROOF }));
  assert.equal(body.http, 200, JSON.stringify(body));
  const settlement = chain.sent.at(-1);
  assert.ok(audrenIx(settlement, 0x04) && audrenIx(settlement, OPEN_TAG.leaf) && audrenIx(settlement, OPEN_TAG.memo));
  assert.ok(settlement.raw.length > 4_000 && settlement.raw.length <= 4_096, `${settlement.raw.length} bytes`);
});

test("A settlement that names any page but the ones the program accepts is refused before anything is paid for", async (t) => {
  const planOf = (kind, ix) => parseSettlementPlan({ kind, settlementIxBytes: ix.data, settlementAccounts: ix.keys, programId: PID, epoch: 0 });
  const check = (kind, ix, cursor) =>
    verifySettlementAccounts({ label: kind, layout: planOf(kind, ix).layout, accounts: ix.keys, programId: PID, epoch: 0, cursor: { nextSeq: 8, memoPageSeq: 0, ctPageSeq: 0, activeMemoCount: 8, ...cursor } });
  const stale = (e) => e.status === 409 && e.code === "STALE_LEDGER_ACCOUNTS" && /funds are safe/.test(e.message);
  const { op } = liveGateway();
  const routerAccs = routerAccounts(nf(0x42), 8);
  const swap = (memo2) => atomicSwap(op, 0x41, { extra: memo2 ? { memoPage2: 1 } : {} });
  const builders = {
    spend: ({ seq = 8, memo = 0, memo2 }) => transfer(op, 0x40, { liveNextSeq: seq, memoPage1: memo, ...(memo2 === undefined ? {} : { memoPage2: memo2 }) }),
    escrow: ({ seq = 8, memo = 0, memo2 }) => atomicSwap(op, 0x41, { liveNextSeq: seq, memoPage: memo, extra: memo2 === undefined ? {} : { memoPage2: memo2 } }),
    heavy_open: ({ seq = 8, memo = 0 }) => {
      const ix = heavyOpen(op, 0x42, { routerAccs, routerIxData, liveNextSeq: seq });
      return { ...ix, keys: ix.keys.map((k) => (k.pubkey === page("memo", 0) ? { ...k, pubkey: page("memo", memo) } : k)) };
    },
  };
  assert.ok(swap(true).keys.length === swap(false).keys.length + 1);
  for (const [kind, build] of Object.entries(builders)) {
    await t.test(kind, () => {
      check(kind, build({}), {});
      check(kind, build({ seq: 256 }), { nextSeq: 256 });
      assert.throws(() => check(kind, build({ seq: 256 }), { nextSeq: 200 }), stale, "the leaf page after the active one");
      assert.throws(() => check(kind, build({ memo: 1 }), {}), stale, "the memo page after the active one");
      if (kind === "heavy_open") return check(kind, build({ seq: 255 }), { nextSeq: 255, activeMemoCount: 127 }); // one note and one memo reach no second page
      check(kind, build({ seq: 255 }), { nextSeq: 255 });
      assert.throws(() => check(kind, build({ seq: 200 }), { nextSeq: 255 }), stale, "no second leaf page where one is needed");
      assert.throws(() => check(kind, build({ seq: 255 }), { nextSeq: 200 }), stale, "a second leaf page where none is needed");
      check(kind, build({ memo2: 1 }), { activeMemoCount: 127 });
      assert.throws(() => check(kind, build({}), { activeMemoCount: 127 }), stale, "no second memo page where one is needed");
    });
  }
  await t.test("the mail page after the active one", () => {
    const mail = (ctPage) => transfer(op, 0x43, { bobCh55: undefined, bobXwing: XWING_MAIL, ctPage });
    check("spend", mail(0), {});
    assert.throws(() => check("spend", mail(1), {}), stale);
  });
  await t.test("on the wire: nothing is sent", async () => {
    const chain = mockChain();
    const gw = liveGateway({ chain, sync: usedLedger({ nextSeq: 200 }) });
    for (const ix of [transfer(gw.op, 0x44, { liveNextSeq: 256 }), transfer(gw.op, 0x44, { memoPage1: 1 }), transfer(gw.op, 0x44, { liveNextSeq: 255 })]) {
      const body = await json(await relayVault(gw.handler, "spend", ix, { proofBase64: BIG_PROOF }));
      assert.deepEqual([body.http, body.error], [409, "STALE_LEDGER_ACCOUNTS"]);
    }
    assert.equal(chain.sent.length, 0);
  });
});

test("The nullifier page still follows the count the settlement is built against", async () => {
  const chain = movingChain({ notes: 2, memos: 2, mails: 0 });
  const gw = gatewayOn(chain);
  gw.executor.refreshWitness = async () => ({ wit1: chain.witness(), wit2: chain.witness(), nfCount: 511 });
  assert.equal((await json(await relay(gw, resumableSpend(gw.op)))).http, 200);
  const { accounts } = audrenIx(chain.sent.at(-1), 0x14);
  assert.deepEqual(accounts.slice(-2), [nfPagePda(PID, 0, 1).address, nfPagePda(PID, 0, 2).address]);
});

const PAGE_RENT = BigInt(LEAF_PAGE_SIZE + 128) * 2_575n;
const ledgerRent = (gw) => gw.policy.getDailySponsoredLamports("ledger");
/** Has the next page of leaves taken over, and nobody has opened it, once the settlement with `tag` is on its way for the first time. */
const rollsOver = (tag) => {
  let done = false;
  return (sent, c) => { if (sent === tag && !done) { done = true; c.move({ nextSeq: 256, closed: new Set(["leaf1"]) }); } };
};

test("Every settlement is stored before it is sent, also one that takes the place of another", async (t) => {
  const settle = {
    appends: { notes: 2, memos: 2, mails: 0 }, tag: 0x0e, once: true,
    send: (gw) => relayVault(gw.handler, "heavy_settle", heavySettle(gw.op, 0x15, { routerAccs: routerAccounts(nf(0x15), 8), routerIxData }), { proofBase64: "" }),
  };
  for (const [kind, { appends, tag, send, pricingMode, once }] of Object.entries({ ...KINDS, "0x0E settle": settle })) {
    await t.test(kind, async () => {
      let step = 0;
      const chain = movingChain({ ...appends, onTx: (sent, c) => { if (sent === tag && !once && step++ === 0) c.move({ witness: 2 }); } });
      chain.landsAnyway = true;
      const operations = new InMemoryOperationStore();
      const { set } = operations;
      const stored = new Set();
      operations.set = async (record) => {
        await new Promise((r) => setImmediate(r));
        if (record.pending?.attempts) record.pending.attempts.forEach((a) => stored.add(a.signature));
        return set.call(operations, record);
      };
      const { fetch } = chain;
      const settlements = [];
      chain.fetch = (url, init) => {
        const { method, params } = JSON.parse(String(init.body));
        if (method === "sendTransaction") {
          const tx = inspectSerializedTransaction(Buffer.from(params[0], "base64"));
          if (tx.instructions.some((ix) => ix.programId === PID && ix.data[0] === tag)) settlements.push([tx.signature, stored.has(tx.signature)]);
        }
        return fetch(url, init);
      };
      const body = await json(await send(gatewayOn(chain, { operations, ...(pricingMode ? { pricingMode } : {}) })));
      assert.equal(body.http, 200, JSON.stringify(body));
      assert.deepEqual(settlements.map(([, known]) => known), once ? [true] : [true, true]);
    });
  }
});

/** A relay whose first settlement fails because its page is full, cut off at `cut`, and a second instance of the gateway that shares its state. */
async function cutOffSecondTry(t, cut) {
  t.mock.timers.enable({ apis: ["Date"], now: 1_700_000_000_000 });
  const hung = [];
  t.after(() => hung.forEach((stop) => stop(new Error("cut off"))));
  const reached = Promise.withResolvers();
  const silence = () => { reached.resolve(); return new Promise((_, reject) => hung.push(reject)); };
  const chain = movingChain({ nextSeq: 254, notes: 2, memos: 2, mails: 0, onTx: rollsOver(0x14) });
  chain.landsAnyway = true;
  const { fetch } = chain;
  let counted = false;
  const settlements = () => tagsSent(chain).filter((x) => x === 0x14).length;
  chain.fetch = async (url, init) => {
    const { method, params } = JSON.parse(String(init.body));
    if (cut === "after its page is counted" && counted && method === "sendTransaction") return silence();
    if (cut !== "after it is sent" || method !== "sendTransaction") return fetch(url, init);
    const before = settlements();
    const res = await fetch(url, init);
    return before === 1 && settlements() === 2 ? silence() : res;
  };
  const sync = seen({ nextSeq: 254, pages: { leafPages: 1, nextLeafPageExists: false } });
  const shared = { sync, operations: new InMemoryOperationStore({ ttlMs: 24 * 3_600_000 }), policy: { stateStore: new InMemoryCounterStore() } };
  const gw = gatewayOn(chain, shared);
  const { extendHold } = gw.policy;
  gw.policy.extendHold = async (...args) => { const rent = await extendHold.apply(gw.policy, args); counted = true; if (cut === "after its page is counted") await silence(); return rent; };
  const body = { ...resumableSpend(gw.op, { liveNextSeq: 254 }), operationId: "op_second" };
  void relay(gw, body);
  await reached.promise;
  const held = await ledgerRent(gw);
  const other = gatewayOn({ ...chain, fetch }, shared);
  t.mock.timers.setTime(Date.now() + 181_000);
  const record = await json(await other.handler(new Request("https://gw.test/v1/operations/op_second")));
  return { chain, held, record, other, settlements };
}

test("A relay cut off after it replaced a failed settlement is reported by the last one, and pays for the page that one opened", async (t) => {
  const { chain, record, other, settlements } = await cutOffSecondTry(t, "after it is sent");
  assert.equal(settlements(), 2);
  assert.deepEqual([record.status, record.finalSignature], ["confirmed", chain.sent.at(-1).tx.signature], JSON.stringify(record));
  assert.equal(await ledgerRent(other), PAGE_RENT);
});

test("A relay cut off between counting a page and sending the settlement that opens it gives the page back", async (t) => {
  const { chain, record, held, other, settlements } = await cutOffSecondTry(t, "after its page is counted");
  assert.deepEqual([settlements(), held], [1, PAGE_RENT]);
  assert.deepEqual([record.status, record.finalSignature], ["failed", chain.sent.at(-1).tx.signature], JSON.stringify(record));
  assert.equal(await ledgerRent(other), 0n);
});

test("A relay pays only for the pages its own settlement opened, not for one that somebody else opened first", async () => {
  // The page is missing when the relay is priced, and there by the time its settlement is built.
  const chain = movingChain({ notes: 2, memos: 2, mails: 0, nextSeq: 256, closed: new Set(["leaf1"]), onTx: (_, c) => c.move({ closed: new Set() }) });
  const gw = gatewayOn(chain, { sync: seen({ nextSeq: 256, pages: { nextLeafPageExists: false } }) });
  const body = await json(await relayVault(gw.handler, "spend", transfer(gw.op, 0x41, { liveNextSeq: 256 }), { proofBase64: BIG_PROOF }));
  assert.equal(body.http, 200, JSON.stringify(body));
  assert.equal(audrenIx(chain.sent.at(-1), OPEN_TAG.leaf), undefined);
  assert.equal(await ledgerRent(gw), 0n);
  assert.equal(await gw.policy.getDailySponsoredLamports("relay"), BASE_FEE * BigInt(chain.sent.length), "and the fees");
});

test("A page the router did not know of is paid for by the budget and the wallet, or the relay is refused with the reason before anything is sent", async (t) => {
  const uploadRent = 32_000_000; // of the proof account, roughly
  for (const [what, options, lamports, answer] of [
    ["no budget", { policy: { dailyBudgets: { ledger: PAGE_RENT - 1n } } }, 5_000_000_000, [429, "DAILY_BUDGET_REACHED"]],
    // Enough for the relay, not for a page besides.
    ["no balance", {}, 46_000_000, [503, "OPERATOR_BALANCE_LOW"]],
  ]) {
    for (const when of ["before the upload", "after the first upload"]) {
      await t.test(`${what}, ${when}`, async () => {
        const full = { nextSeq: 256, closed: new Set(["leaf1"]) };
        const chain = movingChain({ notes: 2, memos: 2, mails: 0, ...(when === "before the upload" ? full : { onTx: (tag, c) => { if (tag === 0x09) c.move(full); } }) });
        const { fetch } = chain;
        chain.fetch = async (url, init) => {
          const { id, method } = JSON.parse(String(init.body));
          return method === "getBalance" ? Response.json({ jsonrpc: "2.0", id, result: { value: lamports - (chain.sent.length > 0 ? uploadRent : 0) } }) : fetch(url, init);
        };
        const gw = gatewayOn(chain, options);
        const body = await json(await relayVault(gw.handler, "spend", transfer(gw.op, 0x42), { proofBase64: BIG_PROOF }));
        assert.deepEqual([body.http, body.error], answer, JSON.stringify(body));
        assert.match(body.message, /funds are safe/);
        assert.equal(tagsSent(chain).includes(0x04), false);
        if (when === "before the upload") assert.equal(chain.sent.length, 0);
        assert.equal(await ledgerRent(gw), 0n, "nothing is kept for a page nobody opened");
      });
    }
  }
});

test("A proof that ran out while the relay was being prepared is refused before anything is sent", async () => {
  for (const [slot, answer] of [[1_100, [422, "PROOF_EXPIRES_TOO_SOON"]], [1_201, [422, "PROOF_EXPIRED"]]]) {
    const chain = movingChain({ notes: 2, memos: 2, mails: 0 });
    const gw = gatewayOn(chain);
    const { relayVault: execute } = gw.executor;
    gw.executor.relayVault = (p) => { chain.slot = slot; return execute.call(gw.executor, p); };
    const body = await json(await relayVault(gw.handler, "spend", transfer(gw.op, 0x43, { validUntilSlot: 1_200n }), { proofBase64: BIG_PROOF }));
    assert.deepEqual([body.http, body.error, chain.sent.length], [...answer, 0], JSON.stringify(body));
    assert.equal(await gw.policy.getDailySponsoredLamports("relay"), 0n);
  }
});

test("A proof is not uploaded once the node that gives out the blockhash is past its deadline, whatever another one said", async (t) => {
  for (const [how, send] of Object.entries({
    "in one stage": (gw, validUntilSlot) => relayVault(gw.handler, "spend", transfer(gw.op, 0x44, { validUntilSlot }), { proofBase64: BIG_PROOF }),
    "in two stages": (gw, validUntilSlot) => gw.handler(post("/v1/relay/vault", resumableSpend(gw.op, { validUntilSlot }))),
  })) {
    await t.test(how, async () => {
      const chain = mockChain();
      chain.blockhashSlot = 1_201;
      const gw = liveGateway({ chain });
      const body = await json(await send(gw, 1_200n));
      assert.deepEqual([body.http, body.error, chain.sent.length], [422, "PROOF_EXPIRED", 0], JSON.stringify(body));
      assert.equal(await gw.policy.getDailySponsoredLamports("relay"), 0n);
      assert.equal((await json(await send(gw, 5_000n))).status, "confirmed");
    });
  }
});
