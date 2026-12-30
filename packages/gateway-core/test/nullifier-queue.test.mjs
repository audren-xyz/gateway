// Spends that race each other in one nullifier shard, from the request to the program: the real executor, the real
// ledger mirror, and shard accounts that change as the program changes them.
import test from "node:test";
import assert from "node:assert/strict";
import { CU_LIMITS, IMT_DEPTH, IMT_RING, IMT_SHARDS, imtShardOf, imtWitnessLen, IX_TAG } from "@audren-xyz/sdk";
import { FOLD_FROM, GmaSyncEngine, inspectSerializedTransaction, parseSettlementPlan, SUITE_1IN_UNION, SUITE_2IN_UNION, SYSTEM_PROGRAM_ID } from "../dist/index.js";
import { ProgramError } from "./onchain-shard.mjs";
import {
  atomicSwap, audrenIx, BASE_FEE, BIG_PROOF, directExit, heavyOpen, liveGateway, mockChain, newKey, nf, PID, preflightError, relayVault, resumableSpend, routerAccounts, transfer, usdcAta,
} from "./relay-harness.mjs";
import { post } from "./fixtures.mjs";
import { nullifier, SimulatedLedger } from "./simulated-ledger.mjs";

const KIND_OF = { 0x04: "spend", 0x05: "escrow", 0x0d: "heavy_open", 0x14: "resumable_spend" };
const FOLD = IX_TAG.FoldNullifiers;

let made = 0;
/** `count` nullifiers of other people in `shard`, unlike those of any other call. */
const foreign = (count, shard) => Array.from({ length: count }, () => nullifier(`other-${made++}`, shard));

/** Spends in each shard before a test begins, so that a few dozen more make its tree only one level deeper. */
const USED = 200;

/**
 * A gateway on a Solana that keeps the shards of `ledger`, with `used` spends in those that `spends` belong to. `onTx(tag, ledger)` runs before each transaction is executed.
 * `log` holds what became of each settlement and fold: its tag, or the program's error for one that was refused.
 */
function racing(spends, { used = USED, onTx = () => {}, onCall, landsAnyway = false, ...options } = {}) {
  const ledger = new SimulatedLedger();
  ledger.addNotes(8).addMemos(8);
  for (const nullifierOf of spends) ledger.spend(...foreign(used, imtShardOf(nullifierOf)));
  const dataOf = (address) => ledger.accountOf.get(address)?.();
  const shards = new Set(Array.from({ length: IMT_SHARDS }, (_, id) => ledger.addrs.imtShardPda(id).address));
  const chain = mockChain({
    accounts: { get: (address) => { const data = dataOf(address); return data ? { owner: PID, lamports: 1n, data } : undefined; } },
    missing: { has: (address) => shards.has(address) && !dataOf(address) },
  });
  chain.log = [];
  const execute = (tx, tag) => {
    if (tag === FOLD) {
      for (const ix of tx.instructions.filter((i) => i.programId === PID)) {
        ledger.runFold({ data: Uint8Array.from(ix.data), keys: ix.accountIndexes.map((i) => ({ pubkey: tx.accountKeys[i], isWritable: true })) });
      }
      return;
    }
    const { data, accounts } = audrenIx({ tx }, tag);
    const bytes = Uint8Array.from(data);
    const keys = accounts.map((pubkey) => ({ pubkey, isSigner: false, isWritable: true }));
    const start = chain.sent.map((sent) => audrenIx(sent, IX_TAG.StartResumableSpend)).findLast(Boolean);
    const { nf1, nf2, offsets: { imtWit1Start: at, imtWit1Len, imtWit2Len } } = parseSettlementPlan({
      kind: KIND_OF[tag], settlementIxBytes: bytes, settlementAccounts: keys, programId: PID, epoch: 0,
      ...(start ? { startIxBytes: Uint8Array.from(start.data), startAccounts: start.accounts.map((pubkey) => ({ pubkey, isSigner: false, isWritable: true })) } : {}),
    });
    const second = at + imtWit1Len;
    ledger.settle([[nf1, bytes.slice(at, second)], ...(nf2 ? [[nf2, bytes.slice(second, second + imtWit2Len)]] : [])]);
  };
  let blockhash = 1_000;
  const { fetch } = chain;
  chain.fetch = async (url, init) => {
    const { id, method, params } = JSON.parse(String(init.body));
    // Every transaction gets a signature of its own.
    if (method === "getLatestBlockhash") return Response.json({ jsonrpc: "2.0", id, result: { value: { blockhash: ledger.addrs.leafPagePda(blockhash++).address } } });
    if (method !== "sendTransaction") return fetch(url, init);
    const tx = inspectSerializedTransaction(Uint8Array.from(Buffer.from(params[0], "base64")));
    const tag = tx.instructions.filter((i) => i.programId === PID).at(-1).data[0];
    try {
      await onTx(tag, ledger);
      if (tag !== FOLD && !KIND_OF[tag]) return fetch(url, init);
      execute(tx, tag);
      chain.log.push(tag);
    } catch (err) {
      if (!(err instanceof ProgramError)) {
        chain.log.push(String(err)); // a mistake in this file, which the gateway would take for a lost answer
        throw err;
      }
      chain.log.push(err.code);
      if (!landsAnyway) return Response.json({ jsonrpc: "2.0", id, error: preflightError(err.code) });
      chain.failCode = err.code;
      chain.failed.add(tx.signature);
    }
    return fetch(url, init);
  };
  const sync = new GmaSyncEngine(ledger.provider({ onCall: (_n, keys) => onCall?.(keys, ledger) }), ledger.addrs, { cluster: "mainnet-beta" });
  return { ...liveGateway({ chain, sync, refreshWitness: (nullifiers, minContextSlot) => sync.freshWitnesses(nullifiers, minContextSlot), ...options }), ledger, sync };
}
const answer = async (res) => { const body = await res.json(); return { got: [res.status, body.error ?? body.status], body }; };

/** Every kind of settlement that spends, with the nullifiers it spends. */
const routerIxData = new Uint8Array(8).fill(3);
const KINDS = {
  "0x04 transfer": { tag: 0x04, spends: [nf(0x11)], send: (gw) => relayVault(gw.handler, "spend", transfer(gw.op, 0x11), { proofBase64: BIG_PROOF }) },
  "0x05 swap": { tag: 0x05, spends: [nf(0x13)], send: (gw) => relayVault(gw.handler, "escrow", atomicSwap(gw.op, 0x13), { proofBase64: BIG_PROOF }) },
  "0x0D open": {
    tag: 0x0d, spends: [nf(0x14)], pricingMode: "cost-recovery",
    send: (gw) => relayVault(gw.handler, "heavy_open", heavyOpen(gw.op, 0x14, { routerAccs: routerAccounts(nf(0x14), 8), routerIxData, relayerFee: 50_000_000n }), { proofBase64: BIG_PROOF }),
  },
  "0x14 of two notes": { tag: 0x14, spends: [nf(0x71), nf(0x72)], send: async (gw) => gw.handler(post("/v1/relay/vault", resumableSpend(gw.op))) },
};

/** The folds of each transaction that carries any, which must hold nothing else: `[shard, nullifiers]` pairs, and the compute units it asks for. */
const foldsIn = (chain) => chain.sent.filter((entry) => audrenIx(entry, FOLD)).map(({ tx }) => {
  const own = tx.instructions.filter((i) => i.programId === PID);
  assert.ok(own.every((i) => i.data[0] === FOLD), "a fold is never bundled with a settlement");
  return { folds: own.map(({ data }) => [data[5], data[6]]), units: tx.computeUnitLimit };
});

test("When many wait in a shard they are folded before a settlement that spends there, in a transaction of its own, and otherwise there is no fold", async (t) => {
  for (const [kind, { tag, spends, send, pricingMode }] of Object.entries(KINDS)) {
    await t.test(kind, async () => {
      const quiet = racing(spends, { pricingMode });
      quiet.ledger.race(...foreign(FOLD_FROM + 1, (imtShardOf(spends[0]) + 7) % IMT_SHARDS));
      for (const spend of spends) quiet.ledger.race(...foreign(FOLD_FROM, imtShardOf(spend)));
      assert.deepEqual((await answer(await send(quiet))).got, [200, "confirmed"]);
      assert.deepEqual(quiet.chain.log, [tag], "neither one less than that nor what waits in another shard");
      for (const spend of spends) assert.equal(await isSpent(quiet, spend), true);

      const busy = racing(spends, { pricingMode });
      for (const spend of spends) busy.ledger.race(...foreign(FOLD_FROM + 1, imtShardOf(spend)));
      const { got, body } = await answer(await send(busy));
      assert.deepEqual(got, [200, "confirmed"], JSON.stringify(body));
      assert.deepEqual(busy.chain.log, [FOLD, tag]);
      const [{ folds, units }, ...others] = foldsIn(busy.chain);
      const moved = folds.reduce((sum, [, n]) => sum + n, 0);
      assert.deepEqual([others.length, folds[0][0], moved, units], [0, imtShardOf(spends[0]), 11, 11 * CU_LIMITS.FOLD_NULLIFIERS], "as many as one transaction holds");
      const { folded, claimed } = busy.ledger.shards.get(imtShardOf(spends[0]));
      assert.deepEqual([folded, claimed], [USED + 1 + folds[0][1], USED + FOLD_FROM + 2]);
      assert.equal(body.signatures.length, busy.chain.sent.length, "the client sees the fold's transaction like any other");
    });
  }
});

const foldAll = (ledger, id) => { const witnesses = ledger.imt.shards[id].foldWitnesses(IMT_RING); if (witnesses.length > 0) ledger.fold(id, witnesses); };
const isSpent = async ({ sync }, spend) => { sync.ledgerChanged(); await sync.sync(); return sync.isNullifierSpent(spend); };
/** Runs `move(ledger, n)` just before the `n`th time the settlement with `tag` is executed. */
const before = (tag, move) => { let n = 0; return (sent, ledger) => { if (sent === tag) move(ledger, ++n); }; };
const TRANSFER = KINDS["0x04 transfer"];
const SHARD = imtShardOf(TRANSFER.spends[0]);

/** That a relay which did not go through is held against neither the note nor the client: the same request goes out again at once. */
async function nothingHeldAgainst(gw, spends, send) {
  for (const spend of spends) assert.equal(await gw.policy.state.get(`wait|note|${Buffer.from(spend).toString("hex")}`), 0, "no cooldown for the note");
  assert.deepEqual((await answer(await send(gw))).got, [200, "confirmed"], "the same request again, at once");
}

test("A fold costs each spend it is made for less than the margin in its quote", async () => {
  const { handler } = liveGateway({ pricingMode: "cost-recovery", policy: { marginBps: undefined } });
  const at = { mint: SYSTEM_PROGRAM_ID, suiteId: SUITE_1IN_UNION };
  for (const [spends, scope] of [[1, { ...at, operation: "exit" }], [1, { ...at, operation: "spend", nOut: 1 }], [1, { ...at, operation: "swap", nOut: 1 }],
    [1, { ...at, operation: "heavy_swap", nOut: 1 }], [2, { ...at, operation: "spend", nOut: 1, isResumable: true, suiteId: SUITE_2IN_UNION }]]) {
    const quote = await (await handler(post("/v1/quote", scope))).json();
    const costs = [quote.baseFeeLamports, quote.amortizedLedgerRentLamports, quote.amortizedKemRentLamports, quote.ataCreationRentLamports, quote.escrowTicketRentLamports, quote.ledgerOpenRentLamports];
    const margin = Number(quote.quotedLamportsTotal) - costs.reduce((sum, cost) => sum + Number(cost), 0);
    assert.ok(margin >= (2 * spends * Number(BASE_FEE)) / 3, `${scope.operation}: ${margin} lamports, twice over`);
  }
  const { executor } = liveGateway();
  const deepest = new Uint8Array(imtWitnessLen(2 ** IMT_DEPTH - 1));
  new DataView(deepest.buffer).setUint32(72, 2 ** IMT_DEPTH - 1 - FOLD_FROM, true);
  const full = { claimed: () => 2 ** IMT_DEPTH - 1, pending: Array(FOLD_FROM).fill(nf(1)), foldWitnesses: (max) => Array(Math.min(max, FOLD_FROM)).fill(deepest) };
  assert.equal(executor.foldIxs(new Map([[1, full]]), FOLD_FROM).ixs[0].data[6], 3, "a third of a transaction each, in the deepest tree there can be");
  // And that is all it costs: a hundred spends that queue up in one shard, whose tree takes 11 to a transaction.
  const gw = racing(TRANSFER.spends);
  gw.ledger.race(...foreign(2, SHARD));
  const mine = Array.from({ length: 100 }, (_, i) => Uint8Array.from(nf(0x11), (byte, at) => (at === 31 ? i : byte)));
  const { shards } = gw.ledger;
  for (const spend of mine) {
    const { witnesses, shards: seen } = await gw.sync.freshWitnesses([spend]);
    const { ixs } = gw.executor.foldIxs(seen, FOLD_FROM);
    for (const ix of ixs) { gw.ledger.runFold(ix); gw.chain.log.push(FOLD); }
    gw.ledger.settle([[spend, ixs.length > 0 ? (await gw.sync.freshWitnesses([spend])).witnesses[0] : witnesses[0]]]);
  }
  assert.ok(shards.get(SHARD).claimed >= USED + 100);
  assert.ok(gw.chain.log.length <= Math.ceil(100 / 11), `${gw.chain.log.length} folds`);
});

/** A payout of a whole note: nothing in it leaves room that a longer witness could take. */
const EXIT = {
  tag: 0x04, spends: [nf(0x11)],
  send: (gw) => relayVault(gw.handler, "exit", directExit(gw.op, { nfByte: 0x11, token: true, recipient: usdcAta(newKey()) }), { proofBase64: BIG_PROOF }),
};

test("In a small shard, whose tree a fold makes several levels deeper, the settlement behind the fold still fits its transaction", async (t) => {
  for (const [kind, { tag, spends, send, pricingMode }] of Object.entries({ ...KINDS, "0x04 exit": EXIT })) {
    for (const [used, waiting] of [[1, FOLD_FROM], [2, 20], [5, IMT_RING - 1]]) {
      await t.test(`${kind}: ${used + 1} in the tree, ${waiting} waiting`, async () => {
        const gw = racing(spends, { used, pricingMode });
        for (const spend of spends) gw.ledger.race(...foreign(waiting + 1, imtShardOf(spend)));
        const { got, body } = await answer(await send(gw));
        assert.deepEqual(got, [200, "confirmed"], JSON.stringify(body));
        assert.deepEqual(gw.chain.log, [FOLD, tag]);
      });
    }
  }
});

test("In a small shard the settlement still fits its transaction after other spends made the tree several levels deeper during the upload", async (t) => {
  for (const [kind, { tag, spends, send, pricingMode }] of Object.entries({ ...KINDS, "0x04 exit": EXIT })) {
    for (const [used, more] of [[0, 1], [1, 3], [2, 6], [3, 13], [1, IMT_RING], [31, IMT_RING]]) {
      await t.test(`${kind}: ${used} spent before, ${more} during the upload`, async () => {
        let uploading = true;
        const gw = racing(spends, {
          used, pricingMode,
          onTx: (now, ledger) => {
            if (now !== IX_TAG.WriteProofChunk || !uploading) return;
            uploading = false;
            for (const spend of spends) ledger.spend(...foreign(more, imtShardOf(spend)));
          },
        });
        const { got, body } = await answer(await send(gw));
        assert.deepEqual(got, [200, "confirmed"], JSON.stringify(body));
        assert.deepEqual([uploading, ...gw.chain.log], [false, tag]);
        assert.ok(gw.chain.sent.every(({ raw }) => raw.length <= 4_096));
      });
    }
  }
});

test("A settlement that no longer fits because its shard grew by several levels during the upload is held against nobody", async () => {
  let grown = false;
  const gw = racing(TRANSFER.spends, {
    used: 1,
    onTx: (tag, ledger) => {
      if (tag !== IX_TAG.WriteProofChunk || grown) return;
      grown = true;
      ledger.spend(...foreign(1_200, SHARD));
    },
  });
  const { got, body } = await answer(await TRANSFER.send(gw));
  assert.deepEqual(got, [409, "LEDGER_CONTENTION"], JSON.stringify(body));
  assert.match(body.message, /not spent and your funds are safe/);
  assert.deepEqual(gw.chain.log, [], "no settlement was sent");
  await nothingHeldAgainst(gw, TRANSFER.spends, TRANSFER.send);
});

test("A settlement whose deadline passes during the fold in front of it is held against nobody", async () => {
  let expired = false;
  const gw = racing(TRANSFER.spends, {
    onTx: before(0x04, () => {
      if (expired) return;
      expired = true;
      throw new ProgramError(7_136);
    }),
  });
  gw.ledger.race(...foreign(FOLD_FROM + 1, SHARD));
  const { got, body } = await answer(await TRANSFER.send(gw));
  assert.deepEqual(got, [409, "LEDGER_CONTENTION"], JSON.stringify(body));
  assert.deepEqual(gw.chain.log, [FOLD, 7_136]);
  await nothingHeldAgainst(gw, TRANSFER.spends, TRANSFER.send);
});

test("A node that shows a shard as it was before a fold stops no relay", async () => {
  let old;
  let lags = false;
  const at = () => gw.ledger.addrs.imtShardPda(SHARD).address;
  const gw = racing(TRANSFER.spends, {
    onTx: (tag) => { if (tag === IX_TAG.WriteProofChunk) lags = true; },
    onCall: (keys, ledger) => (lags && keys.includes(at()) ? ledger.read(keys).map((data, i) => (keys[i] === at() ? old : data)) : undefined),
  });
  gw.ledger.race(...foreign(FOLD_FROM + 3, SHARD));
  await gw.sync.sync();
  old = gw.ledger.accountOf.get(at())().slice();
  gw.ledger.fold(SHARD, gw.sync.getImt().shards[SHARD].foldWitnesses(2));
  gw.sync.ledgerChanged();
  assert.deepEqual((await answer(await TRANSFER.send(gw))).got, [200, "confirmed"]);
  assert.deepEqual(gw.chain.log, [FOLD, 0x04]);
});

test("A full queue is folded and the settlement sent again", async (t) => {
  for (const [kind, { tag, spends, send, pricingMode }] of Object.entries(KINDS)) {
    await t.test(`${kind}: the queue fills up while the settlement is on its way`, async () => {
      const gw = racing(spends, { pricingMode, onTx: before(tag, (ledger, n) => { if (n === 1) ledger.race(...foreign(IMT_RING + 1, imtShardOf(spends[0]))); }) });
      const { got, body } = await answer(await send(gw));
      assert.deepEqual(got, [200, "confirmed"], JSON.stringify(body));
      assert.equal(gw.chain.log[0], 7_151);
      assert.deepEqual(gw.chain.log.slice(1), [FOLD, tag]);
      assert.equal(await isSpent(gw, spends[0]), true);
    });
  }
  await t.test("it was full before the relay began", async () => {
    const gw = racing(TRANSFER.spends);
    gw.ledger.race(...foreign(IMT_RING + 1, SHARD));
    assert.equal(gw.ledger.shards.get(SHARD).claimed - gw.ledger.shards.get(SHARD).folded, IMT_RING);
    assert.deepEqual((await answer(await TRANSFER.send(gw))).got, [200, "confirmed"]);
    assert.deepEqual(gw.chain.log, [FOLD, 0x04], "the gateway saw it and never sent a settlement that could not land");
  });
  await t.test("both queues of two notes were full, and a transaction holds a fold of one", async () => {
    const { tag, spends, send } = KINDS["0x14 of two notes"];
    const gw = racing(spends);
    for (const spend of spends) gw.ledger.race(...foreign(IMT_RING + 1, imtShardOf(spend)));
    assert.deepEqual((await answer(await send(gw))).got, [200, "confirmed"]);
    assert.deepEqual(gw.chain.log, [FOLD, 7_151, FOLD, tag], "the other one is next");
  });
  await t.test("somebody else folds first", async () => {
    let done = false;
    const gw = racing(TRANSFER.spends, {
      onTx: (tag, ledger) => {
        if (tag !== FOLD || done) return;
        done = true;
        foldAll(ledger, SHARD);
      },
    });
    gw.ledger.race(...foreign(FOLD_FROM + 1, SHARD));
    assert.deepEqual((await answer(await TRANSFER.send(gw))).got, [200, "confirmed"]);
    assert.deepEqual(gw.chain.log, [FOLD, 0x04], "a fold of what is folded already does nothing, and harms nothing");
  });
});

test("A fold makes the witness of the settlement behind it last longer: 20 that waited and 20 more that land in between do not refuse it", async () => {
  const gw = racing(TRANSFER.spends, { onTx: before(0x04, (ledger, n) => { if (n === 1) ledger.spend(...foreign(20, SHARD)); }) });
  gw.ledger.race(...foreign(21, SHARD));
  assert.deepEqual((await answer(await TRANSFER.send(gw))).got, [200, "confirmed"]);
  assert.deepEqual(gw.chain.log, [FOLD, 0x04]);
});

test("A settlement whose witness is too old by the time it lands is built again, and one that never gets through is held against nobody", async (t) => {
  await t.test("once", async () => {
    const gw = racing(TRANSFER.spends, { onTx: before(0x04, (ledger, n) => { if (n === 1) ledger.spend(...foreign(IMT_RING + 1, SHARD)); }) });
    assert.deepEqual((await answer(await TRANSFER.send(gw))).got, [200, "confirmed"]);
    assert.deepEqual(gw.chain.log, [7_141, 0x04]);
  });
  for (const landsAnyway of [false, true]) {
    for (const [code, move] of [
      [7_141, (ledger) => ledger.spend(...foreign(IMT_RING + 1, SHARD))],
      [7_151, (ledger) => { foldAll(ledger, SHARD); ledger.race(...foreign(IMT_RING + 1, SHARD)); }],
    ]) {
      await t.test(`${code} each time, ${landsAnyway ? "on-chain" : "in preflight"}`, async () => {
        let busy = true;
        const gw = racing(TRANSFER.spends, { landsAnyway, onTx: before(0x04, (ledger) => { if (busy) move(ledger); }) });
        const { relayVault: run } = gw.executor;
        let held;
        gw.executor.relayVault = (p) => { held = p.maxTxs; return run.call(gw.executor, p); };
        const { got, body } = await answer(await TRANSFER.send(gw));
        assert.deepEqual(got, [409, "LEDGER_CONTENTION"], JSON.stringify(body));
        assert.match(body.message, /notes were not spent and your funds are safe/);
        const refused = gw.chain.log.filter((x) => x === code).length;
        assert.ok(gw.chain.log.every((x) => x === code || x === FOLD), gw.chain.log.join());
        assert.ok(refused >= 2 && refused <= 8, `${refused} settlements`);
        assert.ok(gw.chain.log.filter((x) => x === FOLD).length <= refused, "one fold for each settlement at most");
        assert.ok(gw.chain.sent.length <= held, `${gw.chain.sent.length} transactions paid for, and ${held} on the books`);
        assert.equal(audrenIx(gw.chain.sent.at(-1), IX_TAG.CloseProofBuf) !== undefined, true, "the proof account's rent comes back");
        assert.equal(await isSpent(gw, TRANSFER.spends[0]), false);
        busy = false;
        await nothingHeldAgainst(gw, TRANSFER.spends, TRANSFER.send);
      });
    }
  }
});

test("Two notes whose nullifiers share a shard are spent together: the second one waits in the queue, and counts as spent", async () => {
  const [a, b] = foreign(2, 9);
  const send = (gw) => gw.handler(post("/v1/relay/vault", resumableSpend(gw.op, { nullifiers: [a, b] })));
  // A foreign spend in between is what a second witness that counts on the first one would not survive.
  const gw = racing([], { onTx: before(0x14, (ledger) => ledger.spend(...foreign(1, 9))) });
  assert.deepEqual((await answer(await send(gw))).got, [200, "confirmed"]);
  assert.deepEqual(gw.chain.log, [0x14]);
  const shard = gw.ledger.shards.get(9);
  assert.deepEqual([shard.folded, shard.claimed], [1, 3], "the foreign one is in the tree, both of these wait");

  gw.sync.ledgerChanged();
  assert.deepEqual((await answer(await send(gw))).got, [409, "NULLIFIER_ALREADY_SPENT"], "a nullifier that waits is spent");
  assert.deepEqual(gw.chain.log, [0x14], "nothing was sent for it");

  // Once more of them wait, the next spend in that shard folds them, and they are still spent.
  gw.ledger.race(...foreign(FOLD_FROM - 2, 9));
  gw.sync.ledgerChanged();
  const next = foreign(2, 9);
  assert.deepEqual((await answer(await gw.handler(post("/v1/relay/vault", resumableSpend(gw.op, { nullifiers: next }))))).got, [200, "confirmed"]);
  assert.deepEqual(gw.chain.log, [0x14, FOLD, 0x14]);
  gw.sync.ledgerChanged();
  assert.deepEqual((await answer(await send(gw))).got, [409, "NULLIFIER_ALREADY_SPENT"]);
});

test("A fold is paid from the budget of its relay, and a relay whose budget has no room for one more transaction does without", async () => {
  const counted = async (gw, waiting) => {
    gw.ledger.race(...foreign(waiting, SHARD));
    assert.deepEqual((await answer(await TRANSFER.send(gw))).got, [200, "confirmed"]);
    return gw.policy.getDailySponsoredLamports();
  };
  const [without, withFold] = [await counted(racing(TRANSFER.spends), 1), await counted(racing(TRANSFER.spends), FOLD_FROM + 1)];
  assert.equal(withFold - without, BASE_FEE, "one more transaction, on the books");

  const tight = racing(TRANSFER.spends);
  const { relayVault: run } = tight.executor;
  tight.executor.relayVault = (p) => run.call(tight.executor, { ...p, maxTxs: 6 });
  tight.ledger.race(...foreign(FOLD_FROM + 1, SHARD));
  assert.deepEqual((await answer(await TRANSFER.send(tight))).got, [200, "confirmed"]);
  assert.ok(tight.chain.sent.length <= 6, `${tight.chain.sent.length} transactions`);
});
