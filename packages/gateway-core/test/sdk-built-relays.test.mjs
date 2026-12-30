// Relays of instructions built by the published SDK, exactly as an honest client builds them, driven
// through the router and (where a transaction is inspected) the real RPC executor against a mock
// Solana RPC. Nothing here pads or hand-assembles instruction bytes.
import test from "node:test";
import assert from "node:assert/strict";
import {
  deriveAssociatedTokenAddress,
  GatewayPolicyEngine,
  ImtClient,
  MAX_IMT_WITNESS_BYTES,
  MAX_INSTRUCTION_ACCOUNT_REFERENCES,
  measureSpendRelay,
  parseOperatorSecretKey,
  parseSettlementPlan,
  SOLANA_TX_SIZE_SIMD_0742,
  SOLANA_TX_V1_MAX_SIZE,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  WSOL_MINT,
} from "../dist/index.js";
import {
  ASSET_KIND,
  CARD_PROOF_LEN,
  DEFI_TICKET_SIZE,
  defiTicketPda,
  deriveAssetId,
  hashRouterSpec,
  imtWitnessLen,
  ixCardPay,
  ixCardReclaim,
  ixCardSwap,
  ixExecViaEscrowMasp,
  ixFinishResumableSpend,
  ixOpenDefiEscrow,
  ixSettleDefiEscrow,
  ixSpendMasp,
  ixStartResumableSpend,
  ticketCancelHash,
} from "@audren-xyz/sdk";
import { blankWitness, b64, cardAccountData, CHAIN_ACCOUNTS, ledgerSync, post, rentInspector, signCardReclaim } from "./fixtures.mjs";

import {
  BASE_FEE,
  CANCEL_KEY,
  CHANGE_BACKUP,
  COMPACT_MEMO,
  DIGEST,
  PID,
  ROUTER_PROGRAM,
  USDC,
  XWING_MAIL,
  assetOf,
  audrenIx,
  createdAtas,
  ESCROW_SALT,
  escrowOf,
  heavyOpen,
  heavySettle,
  liveGateway,
  mockChain,
  newKey,
  nf,
  relayCard,
  relayVault,
  routedGateway,
  routerAccounts,
  usdcAta,
  ticketFor,
  usdcCard,
  holdLamports,
} from "./relay-harness.mjs";

test("An SDK-built heavy settle with 46 router references (65 references, 59 distinct keys) relays, with and without a page rollover", async () => {
  const routerIxData = new Uint8Array(96).fill(3);
  for (const rollover of [false, true]) {
    const gw = liveGateway({ sync: ledgerSync(rollover ? { nextSeq: 255 } : {}) });
    const routerAccs = routerAccounts(nf(0x61), 46);
    const ix = heavySettle(gw.op, 0x61, { routerAccs, routerIxData, ...(rollover ? { liveNextSeq: 255, memoPage2: 1 } : {}) });
    const references = ix.keys.length;
    const distinct = new Set([PID, ...ix.keys.map((k) => k.pubkey)]).size;
    assert.equal(references, rollover ? 67 : 65, "payer + 17 fixed + router program + 46 router accounts (+ 2 rollover pages)");
    assert.equal(distinct, rollover ? 61 : 59);
    assert.ok(references > 64 && distinct <= 64, "more references than the lock limit, fewer distinct keys than it");

    const res = await relayVault(gw.handler, "heavy_settle", ix, { proofBase64: undefined });
    const body = await res.json();
    assert.equal(res.status, 200, JSON.stringify(body));
    assert.equal(body.status, "confirmed");

    // The broadcast instruction carries every reference, in the SDK's order, repeats included.
    assert.equal(gw.chain.sent.length, 1);
    const sent = audrenIx(gw.chain.sent[0], 0x0e);
    assert.deepEqual(sent.accounts, ix.keys.map((k) => k.pubkey));
    assert.deepEqual(Array.from(sent.data), Array.from(ix.data));
    assert.ok(gw.chain.sent[0].raw.length <= SOLANA_TX_V1_MAX_SIZE);
    assert.ok(gw.chain.sent[0].tx.accountKeys.length <= 64, "the compiled transaction locks at most 64 distinct keys");
    assert.equal(new Set(gw.chain.sent[0].tx.accountKeys).size, gw.chain.sent[0].tx.accountKeys.length, "each key is listed once");
  }

  // The reference bound is the instruction's own 128; the lock limit is on distinct keys.
  const gw = liveGateway();
  const tooManyRefs = heavySettle(gw.op, 0x62, { routerAccs: routerAccounts(nf(0x62), MAX_INSTRUCTION_ACCOUNT_REFERENCES - 18), routerIxData });
  assert.equal(tooManyRefs.keys.length, MAX_INSTRUCTION_ACCOUNT_REFERENCES + 1);
  const refsRes = await relayVault(gw.handler, "heavy_settle", tooManyRefs, { proofBase64: undefined });
  assert.equal(refsRes.status, 400);

  const repeated = routerAccounts(nf(0x63), 6);
  const manyRepeats = heavySettle(gw.op, 0x63, { routerAccs: [...repeated, ...Array.from({ length: 80 }, (_, i) => repeated[i % 6])], routerIxData });
  assert.equal(manyRepeats.keys.length, 105, "105 references to 19 distinct keys");
  const repeatsRes = await relayVault(gw.handler, "heavy_settle", manyRepeats, { proofBase64: undefined });
  assert.equal(repeatsRes.status, 200, JSON.stringify(await repeatsRes.clone().json()));

  const tooManyKeys = heavySettle(gw.op, 0x64, { routerAccs: routerAccounts(nf(0x64), 56), routerIxData });
  const before = gw.chain.sent.length;
  const keysRes = await relayVault(gw.handler, "heavy_settle", tooManyKeys, { proofBase64: undefined });
  const keysBody = await keysRes.json();
  assert.equal(keysRes.status, 422);
  assert.equal(keysBody.error, "TX_TOO_LARGE");
  assert.equal(keysBody.details.uniqueAccounts, 69);
  assert.equal(gw.chain.sent.length, before, "nothing is broadcast for a transaction over the lock limit");
});

test("A relay reported as submitted releases its budget hold exactly once when it confirms, and keeps it when it fails", async () => {
  for (const pricingMode of ["cost-recovery", "subsidized"]) {
    const exitFor = async (gw, nfByte) => {
      const fee = pricingMode === "cost-recovery" ? BigInt((await gw.policy.quoteAsync({ operation: "exit", mint: SYSTEM_PROGRAM_ID, nOut: 0 })).totalFeeAtomic) : 0n;
      return ixSpendMasp({
        programId: PID, payer: gw.op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, liveNextSeq: 8, liveNfCount: 0, nf1: nf(nfByte),
        imtWit1: blankWitness(0), pubAmount: 500_000n, relayerFee: fee, ...assetOf(false), recipient: newKey(),
        ...(fee > 0n ? { feeDest: gw.op.publicKey } : {}), proofBuf: { address: WSOL_MINT, autoClose: true }, proofInline: new Uint8Array(0),
      });
    };
    const proofBase64 = b64(new Uint8Array(12_000).fill(7));
    // Another relay's hold is outstanding throughout, so a release applied twice would show.
    const OTHER_HOLD = 1_000_000n;

    const immediate = liveGateway({ pricingMode });
    await holdLamports(immediate.policy, OTHER_HOLD);
    const r1 = await relayVault(immediate.handler, "exit", await exitFor(immediate, 0x21), { proofBase64, operationId: "op-immediate" });
    const j1 = await r1.json();
    assert.equal(r1.status, 200, JSON.stringify(j1));
    assert.equal(j1.status, "confirmed");
    assert.ok(j1.uploadTxCount >= 2, "the proof is uploaded in several transactions");
    const settled = await immediate.policy.getDailySponsoredLamports();
    if (pricingMode === "cost-recovery") assert.equal(settled, OTHER_HOLD, "a confirmed paid relay leaves nothing outstanding");
    else assert.ok(settled > OTHER_HOLD, "a confirmed sponsored relay leaves its fees and amortized rent consumed");

    // The settlement is broadcast but the chain does not report it yet.
    const delayed = liveGateway({ pricingMode, confirmTimeoutMs: 50 });
    await holdLamports(delayed.policy, OTHER_HOLD);
    delayed.chain.holdBack = (tx) => tx.instructions.some((i) => i.programId === PID && i.data[0] === 0x04);
    const delayedIx = await exitFor(delayed, 0x22);
    const r2 = await relayVault(delayed.handler, "exit", delayedIx, { proofBase64, operationId: "op-delayed" });
    const j2 = await r2.json();
    assert.equal(r2.status, 200, JSON.stringify(j2));
    assert.equal(j2.status, "submitted");
    const held = await delayed.policy.getDailySponsoredLamports();
    assert.ok(held > settled, "while the outcome is unknown the whole hold stays in place");

    const statusOf = async (gw, id) => (await gw.handler(new Request(`https://gw.test/v1/operations/${id}`))).json();
    assert.equal((await statusOf(delayed, "op-delayed")).status, "submitted");
    assert.equal(await delayed.policy.getDailySponsoredLamports(), held, "a status read that learns nothing changes nothing");

    // Two status reads observe the confirmation at the same moment; the hold is still released once.
    delayed.chain.pending.clear();
    const [confirmedRead, concurrentRead] = await Promise.all([statusOf(delayed, "op-delayed"), statusOf(delayed, "op-delayed")]);
    assert.equal(confirmedRead.status, "confirmed");
    assert.equal(concurrentRead.status, "confirmed");
    assert.equal(confirmedRead.budget, undefined, "the hold is internal and never returned");
    assert.equal(await delayed.policy.getDailySponsoredLamports(), settled, "delayed confirmation ends exactly where immediate confirmation does");
    assert.equal((await statusOf(delayed, "op-delayed")).status, "confirmed");
    await Promise.all([statusOf(delayed, "op-delayed"), statusOf(delayed, "op-delayed")]);
    assert.equal(await delayed.policy.getDailySponsoredLamports(), settled, "further status reads release nothing more");

    // A replay of the same request is answered from the record and takes no second hold.
    const replay = await relayVault(delayed.handler, "exit", delayedIx, { proofBase64, operationId: "op-delayed" });
    assert.equal((await replay.json()).idempotentReplay, true);
    assert.equal(await delayed.policy.getDailySponsoredLamports(), settled);

    // A settlement that lands and fails keeps the hold: the fees were spent and nothing repaid them.
    const failing = liveGateway({ pricingMode, confirmTimeoutMs: 50 });
    await holdLamports(failing.policy, OTHER_HOLD);
    failing.chain.holdBack = delayed.chain.holdBack;
    const r3 = await relayVault(failing.handler, "exit", await exitFor(failing, 0x23), { proofBase64, operationId: "op-failing" });
    assert.equal((await r3.json()).status, "submitted");
    for (const sig of failing.chain.pending) failing.chain.failed.add(sig);
    failing.chain.pending.clear();
    const failedRead = await statusOf(failing, "op-failing");
    assert.equal(failedRead.status, "failed");
    assert.equal(await failing.policy.getDailySponsoredLamports(), held);
    assert.equal((await statusOf(failing, "op-failing")).status, "failed");
    assert.equal(await failing.policy.getDailySponsoredLamports(), held, "a failed relay is reconciled once and releases nothing");
  }
});

/** A private transfer at its largest: suite 3, two inputs in different shards, change + recipient, USDC fee, change backup, X-Wing mail. */
function twoInputTransfer(op, { nf1, nf2, wit1, wit2, fee, liveNfCount = 0 }) {
  const start = ixStartResumableSpend({
    programId: PID, payer: op.publicKey, epoch: 0, suiteId: SUITE_2IN_UNION, pstateNonce: 1n, nf1, nf2, cmChg: DIGEST, cmBob: DIGEST,
    relayerFee: fee, assetId: deriveAssetId(USDC, 6), feeDest: usdcAta(op.publicKey), sb55: CHANGE_BACKUP, bobXwing: XWING_MAIL, proofBuf: WSOL_MINT,
  });
  const finish = ixFinishResumableSpend({
    programId: PID, payer: op.publicKey, epoch: 0, suiteId: SUITE_2IN_UNION, proofState: start.proofStateAddress, proofBuf: WSOL_MINT,
    liveNextSeq: 8, liveNfCount, nf1, imtWit1: wit1, nf2: { nf: nf2, imtWit: wit2 }, hasChg: true, hasBob: true, relayerFee: fee,
    ...assetOf(true), feeDest: usdcAta(op.publicKey), sb55: CHANGE_BACKUP, bobXwing: XWING_MAIL, memoPage1: 0, ctPage: 0,
  });
  return {
    kind: "resumable_spend", suiteId: SUITE_2IN_UNION, proofBase64: b64(new Uint8Array(18_293).fill(5)),
    startIxBase64: b64(start.instruction.data), startAccounts: start.instruction.keys,
    settlementIxBase64: b64(finish.data), settlementAccounts: finish.keys,
    finish,
  };
}

/** A ledger whose two shards each hold `entries` spent nullifiers. */
function populatedLedger(shardBytes, entries, snapOverrides = {}) {
  const imt = new ImtClient();
  for (const shard of shardBytes) {
    for (let i = 0; i < entries; i++) {
      const spent = new Uint8Array(32).fill(0);
      spent[0] = shard;
      spent[1] = 1 + (i >> 8);
      spent[2] = i & 0xff;
      spent[31] = 1;
      imt.claim(spent);
    }
  }
  return {
    imt,
    sync: { ...ledgerSync(snapOverrides), getImt: () => imt, maxImtWitnessBytes: () => imtWitnessLen(entries) },
  };
}

test("A quoted SDK two-input spend with a token fee, change backup and X-Wing mail relays on a 4,096-byte gateway; a shape that cannot fit is refused at quote time", async () => {
  const quoteBody = { operation: "spend", mint: USDC, suiteId: SUITE_2IN_UNION, nOut: 2, kemCount: 1, isResumable: true };
  const nf1 = nf(0x31);
  const nf2 = nf(0x32);

  const { imt, sync } = populatedLedger([0x31, 0x32], 300);
  const gw = liveGateway({ pricingMode: "cost-recovery", sync, imt });
  assert.equal(gw.policy.config.maxTxSize, 4_096);
  const quoteRes = await gw.handler(post("/v1/quote", quoteBody));
  const quote = await quoteRes.json();
  assert.equal(quoteRes.status, 200, JSON.stringify(quote));

  const wit1 = imt.buildWitness(nf1);
  const wit2 = imt.buildWitness(nf2);
  assert.equal(wit1.length, 76 + 32 * 9, "300 entries per shard: nine active levels");
  const { finish, ...body } = twoInputTransfer(gw.op, { nf1, nf2, wit1, wit2, fee: BigInt(quote.totalFeeAtomic) });
  const res = await gw.handler(post("/v1/relay/vault", { ...body, quoteId: quote.quoteId }));
  const relay = await res.json();
  assert.equal(res.status, 200, JSON.stringify(relay));
  assert.equal(relay.status, "confirmed");

  const finishEntry = gw.chain.sent.find((e) => audrenIx(e, 0x14));
  const startEntry = gw.chain.sent.find((e) => audrenIx(e, 0x13));
  assert.ok(startEntry && finishEntry, "TX A and TX B were both broadcast");
  assert.ok(finishEntry.raw.length < 3_000, `the finish transaction is ${finishEntry.raw.length} B`);
  const sentFinish = audrenIx(finishEntry, 0x14);
  assert.equal(sentFinish.accounts.length, finish.keys.length);
  assert.deepEqual(Array.from(sentFinish.data), Array.from(finish.data), "the SDK's finish instruction is broadcast unchanged");

  // The quote-time measurement is the relay's own preview: an upper bound of what is broadcast,
  // larger only by the one level each witness may still gain.
  const preview = measureSpendRelay({
    programId: PID, epoch: 0, feePayer: gw.op.publicKey, maxTxSize: 4_096, txVersion: 1, signerScheme: "ed25519",
    resumable: true, twoInputs: true, hasChange: true, hasRecipientNote: true, recipientMemo: "xwing", publicAmount: false,
    relayerFee: true, tokenAsset: true, witnessBytes: sync.maxImtWitnessBytes() + 32, liveNextSeq: 8, liveNfCount: 0, ataCreations: 0, openPages: [],
  });
  assert.ok(preview.fits);
  assert.ok(preview.wireLength >= finishEntry.raw.length && preview.wireLength - finishEntry.raw.length <= 64 + 16,
    `preview ${preview.wireLength} B vs broadcast ${finishEntry.raw.length} B`);

  // A NullifierPage two entries from its boundary is sized with a second page account; the spend still fits,
  // and so does a spend against full-depth shards (two 1,036 B witnesses) away from the boundary.
  const quoteAndRelay = async (gateway, witnesses, liveNfCount) => {
    const quoted = await gateway.handler(post("/v1/quote", quoteBody));
    assert.equal(quoted.status, 200);
    const { finish: _finish, ...relayBody } = twoInputTransfer(gateway.op, {
      nf1, nf2, wit1: witnesses.buildWitness(nf1), wit2: witnesses.buildWitness(nf2), fee: BigInt((await quoted.json()).totalFeeAtomic), liveNfCount,
    });
    const relayed = await gateway.handler(post("/v1/relay/vault", relayBody));
    assert.equal(relayed.status, 200, JSON.stringify(await relayed.clone().json()));
    return gateway.chain.sent.find((e) => audrenIx(e, 0x14));
  };
  const nearBoundary = populatedLedger([0x31, 0x32], 300, { nfCount: 254 });
  const gwBoundary = liveGateway({ pricingMode: "cost-recovery", sync: nearBoundary.sync, imt: nearBoundary.imt });
  await quoteAndRelay(gwBoundary, nearBoundary.imt, 254);
  const fullWitness = { buildWitness: () => new Uint8Array(MAX_IMT_WITNESS_BYTES) };
  const deepLedger = (snap) => ({ ...ledgerSync(snap), maxImtWitnessBytes: () => MAX_IMT_WITNESS_BYTES });
  const gwDeep = liveGateway({ pricingMode: "cost-recovery", sync: deepLedger({}), imt: fullWitness });
  const deepFinish = await quoteAndRelay(gwDeep, fullWitness, 0);
  assert.equal(deepFinish.raw.length, 4_091, "two full-depth witnesses with X-Wing mail and a token fee: 5 bytes under the limit");

  // The one combination 4,096 bytes cannot carry: full-depth witnesses and a page rollover in the
  // same settlement (4,124 B). It is refused when quoted, and a client that skips the quote is
  // refused before the first chunk is broadcast.
  const fullDepth = deepLedger({ nfCount: 254 });
  const gwFull = liveGateway({ pricingMode: "cost-recovery", sync: fullDepth, imt: fullWitness });
  const refusedQuote = await gwFull.handler(post("/v1/quote", quoteBody));
  const refused = await refusedQuote.json();
  assert.equal(refusedQuote.status, 422);
  assert.equal(refused.error, "TX_TOO_LARGE");
  assert.deepEqual(refused.details, { wireBytes: 4_124, uniqueAccounts: 21, maxTxSize: 4_096 });
  assert.equal((await gwFull.handler(post("/v1/quote", { ...quoteBody, kemCount: 0 }))).status, 200, "the same spend with a compact memo fits");
  assert.equal((await gwFull.handler(post("/v1/quote", { ...quoteBody, suiteId: SUITE_1IN_UNION }))).status, 200, "and so does a one-input spend");

  const fee = BigInt((await gwFull.policy.quoteAsync({ operation: "spend", mint: USDC, suiteId: SUITE_2IN_UNION, nOut: 2, kemCount: 1 })).totalFeeAtomic);
  const { finish: _f, ...fullBody } = twoInputTransfer(gwFull.op, {
    nf1, nf2, wit1: new Uint8Array(MAX_IMT_WITNESS_BYTES), wit2: new Uint8Array(MAX_IMT_WITNESS_BYTES), fee, liveNfCount: 254,
  });
  const refusedRelay = await gwFull.handler(post("/v1/relay/vault", fullBody));
  assert.equal(refusedRelay.status, 422);
  assert.equal((await refusedRelay.json()).error, "TX_TOO_LARGE");
  assert.equal(gwFull.chain.sent.length, 0, "an oversized settlement costs the operator nothing");
  assert.equal(await gwFull.policy.getDailySponsoredLamports(), 0n, "and its budget hold is returned");

  // The same full-depth spend fits a gateway that signs 8,192-byte transactions.
  const gwLarge = liveGateway({ pricingMode: "cost-recovery", sync: fullDepth, imt: fullWitness, maxTxSize: SOLANA_TX_SIZE_SIMD_0742 });
  assert.equal((await gwLarge.handler(post("/v1/quote", quoteBody))).status, 200);
});

test("A heavy swap's refundable rent is paid by its fee in both pricing modes, and the daily budget holds only what the operator has not got back", async () => {
  const routerIxData = new Uint8Array(64).fill(4);
  const rentOf = (space) => BigInt(space + 128) * 2575n;
  const TICKET_RENT = rentOf(DEFI_TICKET_SIZE);
  // The accounts of a swap can belong to a mint its quote does not name, so they are priced at the largest the gateway funds.
  const ESCROW_ACCOUNT_RENT = rentOf(187);
  // A 64-byte proof is one upload and one settlement; a direct relay may send three more transactions.
  const SUCCESS_FEES = 2n * BASE_FEE;
  const SPARE_FEES = 3n * BASE_FEE;
  const openAndQuote = async (gw, nfByte, missingEscrowAtas) => {
    const routerAccs = routerAccounts(nf(nfByte), 12);
    const probe = heavyOpen(gw.op, nfByte, { routerAccs, routerIxData, relayerFee: 1n });
    const plan = parseSettlementPlan({ kind: "heavy_open", settlementIxBytes: probe.data, settlementAccounts: probe.keys, feeOwner: gw.op.publicKey, programId: PID, epoch: 0 });
    const quote = await gw.policy.quoteAsync({ operation: "heavy_swap", mint: USDC, nOut: plan.nOut, kemCount: plan.kemCount, extraAtaCount: missingEscrowAtas });
    return { routerAccs, plan, quote, open: heavyOpen(gw.op, nfByte, { routerAccs, routerIxData, relayerFee: BigInt(quote.totalFeeAtomic) }) };
  };

  // Subsidized: the user pays exactly the rent the program later refunds to whoever settles.
  {
    const during = [];
    const gw = routedGateway({
      pricingMode: "subsidized",
      executor: {
        async findMissingAccounts(addresses) { return addresses; },
        async relayVault(p) { during.push({ held: await gw.policy.getDailySponsoredLamports(), createAtas: p.createAtas }); return { status: "confirmed", signatures: p.proofBytes?.length ? ["upload", "s"] : ["s"], finalSignature: "s", slot: 4 }; },
      },
    });
    const { routerAccs, plan, quote, open } = await openAndQuote(gw, 0x51, 1);
    assert.equal(open.keys[6].pubkey, defiTicketPda(PID, 0, nf(0x51)).address);
    const escrowAtas = plan.autoAtas.filter((a) => a.role !== "fee_ata");
    assert.equal(escrowAtas.length, 1, "the open funds the escrow's source token account");
    const refundable = TICKET_RENT + ESCROW_ACCOUNT_RENT;
    assert.equal(quote.pricingMode, "subsidized");
    assert.equal(quote.escrowTicketRentLamports, TICKET_RENT.toString());
    assert.equal(quote.ataCreationRentLamports, ESCROW_ACCOUNT_RENT.toString());
    assert.equal(BigInt(quote.totalFeeAtomic), (refundable * 15n + 99n) / 100n, "the fee is the refundable rent at 150 USD per SOL, with no margin and no transaction fees");

    // Without that fee the open is refused, and nothing is held.
    const unpaid = await relayVault(gw.handler, "heavy_open", heavyOpen(gw.op, 0x51, { routerAccs, routerIxData }));
    assert.equal(unpaid.status, 402);
    assert.equal((await unpaid.json()).error, "FEE_REQUIRED");
    assert.equal(await gw.policy.getDailySponsoredLamports(), 0n);

    const openRes = await relayVault(gw.handler, "heavy_open", open);
    assert.equal(openRes.status, 200, JSON.stringify(await openRes.clone().json()));
    assert.equal(during[0].held, SUCCESS_FEES + SPARE_FEES, "held while opening: the transactions it may send; the refundable rent is repaid by the fee if the open lands and never spent if it does not");
    assert.deepEqual(during[0].createAtas.map((a) => deriveAssociatedTokenAddress(a.owner, a.mint, a.tokenProgram)).sort(), escrowAtas.map((a) => a.ata).sort());
    assert.equal(
      await gw.policy.getDailySponsoredLamports(),
      SUCCESS_FEES,
      "after the open the operator is out its own transaction fees only: the refundable rent came back with the fee, whoever settles the ticket",
    );

    const settle = heavySettle(gw.op, 0x51, { routerAccs, routerIxData });
    assert.equal(settle.keys[4].pubkey, open.keys[6].pubkey, "the settle names the ticket the open created");
    assert.equal((await relayVault(gw.handler, "heavy_settle", settle, { proofBase64: undefined })).status, 200);
    assert.equal(during[1].held, SUCCESS_FEES + BASE_FEE, "the settle transaction is held once, while it runs");
    assert.equal(await gw.policy.getDailySponsoredLamports(), SUCCESS_FEES, "and released when it confirms");
  }

  // Cost recovery: the fee repays everything the open fronts.
  {
    const during = [];
    const gw = routedGateway({
      pricingMode: "cost-recovery",
      executor: {
        async relayVault() { during.push(await gw.policy.getDailySponsoredLamports()); return { status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 4 }; },
      },
    });
    const { routerAccs, open } = await openAndQuote(gw, 0x52, 0);
    const openRes = await relayVault(gw.handler, "heavy_open", open);
    assert.equal(openRes.status, 200, JSON.stringify(await openRes.clone().json()));
    assert.equal(during[0], SUCCESS_FEES + SPARE_FEES, "held while opening: the transactions it may send");
    assert.equal(await gw.policy.getDailySponsoredLamports(), 0n, "nothing is outstanding after the open");
    const settle = heavySettle(gw.op, 0x52, { routerAccs, routerIxData });
    assert.equal((await relayVault(gw.handler, "heavy_settle", settle, { proofBase64: undefined })).status, 200);
    assert.equal(during[1], BASE_FEE);
    assert.equal(await gw.policy.getDailySponsoredLamports(), 0n);
  }

  // An open that never broadcasts returns its whole hold.
  {
    const gw = routedGateway({
      pricingMode: "subsidized",
      executor: { async relayVault(p) { if (p.kind === "heavy_open") throw new Error("refused before the first transaction"); return { status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 4 }; } },
    });
    const { open } = await openAndQuote(gw, 0x54, 0);
    assert.equal((await relayVault(gw.handler, "heavy_open", open)).status, 500);
    assert.equal(await gw.policy.getDailySponsoredLamports(), 0n);
  }
});

test("No path opens a swap ticket whose rent nobody paid: the owner can cancel at once, and whoever sends that gets the rent", async (t) => {
  const routerIxData = new Uint8Array(64).fill(4);
  const rentOf = (space) => BigInt(space + 128) * 2575n;
  // One escrow account is missing: its rent goes the same way as the ticket's.
  const RENT = rentOf(DEFI_TICKET_SIZE) + rentOf(187);
  const quoteBody = { operation: "heavy_swap", mint: USDC, nOut: 1, kemCount: 0, extraAtaCount: 1 };
  const gateway = (policy) => {
    const landed = [];
    const gw = routedGateway({
      ...policy,
      executor: {
        async findMissingAccounts(addresses) { return addresses.filter((a) => a !== usdcAta(gw.op.publicKey)).slice(0, 1); },
        async relayVault(p) { landed.push(p.kind); return { status: "confirmed", signatures: p.proofBytes?.length ? ["u", "s"] : ["s"], finalSignature: "s", slot: 4 }; },
      },
    });
    return Object.assign(gw, { landed });
  };
  const openWith = (gw, nfByte, relayerFee, extra = {}) => relayVault(gw.handler, "heavy_open", heavyOpen(gw.op, nfByte, { routerAccs: routerAccounts(nf(nfByte), 8), routerIxData, relayerFee }), extra);
  /** What a fee in USDC is worth at 150 USD for a SOL. */
  const worth = (atomic) => (atomic * 1_000_000_000n) / 150_000_000n;

  let nfByte = 0xc0;
  for (const [what, options] of Object.entries({
    "sponsored relays": { pricingMode: "subsidized" },
    "cost recovery": { pricingMode: "cost-recovery" },
    "cost recovery at a discount of 90%": { pricingMode: "cost-recovery", policy: { marginBps: -9_000 } },
  })) {
    await t.test(what, async () => {
      const gw = gateway(options);
      const res = await gw.handler(post("/v1/quote", quoteBody));
      const quote = await res.json();
      assert.equal(res.status, 200, JSON.stringify(quote));
      const fee = BigInt(quote.totalFeeAtomic);
      assert.ok(worth(fee) >= RENT, `a fee worth ${worth(fee)} lamports pays the ${RENT} that others can take`);

      for (const [short, extra] of [[0n, {}], [1n, {}], [fee - 1n, {}], [fee - 1n, { quoteId: quote.quoteId }]]) {
        const refused = await openWith(gw, nfByte, short, extra);
        assert.equal(refused.status, 402, `${short} of ${fee}`);
      }
      assert.deepEqual(gw.landed, []);
      assert.equal(await gw.policy.getDailySponsoredLamports(), 0n);

      assert.equal((await openWith(gw, nfByte, fee, { quoteId: quote.quoteId })).status, 200);
      const spent = await gw.policy.getDailySponsoredLamports();
      const toLedger = options.pricingMode === "subsidized" ? 0n : BigInt(quote.amortizedLedgerRentLamports) + BigInt(quote.amortizedKemRentLamports);
      assert.ok(spent <= 2n * BASE_FEE + toLedger && spent < RENT, `${spent}: network fees, and what this fee gives to the budget for ledger rent`);

      // The owner cancels through this gateway: it gets the rent, but no budget is given back for it, since the next one may be cancelled elsewhere.
      const cancel = heavySettle(gw.op, nfByte, { routerAccs: routerAccounts(nf(nfByte), 8), routerIxData, cancelKey: CANCEL_KEY });
      assert.equal((await relayVault(gw.handler, "heavy_settle", cancel, { proofBase64: undefined })).status, 200);
      assert.equal(await gw.policy.getDailySponsoredLamports(), spent);
      nfByte += 1;
    });
  }

  await t.test("a mint with a fixed fee, which does not follow the rent", async () => {
    for (const pricingMode of ["subsidized", "cost-recovery"]) {
      const gw = gateway({ pricingMode, policy: { mintRates: { [USDC]: { flatFeeAtomic: "10" } } } });
      const quoted = await gw.handler(post("/v1/quote", quoteBody));
      assert.deepEqual([quoted.status, (await quoted.json()).error], [422, "UNPRICED_MINT"]);
      const opened = await openWith(gw, nfByte, 10n);
      assert.deepEqual([opened.status, (await opened.json()).error], [422, "UNPRICED_MINT"]);
      assert.deepEqual(gw.landed, []);
    }
  });

  await t.test("rent that a fee does not bring in counts as spent, and is never taken for a deposit that comes back", async () => {
    const gw = gateway({ pricingMode: "cost-recovery" });
    const quote = await gw.policy.quoteAsync(quoteBody);
    const terms = await gw.policy.checkRelay({
      operation: "heavy_swap", suiteId: SUITE_1IN_UNION, feeMint: USDC, feeDest: usdcAta(gw.op.publicKey), feeAmount: BigInt(quote.totalFeeAtomic),
      nOut: 1, kemCount: 0, missingAtaCount: 1, proofBytes: 64,
    });
    assert.equal(terms.rent, RENT);
    assert.ok(terms.repaid >= RENT);
    // As if the token's own transfer fee had eaten all of it.
    const hold = await gw.policy.hold("op_unpaid", { ...terms, repaid: 0n });
    assert.ok((await gw.policy.getDailySponsoredLamports()) >= RENT);
    await gw.policy.settleHold(hold, "confirmed", 2);
    assert.equal(await gw.policy.getDailySponsoredLamports(), RENT + 2n * BASE_FEE);
  });
});

test("A card relay creates the recipient's token account and, in a fee-paying relay that creates it, the operator's missing fee token account for that mint; nothing else", async () => {
  /** A gateway whose chain lacks the listed token accounts. */
  const cardGateway = (pricingMode, missingOf) => {
    const op = parseOperatorSecretKey("73".repeat(32));
    const card = usdcCard(op);
    const missing = new Set(missingOf(card, op));
    const chain = mockChain({ missing, accounts: new Map([[card.cardPdaAddress, card.account]]) });
    const gw = liveGateway({
      pricingMode, chain, secretByte: "73",
      policy: { inspector: rentInspector({ async accountExists(address) { return !missing.has(address); } }) },
    });
    return { ...gw, card };
  };
  const opFeeAta = (op) => usdcAta(op.publicKey);
  const paidFee = async (gw) => {
    const res = await gw.handler(post("/v1/quote", { operation: "card_pay", mint: USDC, createRecipientAta: true }));
    const quote = await res.json();
    assert.equal(res.status, 200, JSON.stringify(quote));
    return quote;
  };

  // Paid tap, recipient and operator fee account both missing: exactly those two are created.
  {
    const gw = cardGateway("cost-recovery", (card, op) => [card.recipientAta, opFeeAta(op)]);
    const quote = await paidFee(gw);
    assert.equal(quote.feeAtaExists, false);
    assert.equal(quote.ataCreationRentLamports, (2n * BigInt(165 + 128) * 2575n).toString(), "the quote charges rent for both accounts");
    const res = await relayCard(gw.handler, gw.card.tap({ fee: BigInt(quote.totalFeeAtomic) }), { ensureAtas: [gw.card.recipientHint], quoteId: quote.quoteId });
    assert.equal(res.status, 200, JSON.stringify(await res.clone().json()));
    assert.deepEqual(createdAtas(gw.chain.sent[0]), [gw.card.recipientAta, opFeeAta(gw.op)]);
    assert.equal(await gw.policy.getDailySponsoredLamports(), 0n, "the fee repays both");
  }

  // Paid tap, operator fee account already there: only the recipient's account is created.
  {
    const gw = cardGateway("cost-recovery", (card) => [card.recipientAta]);
    const quote = await paidFee(gw);
    assert.equal(quote.feeAtaExists, true);
    assert.equal(quote.ataCreationRentLamports, (BigInt(165 + 128) * 2575n).toString());
    const res = await relayCard(gw.handler, gw.card.tap({ fee: BigInt(quote.totalFeeAtomic) }), { ensureAtas: [gw.card.recipientHint] });
    assert.equal(res.status, 200, JSON.stringify(await res.clone().json()));
    assert.deepEqual(createdAtas(gw.chain.sent[0]), [gw.card.recipientAta]);
  }

  // A fee-paying tap to a recipient whose account exists creates nothing, operator fee account included.
  {
    const gw = cardGateway("cost-recovery", (_card, op) => [opFeeAta(op)]);
    const res = await relayCard(gw.handler, gw.card.tap({ fee: 5_000n }), { ensureAtas: [gw.card.recipientHint] });
    assert.equal(res.status, 200, JSON.stringify(await res.clone().json()));
    assert.deepEqual(createdAtas(gw.chain.sent[0]), []);
    assert.equal(gw.chain.sent[0].tx.instructions.filter((i) => i.programId === PID).length, 1);
  }

  // Hints never widen the rule: a stranger's account, another mint, or another token program is ignored.
  {
    const gw = cardGateway("subsidized", (card, op) => [card.recipientAta, opFeeAta(op)]);
    const stranger = newKey();
    const res = await relayCard(gw.handler, gw.card.tap(), {
      ensureAtas: [{ owner: stranger, mint: USDC, tokenProgram: SPL_TOKEN_PROGRAM_ID }, gw.card.recipientHint],
    });
    assert.equal(res.status, 200, JSON.stringify(await res.clone().json()));
    assert.deepEqual(createdAtas(gw.chain.sent[0]), [gw.card.recipientAta], "a sponsored tap creates the recipient's account and no fee account");

    const foreign = await relayCard(gw.handler, gw.card.tap({ recipient: newKey() }), {
      ensureAtas: [
        { owner: gw.card.recipientOwner, mint: WSOL_MINT, tokenProgram: SPL_TOKEN_PROGRAM_ID },
        { owner: gw.card.recipientOwner, mint: USDC, tokenProgram: TOKEN_2022_PROGRAM_ID },
      ],
    });
    assert.equal(foreign.status, 200, JSON.stringify(await foreign.clone().json()));
    assert.deepEqual(createdAtas(gw.chain.sent[1]), []);
  }

  // An unpaid tap on a cost-recovery gateway is never given a token account.
  {
    const gw = cardGateway("cost-recovery", (card) => [card.recipientAta]);
    const res = await relayCard(gw.handler, gw.card.tap(), { ensureAtas: [gw.card.recipientHint] });
    assert.equal(res.status, 402);
    assert.equal((await res.json()).error, "CARD_ATA_SPONSORSHIP_DISABLED");
    assert.equal(gw.chain.sent.length, 0);
  }
});

test("With AUTO_CREATE_ATAS=false a quote that asks for token-account creation is rejected, no rent is quoted, and existence is only reported from a lookup", async () => {
  for (const pricingMode of ["cost-recovery", "subsidized"]) {
    const op = parseOperatorSecretKey("74".repeat(32));
    const card = usdcCard(op);
    const missing = new Set([card.recipientAta]);
    const lookups = [];
    const inspector = rentInspector({ async accountExists(address) { lookups.push(address); return !missing.has(address); } });
    const chain = mockChain({ missing, accounts: new Map([[card.cardPdaAddress, card.account]]) });
    const gw = liveGateway({ pricingMode, chain, secretByte: "74", policy: { autoCreateAtas: false, inspector } });

    for (const body of [
      { operation: "card_pay", mint: USDC, createRecipientAta: true },
      { operation: "spend", mint: USDC, createRecipientAta: true },
      { operation: "swap", mint: USDC, createEscrowAta: true },
      { operation: "exit", mint: USDC, extraAtaCount: 1 },
    ]) {
      const res = await gw.handler(post("/v1/quote", body));
      const json = await res.json();
      assert.equal(res.status, 400, `${pricingMode} ${JSON.stringify(body)} -> ${JSON.stringify(json)}`);
      assert.equal(json.error, "INVALID_REQUEST");
      assert.match(json.message, /AUTO_CREATE_ATAS=false/);
    }

    // Without a creation request the quote carries no token-account rent.
    const plain = await (await gw.handler(post("/v1/quote", { operation: "card_pay", mint: USDC }))).json();
    assert.equal(plain.ataCreationRentLamports, "0");
    assert.equal(plain.feeAtaExists, undefined, "a card tap collects no fee, so the fee account was not looked up and is not reported");
    const spend = await (await gw.handler(post("/v1/quote", { operation: "spend", mint: USDC }))).json();
    assert.equal(spend.ataCreationRentLamports, "0");
    if (pricingMode === "cost-recovery") {
      assert.equal(spend.feeAtaExists, true);
      assert.ok(lookups.includes(usdcAta(op.publicKey)), "the reported existence comes from a lookup of the fee account");
    } else {
      assert.equal(spend.feeAtaExists, undefined);
    }

    // The relay refuses a tap that needs the missing account instead of sending one that cannot settle.
    const res = await relayCard(gw.handler, card.tap(), { ensureAtas: [card.recipientHint] });
    assert.equal(res.status, 422);
    assert.equal((await res.json()).error, "ATA_REQUIRES_PRECREATION");
    assert.equal(chain.sent.length, 0);
    assert.equal(await gw.policy.getDailySponsoredLamports(), 0n);

    // Once the account exists the same tap relays, and nothing is created.
    missing.clear();
    const ok = await relayCard(gw.handler, card.tap(), { ensureAtas: [card.recipientHint] });
    assert.equal(ok.status, 200, JSON.stringify(await ok.clone().json()));
    assert.deepEqual(createdAtas(chain.sent[0]), []);
  }

  // A cost-recovery gateway that cannot create its own missing fee account says so instead of quoting.
  const op = parseOperatorSecretKey("75".repeat(32));
  const noFeeAccount = new GatewayPolicyEngine({
    programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "cost-recovery", mintPolicy: "any", solPriceUsd: 150,
    autoCreateAtas: false, inspector: rentInspector({ async accountExists() { return false; } }),
  });
  await assert.rejects(
    () => noFeeAccount.quoteAsync({ operation: "spend", mint: USDC }),
    (e) => e.status === 503 && e.code === "FEE_ACCOUNT_MISSING",
  );
  const nativeQuote = await noFeeAccount.quoteAsync({ operation: "exit", mint: SYSTEM_PROGRAM_ID, nOut: 0 });
  assert.equal(nativeQuote.ataCreationRentLamports, "0", "a SOL fee is paid to the operator's wallet, which needs no token account");
  assert.equal(nativeQuote.feeAtaExists, undefined, "and no token account was looked up, so none is reported");
});

test("An honest SDK client is not rejected by the account checks: every instruction kind, built by the SDK, relays", async () => {
  const BIG_FEE = 10_000_000_000n;
  const sponsored = routedGateway({ pricingMode: "subsidized" });
  const paid = routedGateway({ pricingMode: "cost-recovery" });
  let nfSeed = 0;
  const nextNf = () => {
    nfSeed += 1;
    const out = new Uint8Array(32).fill(0x80);
    out[0] = nfSeed & 0xff;
    out[1] = nfSeed >> 8;
    return out;
  };
  const counts = {};
  /** Relays one case on the sponsored gateway and, when it pays a fee, on the cost-recovery one. */
  const expectRelayed = async (group, label, build, send) => {
    for (const gw of [sponsored, paid]) {
      const built = build(gw.op);
      if (gw === paid && !built.paysFee) continue;
      const before = gw.calls.vault + gw.calls.card;
      const res = await send(gw, built);
      const body = await res.json();
      assert.equal(res.status, 200, `${group} ${label} (${gw.policy.config.pricingMode}): ${JSON.stringify(body)}`);
      assert.equal(body.status, "confirmed");
      assert.equal(gw.calls.vault + gw.calls.card, before + 1, `${group} ${label}: the executor was called once`);
      const passed = built.card ? gw.calls.cardParams.at(-1).accounts : gw.calls.vaultParams.at(-1).settlementAccounts;
      assert.deepEqual(passed, built.ix.keys, `${group} ${label}: the SDK's accounts reach the executor unchanged`);
      counts[group] = (counts[group] ?? 0) + 1;
    }
  };

  /**
   * Outputs and public amount of a spend, as SDK builder fields. `0x04` and `0x13` carry the output
   * commitments; `0x14` only says which outputs exist.
   */
  const SHAPES = {
    exit: (recipient) => ({ pubAmount: 700_000n, recipient }),
    "exit with change": (recipient, forFinish) => ({
      pubAmount: 700_000n, recipient, sb55: CHANGE_BACKUP, ...(forFinish ? { hasChg: true } : { cmChg: DIGEST }),
    }),
    "transfer, compact memo": (_recipient, forFinish) => ({
      sb55: CHANGE_BACKUP, bobCh55: COMPACT_MEMO, ...(forFinish ? { hasChg: true, hasBob: true } : { cmChg: DIGEST, cmBob: DIGEST }),
    }),
    "transfer, X-Wing mail": (_recipient, forFinish) => ({
      sb55: CHANGE_BACKUP, bobXwing: XWING_MAIL, ...(forFinish ? { hasChg: true, hasBob: true } : { cmChg: DIGEST, cmBob: DIGEST }),
    }),
  };
  const recipientOf = (token) => (token ? usdcAta(newKey()) : newKey());
  const feeFields = (op, token, fee) => (fee > 0n ? { relayerFee: fee, feeDest: token ? usdcAta(op.publicKey) : op.publicKey } : {});

  // 0x04 SpendMasp.
  for (const token of [false, true]) for (const [shape, fields] of Object.entries(SHAPES)) for (const fee of [0n, BIG_FEE]) for (const useCheckpoint of [false, true]) {
    await expectRelayed("ixSpendMasp", `${token ? "USDC" : "SOL"} ${shape} fee=${fee} checkpoint=${useCheckpoint}`, (op) => ({
      paysFee: fee > 0n,
      ix: ixSpendMasp({
        programId: PID, payer: op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, liveNextSeq: 8, liveNfCount: 0, nf1: nextNf(),
        imtWit1: blankWitness(0), ...(useCheckpoint ? { useCheckpoint: true, targetSeq: 8 } : {}), ...assetOf(token), ...fields(recipientOf(token), false),
        ...feeFields(op, token, fee), memoPage1: 0, ctPage: 0, proofBuf: { address: WSOL_MINT, autoClose: true }, proofInline: new Uint8Array(0),
      }),
    }), (gw, built) => relayVault(gw.handler, "spend", built.ix));
  }

  // 0x13 StartResumableSpend + 0x14 FinishResumableSpend.
  for (const suiteId of [SUITE_1IN_UNION, SUITE_2IN_UNION]) for (const token of [false, true]) for (const [shape, fields] of Object.entries(SHAPES)) for (const fee of [0n, BIG_FEE]) for (const useCheckpoint of [false, true]) {
    await expectRelayed("ixStartResumableSpend + ixFinishResumableSpend", `suite ${suiteId} ${token ? "USDC" : "SOL"} ${shape} fee=${fee} checkpoint=${useCheckpoint}`, (op) => {
      const nf1 = nextNf();
      const nf2 = suiteId === SUITE_2IN_UNION ? nextNf() : undefined;
      const recipient = recipientOf(token);
      const start = ixStartResumableSpend({
        programId: PID, payer: op.publicKey, epoch: 0, suiteId, pstateNonce: 9n, nf1, nf2, assetId: assetOf(token).assetId,
        ...(useCheckpoint ? { useCheckpoint: true, targetSeq: 8 } : {}), ...fields(recipient, false), ...feeFields(op, token, fee), proofBuf: WSOL_MINT,
      });
      const ix = ixFinishResumableSpend({
        programId: PID, payer: op.publicKey, epoch: 0, suiteId, proofState: start.proofStateAddress, proofBuf: WSOL_MINT, liveNextSeq: 8,
        liveNfCount: 0, nf1, imtWit1: blankWitness(0), ...(nf2 ? { nf2: { nf: nf2, imtWit: blankWitness(0) } } : {}),
        ...assetOf(token), ...fields(recipient, true), ...feeFields(op, token, fee), memoPage1: 0, ctPage: 0,
      });
      return { paysFee: fee > 0n, ix, start: start.instruction, suiteId };
    }, (gw, built) => relayVault(gw.handler, "resumable_spend", built.ix, {
      suiteId: built.suiteId, startIxBase64: b64(built.start.data), startAccounts: built.start.keys,
    }));
  }

  // 0x05 ExecViaEscrowMasp and 0x0D OpenDefiEscrow (USDC -> WSOL through a router).
  const routerIxData = new Uint8Array(48).fill(2);
  for (const fee of [0n, BIG_FEE]) for (const change of [false, true]) for (const useCheckpoint of [false, true]) for (const refundLeftover of [false, true]) {
    const label = `fee=${fee} change=${change} checkpoint=${useCheckpoint} refundLeftover=${refundLeftover}`;
    const escrowFields = (op, nf1) => {
      const escrowAuth = escrowOf(nf1);
      return {
        programId: PID, payer: op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: 8, useCheckpoint, liveNextSeq: 8, liveNfCount: 0,
        nf1, imtWit1: blankWitness(0), ...(change ? { cmChg: DIGEST, sb55: CHANGE_BACKUP } : {}), swapInAmount: 1_000_000n, relayerFee: fee,
        minOut: 1n, refundLeftover, srcAssetId: deriveAssetId(USDC, 6), srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID,
        escrowSrcAta: usdcAta(escrowAuth), escrowDstAta: deriveAssociatedTokenAddress(escrowAuth, WSOL_MINT, SPL_TOKEN_PROGRAM_ID),
        dstAssetId: deriveAssetId(WSOL_MINT, 9), routerProg: ROUTER_PROGRAM, recBundle: new Uint8Array(146).fill(1), escrowSalt: ESCROW_SALT, cancelHash: ticketCancelHash(CANCEL_KEY),
        feeDest: fee > 0n ? usdcAta(op.publicKey) : undefined, proofInline: new Uint8Array(0),
      };
    };
    await expectRelayed("ixExecViaEscrowMasp", label, (op) => {
      const nf1 = nextNf();
      const routerAccs = routerAccounts(nf1, 10);
      return {
        paysFee: fee > 0n,
        ix: ixExecViaEscrowMasp({ ...escrowFields(op, nf1), dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID, routerAccs, routerIxData, memoPage1: 0 }),
      };
    }, (gw, built) => relayVault(gw.handler, "escrow", built.ix));
    if (!refundLeftover) continue;
    if (fee === 0n) {
      // An open always pays for the rent it locks; without a fee it is refused in either pricing mode.
      for (const gw of [sponsored, paid]) {
        const nf1 = nextNf();
        const routerAccs = routerAccounts(nf1, 10);
        const { routerIxHash, routerAccsHash } = hashRouterSpec(routerIxData, routerAccs);
        const ix = ixOpenDefiEscrow({ ...escrowFields(gw.op, nf1), expirySlot: 100_000n, nRouter: routerAccs.length, routerIxHash, routerAccsHash, memoPage: 0 });
        const res = await relayVault(gw.handler, "heavy_open", ix);
        assert.equal(res.status, 402, `ixOpenDefiEscrow ${label} (${gw.policy.config.pricingMode})`);
        assert.equal((await res.json()).error, "FEE_REQUIRED");
      }
      continue;
    }
    await expectRelayed("ixOpenDefiEscrow", label, (op) => {
      const nf1 = nextNf();
      const routerAccs = routerAccounts(nf1, 10);
      const { routerIxHash, routerAccsHash } = hashRouterSpec(routerIxData, routerAccs);
      const ix = ixOpenDefiEscrow({ ...escrowFields(op, nf1), expirySlot: 100_000n, nRouter: routerAccs.length, routerIxHash, routerAccsHash, memoPage: 0 });
      return {
        paysFee: fee > 0n,
        ix,
      };
    }, (gw, built) => relayVault(gw.handler, "heavy_open", built.ix));
  }

  // 0x0E SettleDefiEscrow: router execution, router execution across a page rollover, the owner's cancellation, and the refund form.
  for (const [label, build] of [
    ["router execution", (op) => heavySettle(op, 0x71, { routerAccs: routerAccounts(nf(0x71), 20), routerIxData })],
    ["router execution with rollover pages", (op) => heavySettle(op, 0x72, { routerAccs: routerAccounts(nf(0x72), 20), routerIxData, liveNextSeq: 255, memoPage2: 1 })],
    ["cancelled by its owner", (op) => heavySettle(op, 0x74, { routerAccs: routerAccounts(nf(0x74), 20), routerIxData, cancelKey: CANCEL_KEY })],
    ["refund after expiry", (op) => {
      const nf1 = nf(0x73);
      const escrowAuth = escrowOf(nf1);
      const ix = ixSettleDefiEscrow({
        programId: PID, payer: op.publicKey, epoch: 0, nf1, escrowSalt: ESCROW_SALT, srcAssetId: deriveAssetId(USDC, 6), srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID,
        escrowSrcAta: usdcAta(escrowAuth), escrowDstAta: deriveAssociatedTokenAddress(escrowAuth, WSOL_MINT, SPL_TOKEN_PROGRAM_ID),
        dstAssetId: deriveAssetId(WSOL_MINT, 9), dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID, liveNextSeq: 8, refundLeftover: true, memoPage1: 0,
      });
      CHAIN_ACCOUNTS.set(ix.keys[4].pubkey, ticketFor(ix, nf1, { routerAccs: routerAccounts(nf1, 20), routerIxData, expirySlot: 999n }));
      return ix;
    }],
  ]) {
    await expectRelayed("ixSettleDefiEscrow", label, (op) => ({ paysFee: true, ix: build(op) }), (gw, built) => relayVault(gw.handler, "heavy_settle", built.ix, { proofBase64: undefined }));
  }

  // 0x0F CardPay, 0x11 CardReclaim, 0x12 CardSwap.
  const cardCases = [];
  for (const token of [false, true]) {
    const cardAta = token ? newKey() : undefined;
    const cardFields = (op, cardPdaAddress) =>
      token
        ? { programId: PID, payer: op.publicKey, cardPda: cardPdaAddress, assetKind: ASSET_KIND.SPL_TOKEN, cardAta, mint: USDC, tokenProg: SPL_TOKEN_PROGRAM_ID }
        : { programId: PID, payer: op.publicKey, cardPda: cardPdaAddress, assetKind: ASSET_KIND.NATIVE_SOL };
    const reclaimDest = token ? usdcAta(newKey()) : newKey();
    const account = cardAccountData({ assetKind: token ? ASSET_KIND.SPL_TOKEN : ASSET_KIND.NATIVE_SOL, mint: USDC, cardAta, reclaimDest });
    for (const fee of [0n, 5_000n]) {
      cardCases.push(["ixCardPay", `${token ? "USDC" : "SOL"} fee=${fee}`, account, (op, cardPdaAddress) => ixCardPay({
        ...cardFields(op, cardPdaAddress), recipient: token ? usdcAta(newKey()) : newKey(),
        feeDest: fee > 0n ? (token ? usdcAta(op.publicKey) : op.publicKey) : undefined, flags: 0, leafIdx: 1, amount: 1_000n, fee,
        expirySlot: 900_000n, proof: new Uint8Array(CARD_PROOF_LEN).fill(3),
      })]);
    }
    for (const cold of [false, true]) {
      cardCases.push(["ixCardReclaim", `${token ? "USDC" : "SOL"} ${cold ? "cold signature" : "inactivity"}`, account, (op, cardPdaAddress) => ixCardReclaim({
        ...cardFields(op, cardPdaAddress), reclaimDest, coldSig: cold ? signCardReclaim(reclaimDest) : undefined,
      })]);
    }
  }
  const swapCardAta = newKey();
  cardCases.push(["ixCardSwap", "USDC -> WSOL", cardAccountData({ assetKind: ASSET_KIND.SPL_TOKEN, mint: USDC, cardAta: swapCardAta }), (op, cardPdaAddress) => ixCardSwap({
    programId: PID, payer: op.publicKey, cardPda: cardPdaAddress, cardAta: swapCardAta, dstAta: newKey(), srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID,
    dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID, routerProg: ROUTER_PROGRAM,
    routerAccs: Array.from({ length: 12 }, () => ({ pubkey: newKey(), isSigner: false, isWritable: true })), flags: 0, leafIdx: 2, maxIn: 1_000n,
    minOut: 1n, expirySlot: 900_000n, proof: new Uint8Array(CARD_PROOF_LEN).fill(5), routerIxData,
  })]);
  for (const [group, label, account, build] of cardCases) {
    const cardPdaAddress = newKey();
    CHAIN_ACCOUNTS.set(cardPdaAddress, account);
    await expectRelayed(group, label, (op) => ({ paysFee: true, card: true, ix: build(op, cardPdaAddress) }), (gw, built) => relayCard(gw.handler, built.ix));
  }

  assert.deepEqual(counts, {
    ixSpendMasp: 48,
    "ixStartResumableSpend + ixFinishResumableSpend": 96,
    ixExecViaEscrowMasp: 24,
    ixOpenDefiEscrow: 8,
    ixSettleDefiEscrow: 8,
    ixCardPay: 8,
    ixCardReclaim: 8,
    ixCardSwap: 2,
  });
});
