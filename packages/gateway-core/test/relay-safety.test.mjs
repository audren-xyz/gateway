// What a relay may cost the operator before, during and after settlement: every instruction here is
// built by the published SDK and driven through the router, and where a transaction is inspected,
// through the real RPC executor against a mock Solana RPC.
import test from "node:test";
import assert from "node:assert/strict";
import {
  createGatewayHandler,
  deriveAssociatedTokenAddress,
  GatewayPolicyEngine,
  InMemoryCounterStore,
  inspectSerializedTransaction,
  MAX_IMT_WITNESS_BYTES,
  parseOperatorSecretKey,
  ProofBufSlotAllocator,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  UpstreamError,
  validateMintRates,
  WSOL_MINT,
  followsStoredOperation,
} from "../dist/index.js";
import {
  ASSET_KIND,
  CARD_PROOF_LEN,
  deriveAssetId,
  ixCardSwap,
  ixFinishResumableSpend,
  ixSpendMasp,
  ixStartResumableSpend,
} from "@audren-xyz/sdk";
import { b64, CHAIN_ACCOUNTS, post, relayExecutorMock, rentInspector, signCardIx, usedLedger } from "./fixtures.mjs";
import {
  directExit,
  assetOf,
  ATA_PROGRAM,
  audrenIx,
  BASE_FEE,
  CHANGE_BACKUP,
  createdAtas,
  DIGEST,
  heavyOpen,
  heavySettle,
  liveGateway,
  mockChain,
  newKey,
  nf,
  PID,
  PROOF,
  relayCard,
  relayVault,
  ROUTER_PROGRAM,
  routedGateway,
  routerAccounts,
  usdcAta,
  usdcCard,
  USDC,
  XWING_MAIL,
  ticketFor,
  holdLamports,
} from "./relay-harness.mjs";

const MINUTE = 60_000;
const rentOf = (space) => BigInt(space + 128) * 2575n;

/** `0x13` + `0x14` for a USDC exit with change, optionally with a second input and a first-contact recipient note. */
function resumableUsdcExit(op, { nfA, nfB, recipient, fee = 0n, witnessBytes = 104, xwing = false }) {
  const suiteId = nfB ? SUITE_2IN_UNION : SUITE_1IN_UNION;
  const common = { programId: PID, payer: op.publicKey, epoch: 0, suiteId };
  const feeFields = fee > 0n ? { relayerFee: fee, feeDest: usdcAta(op.publicKey) } : {};
  const start = ixStartResumableSpend({
    ...common, pstateNonce: 1n, nf1: nfA, nf2: nfB, cmChg: DIGEST, ...(xwing ? { cmBob: DIGEST, bobXwing: XWING_MAIL } : {}),
    pubAmount: 2_000_000n, recipient, assetId: deriveAssetId(USDC), sb55: CHANGE_BACKUP, proofBuf: WSOL_MINT, ...feeFields,
  });
  const finish = ixFinishResumableSpend({
    ...common, proofState: start.proofStateAddress, proofBuf: WSOL_MINT, liveNextSeq: 8, liveNfCount: 0, nf1: nfA,
    imtWit1: new Uint8Array(witnessBytes), ...(nfB ? { nf2: { nf: nfB, imtWit: new Uint8Array(witnessBytes) } } : {}),
    hasChg: true, hasBob: xwing, pubAmount: 2_000_000n, recipient, ...assetOf(true), sb55: CHANGE_BACKUP,
    ...(xwing ? { bobXwing: XWING_MAIL } : {}), memoPage1: 0, ctPage: 0, ...feeFields,
  });
  return {
    start: start.instruction,
    finish,
    body: (overrides = {}) => ({
      kind: "resumable_spend", suiteId, proofBase64: b64(new Uint8Array(nfB ? 18_293 : 12_000).fill(5)),
      startIxBase64: b64(overrides.start ?? start.instruction.data), startAccounts: start.instruction.keys,
      settlementIxBase64: b64(overrides.finish ?? finish.data), settlementAccounts: finish.keys,
    }),
  };
}

const appended = (bytes, n = 1) => {
  const out = new Uint8Array(bytes.length + n);
  out.set(bytes);
  return out;
};
const isOnlyAtaCreation = (entry) => entry.tx.instructions.every((i) => i.programId === ATA_PROGRAM);

test("A token account is created only inside the settlement transaction; when the two do not fit together the relay is refused before anything is sent", async () => {
  const owner = newKey();
  const recipient = usdcAta(owner);
  const ensureAtas = [{ owner, mint: USDC, tokenProgram: SPL_TOKEN_PROGRAM_ID }];
  const quoteBody = { operation: "spend", mint: USDC, suiteId: SUITE_2IN_UNION, nOut: 2, kemCount: 1, isResumable: true, createRecipientAta: true };
  const attempt = async (witnessBytes, recipientMissing) => {
    const chain = mockChain({ missing: new Set(recipientMissing ? [recipient] : []) });
    const gw = liveGateway({ pricingMode: "cost-recovery", chain, imt: { buildWitness: () => new Uint8Array(witnessBytes) } });
    const fee = BigInt((await gw.policy.quoteAsync({ ...quoteBody, extraAtaCount: 0 })).totalFeeAtomic);
    const built = resumableUsdcExit(gw.op, { nfA: nf(0x31), nfB: nf(0x32), recipient, fee, witnessBytes, xwing: true });
    const res = await gw.handler(post("/v1/relay/vault", { ...built.body(), ensureAtas }));
    return { gw, res, body: await res.json(), built };
  };

  // Small witnesses: the account is created in the same transaction as 0x14, and in no other.
  const small = await attempt(104, true);
  assert.equal(small.res.status, 200, JSON.stringify(small.body));
  const finishTx = small.gw.chain.sent.find((e) => audrenIx(e, 0x14));
  assert.deepEqual(createdAtas(finishTx), [recipient]);
  assert.equal(small.gw.chain.sent.filter(isOnlyAtaCreation).length, 0, "no transaction exists only to create token accounts");
  assert.equal(small.gw.chain.sent.filter((e) => createdAtas(e).length > 0).length, 1);

  // Growing the witnesses reaches a size where 0x14 fits alone but not with the creation.
  let window = null;
  for (let w = 136; w <= MAX_IMT_WITNESS_BYTES && !window; w += 32) {
    const withCreation = await attempt(w, true);
    if (withCreation.res.status === 200) continue;
    window = { w, withCreation };
  }
  assert.ok(window, "some witness size leaves no room for the creation");
  assert.equal(window.withCreation.res.status, 422);
  assert.equal(window.withCreation.body.error, "ATA_REQUIRES_PRECREATION", "the settlement alone still fits, so this is not TX_TOO_LARGE");
  assert.equal(window.withCreation.gw.chain.sent.length, 0, "refused before chunk 0: nothing was broadcast");
  assert.equal(await window.withCreation.gw.policy.getDailySponsoredLamports(), 0n, "and nothing stays held");
  // The same settlement relays once the account exists.
  const preCreated = await attempt(window.w, false);
  assert.equal(preCreated.res.status, 200, JSON.stringify(preCreated.body));
  assert.equal(preCreated.gw.chain.sent.filter((e) => createdAtas(e).length > 0).length, 0);

  // The quote says the same thing first: a spend whose creations cannot fit is not quoted.
  const quoteGw = liveGateway({ pricingMode: "cost-recovery", sync: { ...usedLedger(), maxImtWitnessBytes: () => MAX_IMT_WITNESS_BYTES } });
  const refusedQuote = await quoteGw.handler(post("/v1/quote", quoteBody));
  assert.equal(refusedQuote.status, 422);
  assert.equal((await refusedQuote.json()).error, "TX_TOO_LARGE");
  assert.equal((await quoteGw.handler(post("/v1/quote", { ...quoteBody, suiteId: SUITE_1IN_UNION, kemCount: 0 }))).status, 200);
});

test("An instruction with bytes after its last field is refused for every relayable instruction, before the executor is reached", async () => {
  const gw = routedGateway({ pricingMode: "subsidized" });
  const routerIxData = new Uint8Array(40).fill(2);
  const vault = async (kind, data, keys, extra = {}) => {
    const res = await gw.handler(post("/v1/relay/vault", { kind, suiteId: SUITE_1IN_UNION, proofBase64: b64(PROOF), settlementIxBase64: b64(data), settlementAccounts: keys, ...extra }));
    return { status: res.status, error: (await res.json()).error };
  };
  const refused = { status: 400, error: "INVALID_SETTLEMENT_IX" };

  const spend = directExit(gw.op, { nfByte: 0x11, recipient: newKey() });
  assert.deepEqual(await vault("exit", appended(spend.data), spend.keys), refused, "0x04 with one trailing byte");
  assert.equal((await vault("exit", spend.data, spend.keys)).status, 200, "0x04 at its exact length");

  const resumable = resumableUsdcExit(gw.op, { nfA: nf(0x12), recipient: usdcAta(newKey()) });
  const send = async (overrides) => {
    const res = await gw.handler(post("/v1/relay/vault", resumable.body(overrides)));
    return { status: res.status, error: (await res.json()).error };
  };
  assert.deepEqual(await send({ start: appended(resumable.start.data) }), refused, "0x13 with one trailing byte");
  assert.deepEqual(await send({ finish: appended(resumable.finish.data) }), refused, "0x14 with one trailing byte");
  assert.deepEqual(await send({ finish: appended(resumable.finish.data, 75) }), refused, "0x14 padded by the size of a token-account creation");
  assert.equal((await send({})).status, 200, "0x13 + 0x14 at their exact lengths");

  const open = heavyOpen(gw.op, 0x14, { routerAccs: routerAccounts(nf(0x14), 8), routerIxData, relayerFee: 5_000_000n });
  assert.deepEqual(await vault("heavy_open", appended(open.data), open.keys), refused, "0x0D with one trailing byte");
  assert.deepEqual(await vault("heavy_open", open.data.subarray(0, open.data.length - 1), open.keys), refused, "0x0D one byte short");
  assert.equal((await vault("heavy_open", open.data, open.keys)).status, 200, "0x0D at its exact length");

  const settle = heavySettle(gw.op, 0x13, { routerAccs: routerAccounts(nf(0x13), 8), routerIxData });
  const refund = { data: new Uint8Array([0x0e, 1]), keys: settle.keys.slice(0, 18) };
  const settleRoute = { routerAccs: settle.keys.slice(19), routerIxData };
  assert.deepEqual(await vault("heavy_settle", appended(refund.data), refund.keys, { proofBase64: undefined }), refused, "0x0E refund form with a trailing byte");
  assert.deepEqual(await vault("heavy_settle", new Uint8Array([0x0e, 0, 2, 9, 9]), settle.keys, { proofBase64: undefined }), refused, "0x0E with an unknown flag");
  assert.deepEqual(await vault("heavy_settle", new Uint8Array([0x0e, 2]), refund.keys, { proofBase64: undefined }), refused, "0x0E with an unknown mode");
  CHAIN_ACCOUNTS.set(settle.keys[4].pubkey, ticketFor(settle, nf(0x13), { ...settleRoute, expirySlot: 999n }));
  assert.equal((await vault("heavy_settle", refund.data, refund.keys, { proofBase64: undefined })).status, 200);

  // Card instructions: 924 B, 2 B or 578 B, and 926 B plus exactly the router data they declare.
  const card = usdcCard(gw.op);
  const tap = card.tap();
  const swap = ixCardSwap({
    programId: PID, payer: gw.op.publicKey, cardPda: card.cardPdaAddress, cardAta: card.cardAta, dstAta: newKey(), srcMint: USDC,
    srcTokProg: SPL_TOKEN_PROGRAM_ID, dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID, routerProg: ROUTER_PROGRAM,
    routerAccs: [{ pubkey: newKey(), isSigner: false, isWritable: true }], flags: 0, leafIdx: 1, maxIn: 5n, minOut: 1n, expirySlot: 9n,
    proof: new Uint8Array(CARD_PROOF_LEN).fill(1), routerIxData,
  });
  const cardRes = async (data, keys) => {
    const res = await gw.handler(post("/v1/relay/card", { instructionBase64: b64(data), accounts: keys }));
    return { status: res.status, error: (await res.json()).error };
  };
  const badCard = { status: 400, error: "INVALID_CARD_INSTRUCTION" };
  const before = gw.calls.card;
  assert.deepEqual(await cardRes(appended(tap.data), tap.keys), badCard, "0x0F at 925 B");
  assert.deepEqual(await cardRes(tap.data.subarray(0, 923), tap.keys), badCard, "0x0F at 923 B");
  assert.deepEqual(await cardRes(new Uint8Array([0x11, 1, 0]), tap.keys.slice(0, 6)), badCard, "0x11 inactivity form with a trailing byte");
  assert.deepEqual(await cardRes(new Uint8Array([0x11, 0, 0]), tap.keys.slice(0, 6)), badCard, "0x11 cold form without its signature");
  assert.deepEqual(await cardRes(appended(swap.data), swap.keys), badCard, "0x12 longer than its declared router data");
  assert.equal(gw.calls.card, before, "none of them reached the executor");
  assert.equal((await cardRes(signCardIx(tap.data, tap.keys), tap.keys)).status, 200);
  assert.equal((await cardRes(signCardIx(swap.data, swap.keys), swap.keys)).status, 200);
});

test("The gateway chooses the compute-unit limit: a caller can raise it but never lower it", async () => {
  const gw = liveGateway({ pricingMode: "subsidized" });
  const limitOf = (tag) => gw.chain.sent.find((e) => audrenIx(e, tag)).tx.computeUnitLimit;

  const resumable = resumableUsdcExit(gw.op, { nfA: nf(0x41), recipient: usdcAta(newKey()) });
  const r1 = await gw.handler(post("/v1/relay/vault", { ...resumable.body(), computeUnitLimit: 1 }));
  assert.equal(r1.status, 200, JSON.stringify(await r1.clone().json()));
  assert.equal(limitOf(0x13), 1_300_000);
  assert.equal(limitOf(0x14), 950_000, "a limit of 1 does not starve the settlement the operator paid to reach");

  gw.chain.sent.length = 0;
  const raised = resumableUsdcExit(gw.op, { nfA: nf(0x42), recipient: usdcAta(newKey()) });
  assert.equal((await gw.handler(post("/v1/relay/vault", { ...raised.body(), computeUnitLimit: 1_200_000 }))).status, 200);
  assert.equal(limitOf(0x14), 1_200_000, "a higher limit is honoured");

  gw.chain.sent.length = 0;
  const direct = directExit(gw.op, { nfByte: 0x43, recipient: newKey() });
  assert.equal((await relayVault(gw.handler, "exit", direct, { computeUnitLimit: 1 })).status, 200);
  assert.equal(limitOf(0x04), 1_400_000);

  gw.chain.sent.length = 0;
  const card = usdcCard(gw.op);
  const cardGw = liveGateway({ pricingMode: "subsidized", chain: mockChain({ accounts: new Map([[card.cardPdaAddress, card.account]]) }) });
  assert.equal((await relayCard(cardGw.handler, card.tap(), { computeUnitLimit: 1 })).status, 200);
  assert.equal(cardGw.chain.sent[0].tx.computeUnitLimit, 300_000);
  for (const bad of [0, -5, 1.5, "1400000", 1_400_001]) {
    const res = await relayVault(gw.handler, "exit", directExit(gw.op, { nfByte: 0x44, recipient: newKey() }), { computeUnitLimit: bad });
    assert.equal(res.status, 400, `computeUnitLimit ${JSON.stringify(bad)}`);
  }
});

test("A payout that cannot land is refused before the operator pays: a missing token account that is not a named owner's, or a new SOL account below rent", async () => {
  const stranger = newKey();
  const owner = newKey();
  const ownerAta = usdcAta(owner);
  const freshWallet = newKey();
  const missing = new Set([stranger, ownerAta, freshWallet]);
  const gw = routedGateway({ pricingMode: "subsidized", executor: { async findMissingAccounts(addresses) { return addresses.filter((a) => missing.has(a)); } } });
  const send = async (ix, extra = {}) => {
    const res = await relayVault(gw.handler, "exit", ix, extra);
    return { status: res.status, body: await res.json() };
  };

  const toStranger = await send(directExit(gw.op, { nfByte: 0x51, token: true, recipient: stranger }));
  assert.equal(toStranger.status, 422);
  assert.equal(toStranger.body.error, "RECIPIENT_ACCOUNT_MISSING");
  // The same missing account is fine when it is the associated token account of an owner the caller names:
  // it is priced and created with the settlement.
  const toOwner = await send(directExit(gw.op, { nfByte: 0x52, token: true, recipient: ownerAta }), { ensureAtas: [{ owner, mint: USDC, tokenProgram: SPL_TOKEN_PROGRAM_ID }] });
  assert.equal(toOwner.status, 200, JSON.stringify(toOwner.body));
  assert.deepEqual(gw.calls.vaultParams.at(-1).createAtas, [{ owner, mint: USDC, tokenProgram: SPL_TOKEN_PROGRAM_ID }]);
  // A hint for some other owner does not make the recipient slot creatable.
  const wrongHint = await send(directExit(gw.op, { nfByte: 0x53, token: true, recipient: stranger }), { ensureAtas: [{ owner, mint: USDC, tokenProgram: SPL_TOKEN_PROGRAM_ID }] });
  assert.equal(wrongHint.body.error, "RECIPIENT_ACCOUNT_MISSING");
  // An existing token account needs no hint, and nothing is created.
  const existing = await send(directExit(gw.op, { nfByte: 0x54, token: true, recipient: newKey() }));
  assert.equal(existing.status, 200);
  assert.deepEqual(gw.calls.vaultParams.at(-1).createAtas, []);

  // Native SOL: 890,879 lamports cannot open a new account; 890,880 can; any amount reaches an existing one.
  const dust = await send(directExit(gw.op, { nfByte: 0x55, recipient: freshWallet, pubAmount: 890_879n }));
  assert.equal(dust.status, 422);
  assert.equal(dust.body.error, "RECIPIENT_ACCOUNT_MISSING");
  assert.equal((await send(directExit(gw.op, { nfByte: 0x56, recipient: freshWallet, pubAmount: 890_880n }))).status, 200);
  assert.equal((await send(directExit(gw.op, { nfByte: 0x57, recipient: newKey(), pubAmount: 1n }))).status, 200);
  assert.equal(gw.calls.vault, 4, "only the four relays that can land reached the executor");
});

test("The executor creates exactly the token accounts the router priced: one that goes missing afterwards is not created at the operator's cost", async () => {
  const owner = newKey();
  const recipient = usdcAta(owner);
  const missing = new Set();
  const chain = mockChain({ missing });
  let verifying = () => {};
  const gw = liveGateway({ pricingMode: "cost-recovery", chain });
  // The account exists when the router looks, and is closed while the proof is being verified.
  const handler = createGatewayHandler({
    sync: usedLedger(), pool: new ProofBufSlotAllocator({ programId: PID, feePayer: gw.op.publicKey }), policy: gw.policy,
    verifyProof: () => { verifying(); return true; }, executor: gw.executor, logger: () => {},
  });
  verifying = () => missing.add(recipient);
  const fee = BigInt((await gw.policy.quoteAsync({ operation: "exit", mint: USDC, nOut: 0 })).totalFeeAtomic);
  const res = await relayVault(handler, "exit", directExit(gw.op, { nfByte: 0x61, token: true, recipient, fee }), {
    ensureAtas: [{ owner, mint: USDC, tokenProgram: SPL_TOKEN_PROGRAM_ID }],
  });
  assert.equal(res.status, 200, JSON.stringify(await res.clone().json()));
  assert.equal(missing.has(recipient), true, "the account was closed after the router priced the relay without it");
  assert.equal(chain.sent.filter((e) => createdAtas(e).length > 0).length, 0, "the settlement carries no creation the fee did not pay for");

  // When it is missing at the router's check it is priced, and created in the settlement.
  const chain2 = mockChain({ missing: new Set([recipient]) });
  const gw2 = liveGateway({ pricingMode: "cost-recovery", chain: chain2 });
  const quote = await gw2.policy.quoteAsync({ operation: "exit", mint: USDC, nOut: 0, extraAtaCount: 1 });
  assert.equal(quote.ataCreationRentLamports, rentOf(165).toString());
  const underpaid = await relayVault(gw2.handler, "exit", directExit(gw2.op, { nfByte: 0x62, token: true, recipient, fee }), {
    ensureAtas: [{ owner, mint: USDC, tokenProgram: SPL_TOKEN_PROGRAM_ID }],
  });
  assert.equal(underpaid.status, 402, "a fee that does not cover the account's rent is refused");
  assert.equal(chain2.sent.length, 0);
  const paid = await relayVault(gw2.handler, "exit", directExit(gw2.op, { nfByte: 0x62, token: true, recipient, fee: BigInt(quote.totalFeeAtomic) }), {
    ensureAtas: [{ owner, mint: USDC, tokenProgram: SPL_TOKEN_PROGRAM_ID }],
  });
  assert.equal(paid.status, 200, JSON.stringify(await paid.clone().json()));
  assert.deepEqual(createdAtas(chain2.sent.find((e) => audrenIx(e, 0x04))), [recipient]);
});

test("One relay per note at a time, and paid-for failures make the note and the client wait longer each time", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  let gate = null;
  let fail = false;
  const gw = routedGateway({
    pricingMode: "subsidized",
    policy: { maxDailySponsoredLamports: 10_000_000_000n },
    executor: {
      async relayVault() {
        if (gate) await gate.promise;
        if (fail) throw Object.assign(new Error("settlement reverted after the chunks were paid for"), { broadcastCount: 4 });
        return { status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 4 };
      },
    },
  });
  const from = (clientAddress, nfByte) =>
    gw.handler(post("/v1/relay/vault", { kind: "exit", suiteId: SUITE_1IN_UNION, proofBase64: b64(PROOF), ...(() => { const ix = directExit(gw.op, { nfByte, recipient: gw.op.publicKey }); return { settlementIxBase64: b64(ix.data), settlementAccounts: ix.keys }; })() }), { clientAddress });

  // Two copies of one proof arrive together: one runs, the other is told so.
  gate = Promise.withResolvers();
  const first = from("198.51.100.1", 0x71);
  await new Promise((r) => setImmediate(r));
  const second = await from("198.51.100.2", 0x71);
  assert.equal(second.status, 409);
  assert.equal((await second.json()).error, "NULLIFIER_IN_FLIGHT");
  gate.resolve();
  assert.equal((await first).status, 200);
  gate = null;
  assert.equal((await from("198.51.100.2", 0x71)).status, 200, "once the first has finished the note is free again");

  // A relay that fails after the operator paid: its note waits 60 s, whoever sends it.
  const failOnce = async (clientAddress, nfByte) => {
    fail = true;
    assert.equal((await from(clientAddress, nfByte)).status, 500);
    fail = false;
  };
  const refusal = async (clientAddress, nfByte) => {
    const res = await from(clientAddress, nfByte);
    const body = await res.json();
    return [res.status, body.error, body.details?.retryAfterMs];
  };
  await failOnce("203.0.113.5", 0x72);
  assert.deepEqual(await refusal("203.0.113.99", 0x72), [429, "NULLIFIER_COOLDOWN", 60_000]);

  // A client may cause two such failures (an honest one can lose a race) and waits from the third.
  await failOnce("203.0.113.5", 0x73);
  assert.equal((await from("203.0.113.5", 0x74)).status, 200, "two failures do not stop the client's other notes");
  await failOnce("203.0.113.5", 0x75);
  assert.deepEqual(await refusal("203.0.113.5", 0x76), [429, "CLIENT_COOLDOWN", 60_000]);
  assert.equal((await from("203.0.113.6", 0x76)).status, 200, "another client with another note is unaffected");

  // Each further failure doubles the wait, for the client across notes, up to an hour.
  const waits = [];
  for (let i = 0; i < 8; i++) {
    t.mock.timers.setTime(Date.now() + 3_600_000 + 1);
    await failOnce("203.0.113.5", 0x80 + i);
    waits.push((await refusal("203.0.113.5", 0xa0 + i))[2]);
  }
  assert.deepEqual(waits, [120_000, 240_000, 480_000, 960_000, 1_920_000, 3_600_000, 3_600_000, 3_600_000], "doubling from 2 minutes, capped at an hour");
  // After six quiet hours the count starts over.
  t.mock.timers.setTime(Date.now() + 6 * 3_600_000 + 1);
  await failOnce("203.0.113.5", 0xc0);
  assert.equal((await from("203.0.113.5", 0xc1)).status, 200);
});

test("A send the RPC never acknowledged is tracked as possibly broadcast; one the RPC refused is not", async () => {
  const withSendBehaviour = (onSend) => {
    const chain = mockChain();
    const inner = chain.fetch;
    chain.fetch = async (url, init) => {
      const res = await inner(url, init);
      if (JSON.parse(String(init.body)).method === "sendTransaction") {
        const replaced = onSend(chain);
        if (replaced) return replaced;
      }
      return res;
    };
    return chain;
  };
  const routerIxData = new Uint8Array(24).fill(1);
  const settleOn = async (chain, nfByte, confirmTimeoutMs = 2_000) => {
    const gw = liveGateway({ pricingMode: "subsidized", chain, confirmTimeoutMs });
    const res = await relayVault(gw.handler, "heavy_settle", heavySettle(gw.op, nfByte, { routerAccs: routerAccounts(nf(nfByte), 8), routerIxData }), { proofBase64: undefined, operationId: `settle-${nfByte}` });
    return { gw, res, body: await res.json() };
  };

  // The connection drops after the node took the transaction: it landed, and the relay reports that.
  const dropped = await settleOn(withSendBehaviour(() => { throw new TypeError("socket hang up"); }), 0x91);
  assert.equal(dropped.res.status, 200, JSON.stringify(dropped.body));
  assert.equal(dropped.body.status, "confirmed");
  assert.equal(await dropped.gw.policy.getDailySponsoredLamports(), 0n);

  // Same drop, and the chain does not show it yet: the relay is `submitted` and its hold stays.
  const unseenChain = withSendBehaviour(() => { throw new TypeError("socket hang up"); });
  unseenChain.holdBack = () => true;
  const unseen = await settleOn(unseenChain, 0x92, 50);
  assert.equal(unseen.res.status, 200, JSON.stringify(unseen.body));
  assert.equal(unseen.body.status, "submitted");
  assert.equal(unseen.body.signatures.length, 1);
  assert.equal(await unseen.gw.policy.getDailySponsoredLamports(), BASE_FEE, "an unacknowledged send is not treated as never sent");
  unseenChain.pending.clear();
  const later = await (await unseen.gw.handler(new Request("https://gw.test/v1/operations/settle-146"))).json();
  assert.equal(later.status, "confirmed");
  assert.equal(await unseen.gw.policy.getDailySponsoredLamports(), 0n);

  // The RPC answers that preflight failed: nothing was broadcast, the hold is returned, and the
  // caller is told the settlement was rejected (not that the RPC is down).
  const preflight = (programError) => () =>
    new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, error: { code: -32002, message: "Transaction simulation failed", data: { err: { InstructionError: [0, { Custom: programError }] }, logs: ["secret log line"] } } }), { status: 200 });
  for (const [programError, expectCode] of [[7141, 7141], [3012, undefined]]) {
    const logged = [];
    const chain = withSendBehaviour(preflight(programError));
    const gw = liveGateway({ pricingMode: "subsidized", chain });
    const handler = createGatewayHandler({
      sync: usedLedger(), pool: new ProofBufSlotAllocator({ programId: PID, feePayer: gw.op.publicKey }), policy: gw.policy,
      verifyProof: () => true, executor: gw.executor, logger: (entry) => logged.push(entry),
    });
    const res = await relayVault(handler, "heavy_settle", heavySettle(gw.op, 0x93, { routerAccs: routerAccounts(nf(0x93), 8), routerIxData }), { proofBase64: undefined });
    const body = await res.json();
    assert.equal(res.status, 422, JSON.stringify(body));
    assert.equal(body.error, "SETTLEMENT_REJECTED");
    assert.equal(body.details.programErrorCode, expectCode);
    assert.doesNotMatch(JSON.stringify(body), /secret log line|3012/);
    assert.ok(logged.some((l) => l.errorId === body.details.errorId && l.level === "warn"), "the refusal is logged under the id the client received");
    assert.equal(await gw.policy.getDailySponsoredLamports(), 0n, "a refused preflight costs nothing and holds nothing");
  }
});

test("The hold covers the worse of a relay's two outcomes, ledger rent is held apart from it, and a zero budget stops every relay", async () => {
  const op = parseOperatorSecretKey("76".repeat(32));
  const mk = (pricingMode, extra = {}) => new GatewayPolicyEngine({
    programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode, mintPolicy: "any", solPriceUsd: 150, marginBps: 0,
    inspector: rentInspector(), ...extra,
  });
  const SHARD_RENT = rentOf(1056);
  const shards = (n) => ({ pages: [], accounts: Array.from({ length: n }, () => ({ address: newKey(), space: 1_056 })) });
  // 18,293 B in 3,732 B chunks is 5 uploads; 0x13 and 0x14 make 7; three spare transactions.
  const base = { operation: "spend", suiteId: SUITE_2IN_UNION, isResumable: true, feeAmount: 0n, nOut: 2, kemCount: 0, missingAtaCount: 0 };
  const sponsored = mk("subsidized");
  const typical = await sponsored.checkRelay({ ...base, proofBytes: 18_293 });
  assert.deepEqual([typical.maxTxs, typical.rent, typical.repaid], [10, 0n, 0n]);
  assert.equal(await sponsored.getDailySponsoredLamports(), 0n, "checking a relay holds nothing");
  const largest = await sponsored.checkRelay({ ...base, proofBytes: 32_768 });
  assert.equal(largest.maxTxs, 9 + 2 + 3, "a proof is held for at its own size, not at a typical one");

  // Rent of two new shards sits in the ledger budget while the relay runs, and stays only if it confirms.
  const outcomes = {};
  for (const outcome of ["confirmed", "failed", "not_broadcast"]) {
    const policy = mk("subsidized");
    const held = await policy.reserveRelay(await policy.checkRelay({ ...base, proofBytes: 18_293, ledgerOpens: shards(2) }), "op_test");
    assert.equal(await policy.getDailySponsoredLamports("relay"), 10n * BASE_FEE);
    assert.equal(await policy.getDailySponsoredLamports("ledger"), 2n * SHARD_RENT);
    await policy.settleHold(held, outcome, 7);
    outcomes[outcome] = [await policy.getDailySponsoredLamports("relay"), await policy.getDailySponsoredLamports("ledger")];
  }
  assert.deepEqual(outcomes, {
    confirmed: [7n * BASE_FEE, 2n * SHARD_RENT], // the transactions it sent; the spare ones go back
    failed: [10n * BASE_FEE, 0n],
    not_broadcast: [0n, 0n],
  });

  // Cost recovery: the fee repays the relay's transactions, and its share for ledger rent refills the ledger budget.
  const paid = mk("cost-recovery");
  const paidQuote = await paid.quoteAsync({ operation: "exit", mint: SYSTEM_PROGRAM_ID, nOut: 0 });
  const feeParams = { operation: "exit", suiteId: SUITE_1IN_UNION, feeMint: SYSTEM_PROGRAM_ID, feeDest: op.publicKey, feeAmount: BigInt(paidQuote.totalFeeAtomic), nOut: 0, kemCount: 0, missingAtaCount: 0 };
  const covered = await paid.checkRelay({ ...feeParams, proofBytes: 12_000 });
  assert.ok(covered.repaid >= BigInt(covered.maxTxs - 2) * BASE_FEE, "the fee covers the transactions a successful relay sends");
  const amortized = BigInt(paidQuote.amortizedLedgerRentLamports) + BigInt(paidQuote.amortizedKemRentLamports);
  assert.ok(amortized > 0n);
  const withShard = await paid.reserveRelay(await paid.checkRelay({ ...feeParams, proofBytes: 12_000, ledgerOpens: shards(1) }), "op_test");
  await paid.settleHold(withShard, "confirmed", withShard.maxTxs - 2);
  assert.equal(await paid.getDailySponsoredLamports("relay"), 0n);
  assert.equal(await paid.getDailySponsoredLamports("ledger"), SHARD_RENT - amortized);

  // MAX_DAILY_SPONSORED_SOL=0 means the operator fronts nothing: no Vault relay and no card tap, paid or not.
  const zero = mk("cost-recovery", { maxDailySponsoredLamports: 0n });
  const reserveOn = async (policy, params) => policy.reserveRelay(await policy.checkRelay(params), "op_test");
  await assert.rejects(() => reserveOn(zero, { ...feeParams, proofBytes: 12_000 }), (e) => e.code === "DAILY_BUDGET_REACHED");
  await assert.rejects(() => zero.quoteAsync({ operation: "card_pay", mint: USDC, extraAtaCount: 1 }), (e) => e.code === "DAILY_BUDGET_REACHED");
  const cardQuote = await mk("cost-recovery").quoteAsync({ operation: "card_pay", mint: USDC, extraAtaCount: 1 });
  const paidTap = { operation: "card_pay", suiteId: SUITE_1IN_UNION, feeMint: USDC, feeDest: usdcAta(op.publicKey), feeTokenProgram: SPL_TOKEN_PROGRAM_ID, feeAmount: BigInt(cardQuote.totalFeeAtomic), nOut: 0, kemCount: 0, missingAtaCount: 1 };
  await assert.rejects(() => reserveOn(zero, paidTap), (e) => e.code === "DAILY_BUDGET_REACHED");
  await assert.rejects(() => reserveOn(zero, { operation: "card_pay", suiteId: SUITE_1IN_UNION, feeAmount: 0n }), (e) => e.code === "DAILY_BUDGET_REACHED" && e.details.budget === "card");
  const cardTerms = await mk("cost-recovery").checkRelay(paidTap);
  assert.deepEqual([cardTerms.part, cardTerms.maxTxs, cardTerms.repaid >= BASE_FEE + cardTerms.rent], ["relay", 1, true]);
  assert.equal(cardTerms.peakLamports, BASE_FEE + rentOf(165), "a fee-paying tap needs its fee and the rent it fronts in the wallet while it runs");
});

test("A hold is released against the UTC day it was taken on, across midnight", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: Date.UTC(2031, 4, 9, 23, 59, 30) });
  const op = parseOperatorSecretKey("77".repeat(32));
  const policy = new GatewayPolicyEngine({ programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "subsidized", mintPolicy: "any", dailyBudgets: { relay: 1_000_000n } });
  const yesterday = await holdLamports(policy, 600_000n);
  assert.equal(yesterday.budgetDay, "2031-05-09");
  t.mock.timers.setTime(Date.UTC(2031, 4, 10, 0, 0, 30));
  assert.equal(await policy.getDailySponsoredLamports(), 0n, "the new day starts empty");
  assert.equal((await holdLamports(policy, 900_000n)).budgetDay, "2031-05-10");
  await policy.settleHold(yesterday, "not_broadcast");
  assert.equal(await policy.getDailySponsoredLamports(), 900_000n, "releasing yesterday's hold does not free today's budget");
  await assert.rejects(() => holdLamports(policy, 200_000n), (e) => e.code === "DAILY_BUDGET_REACHED");
  assert.equal(await policy.getDailySponsoredLamports("relay", Date.UTC(2031, 4, 9, 12)), 0n, "and yesterday's counter went back down");
});

test("A quoteId names a live quote for one payment: unknown, expired, reused, or mismatched quotes are errors, and an unquoted fee must meet the live quote in full", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const gw = routedGateway({ pricingMode: "cost-recovery", policy: { maxRequestsPerMinute: 1_000_000 } });
  const quoteFor = async (body) => (await gw.handler(post("/v1/quote", body))).json();
  const exit = (nfByte, fee, token = false) => directExit(gw.op, { nfByte, token, recipient: token ? usdcAta(newKey()) : gw.op.publicKey, fee });
  const send = async (ix, extra) => {
    const res = await relayVault(gw.handler, "exit", ix, extra);
    return { status: res.status, error: (await res.json()).error };
  };
  const solQuote = await quoteFor({ operation: "exit", mint: SYSTEM_PROGRAM_ID, nOut: 0 });
  const fee = BigInt(solQuote.totalFeeAtomic);

  assert.deepEqual(await send(exit(0x01, fee), { quoteId: "q1_0000000000000000" }), { status: 422, error: "QUOTE_EXPIRED" }, "an unknown quoteId is not ignored");
  assert.deepEqual(await send(exit(0x02, fee), { quoteId: solQuote.quoteId }), { status: 200, error: undefined });
  assert.deepEqual(await send(exit(0x03, fee), { quoteId: solQuote.quoteId }), { status: 409, error: "QUOTE_ALREADY_USED" }, "a quote pays for one spend");
  assert.deepEqual(await send(exit(0x02, fee), { quoteId: solQuote.quoteId }), { status: 200, error: undefined }, "the same spend may be retried on its quote");

  const stale = await quoteFor({ operation: "exit", mint: SYSTEM_PROGRAM_ID, nOut: 0 });
  t.mock.timers.setTime(stale.expiresAtMs + 1);
  assert.deepEqual(await send(exit(0x04, fee), { quoteId: stale.quoteId }), { status: 422, error: "QUOTE_EXPIRED" });

  const swapQuote = await quoteFor({ operation: "swap", mint: SYSTEM_PROGRAM_ID, nOut: 1 });
  assert.deepEqual(await send(exit(0x05, fee), { quoteId: swapQuote.quoteId }), { status: 422, error: "QUOTE_OPERATION_MISMATCH" });
  const usdcQuote = await quoteFor({ operation: "exit", mint: USDC, nOut: 0 });
  assert.deepEqual(await send(exit(0x06, fee), { quoteId: usdcQuote.quoteId }), { status: 422, error: "QUOTE_MINT_MISMATCH" });
  const twoInQuote = await quoteFor({ operation: "exit", mint: SYSTEM_PROGRAM_ID, nOut: 0, suiteId: SUITE_2IN_UNION });
  assert.deepEqual(await send(exit(0x07, fee), { quoteId: twoInQuote.quoteId }), { status: 422, error: "QUOTE_SCOPE_MISMATCH" });
  const fresh = await quoteFor({ operation: "exit", mint: SYSTEM_PROGRAM_ID, nOut: 0 });
  const wrongDest = directExit(gw.op, { nfByte: 0x08, recipient: gw.op.publicKey, fee, extra: { feeDest: newKey() } });
  assert.deepEqual(await send(wrongDest, { quoteId: fresh.quoteId }), { status: 422, error: "INVALID_FEE_ACCOUNT" });
  assert.deepEqual(await send(exit(0x09, fee - 1n), { quoteId: fresh.quoteId }), { status: 402, error: "INSUFFICIENT_FEE" });

  // Without a quoteId the fee is checked against a quote computed now, with no discount.
  assert.deepEqual(await send(exit(0x0a, (fee * 99n) / 100n)), { status: 402, error: "INSUFFICIENT_FEE" });
  assert.deepEqual(await send(exit(0x0b, fee - 1n)), { status: 402, error: "INSUFFICIENT_FEE" });
  assert.deepEqual(await send(exit(0x0c, fee)), { status: 200, error: undefined });
  assert.deepEqual(await send(wrongDest), { status: 422, error: "INVALID_FEE_ACCOUNT" });
  assert.deepEqual(await send(exit(0x0d, 0n)), { status: 402, error: "FEE_REQUIRED" });
});

test("Live prices are held to a band against the last accepted price, and operator rates are validated", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const op = parseOperatorSecretKey("78".repeat(32));
  const LIVE = newKey();
  let prices = { [WSOL_MINT]: 150, [LIVE]: 2 };
  const priceOracle = { async getUsdPrices(mints) { return Object.fromEntries(mints.filter((m) => prices[m] !== undefined).map((m) => [m, { priceUsd: prices[m], timestampMs: Date.now() }])); } };
  const policy = new GatewayPolicyEngine({
    programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "cost-recovery", mintPolicy: "any", marginBps: 0,
    inspector: rentInspector(), priceOracle, livePriceMints: [LIVE],
  });
  const usdcFee = async () => BigInt((await policy.quoteAsync({ operation: "exit", mint: USDC, nOut: 0 })).totalFeeAtomic);
  const first = await usdcFee();
  prices = { ...prices, [WSOL_MINT]: 180 };
  assert.ok((await usdcFee()) > first, "a 20% move is inside the default 25% band");
  prices = { ...prices, [WSOL_MINT]: 20 };
  await assert.rejects(usdcFee, (e) => e.status === 503 && e.code === "SOL_PRICE_OUT_OF_BAND", "a SOL price that collapses between two quotes is refused without any operator reference");
  prices = { ...prices, [WSOL_MINT]: 185 };
  assert.ok((await usdcFee()) > 0n, "the refused price did not become the reference");
  // A feed that climbs step by step moves the reference by one band an hour at most, however many quotes are asked for.
  for (let i = 0; i < 20; i++) await usdcFee();
  prices = { ...prices, [WSOL_MINT]: 225 };
  await assert.rejects(usdcFee, (e) => e.code === "SOL_PRICE_OUT_OF_BAND", "225 is within 25% of the last accepted price (185), not of the reference (150)");
  t.mock.timers.setTime(Date.now() + 3_600_001);
  prices = { ...prices, [WSOL_MINT]: 187 };
  await usdcFee();
  prices = { ...prices, [WSOL_MINT]: 225 };
  assert.ok((await usdcFee()) > 0n, "an hour later the reference has followed to 187");
  // A move beyond the band is taken as the new reference once the old one is six hours old.
  prices = { ...prices, [WSOL_MINT]: 20 };
  await assert.rejects(usdcFee, (e) => e.code === "SOL_PRICE_OUT_OF_BAND");
  t.mock.timers.setTime(Date.now() + 6 * 3_600_000 + 1);
  assert.ok((await usdcFee()) > 0n);

  const liveFee = async () => BigInt((await policy.quoteAsync({ operation: "exit", mint: LIVE, nOut: 0 })).totalFeeAtomic);
  prices = { [WSOL_MINT]: 20, [LIVE]: 2 };
  const liveFirst = await liveFee();
  prices = { [WSOL_MINT]: 20, [LIVE]: 2_000 };
  await assert.rejects(liveFee, (e) => e.status === 503 && e.code === "TOKEN_PRICE_OUT_OF_BAND", "a token price that jumps 1000x would make the fee nearly free");
  prices = { [WSOL_MINT]: 20, [LIVE]: 2.2 };
  assert.ok((await liveFee()) < liveFirst);

  const { rates, problems } = validateMintRates({
    [USDC]: { usdPrice: 1 },
    [WSOL_MINT]: { flatFeeAtomic: "-5" },
    [LIVE]: { tokensPerSol: Number.POSITIVE_INFINITY },
    [newKey()]: { usdPrice: 0 },
    [newKey()]: { flatFeeAtomic: "sk-live-SECRET" },
    [newKey()]: { usdPrice: 1, surprise: true },
    [newKey()]: {},
    "not-a-mint": { usdPrice: 1 },
  });
  assert.deepEqual(Object.keys(rates), [USDC]);
  assert.equal(problems.length, 7);
  assert.doesNotMatch(problems.join(" "), /SECRET|-5|Infinity/, "a problem names the mint and the field, never the value");
  const misconfigured = new GatewayPolicyEngine({
    programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "cost-recovery", mintPolicy: "any", solPriceUsd: 150,
    inspector: rentInspector(), mintRates: { [LIVE]: { flatFeeAtomic: "-1" } },
  });
  assert.equal(misconfigured.config.configBlockers.length, 1, "a bad rate is a readiness blocker");
  await assert.rejects(() => misconfigured.quoteAsync({ operation: "exit", mint: LIVE, nOut: 0 }), (e) => e.code === "UNPRICED_MINT", "and never a free relay");
});

test("Rate-limit keys cannot crowd out the budget, a full rate table shares one overflow bucket, and an IPv6 /48 has a bound of its own", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const op = parseOperatorSecretKey("79".repeat(32));
  const policy = new GatewayPolicyEngine({
    programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "subsidized", mintPolicy: "any",
    maxRequestsPerMinute: 10, rateLimitStore: new InMemoryCounterStore({ maxKeys: 5 }),
  });
  // Five clients fill the table.
  for (let i = 0; i < 5; i++) assert.equal(await policy.checkRateLimit(`v4:10.0.0.${i}`, 1), true);
  // The first reservation of the day still succeeds: the budget does not live in that table.
  assert.equal((await holdLamports(policy, 1_000n)).budgetDay, "2027-01-15");
  assert.equal(await policy.getDailySponsoredLamports(), 1_000n);
  // Late clients are served out of one shared bucket of 10x a client's units, then refused together.
  let admitted = 0;
  for (let i = 0; i < 150; i++) if (await policy.checkRateLimit(`v4:172.16.0.${i}`, 1)) admitted += 1;
  assert.equal(admitted, 100);
  assert.equal(await policy.checkRateLimit("v4:10.0.0.0", 1), true, "a client with its own bucket is unaffected");
  for (let i = 0; i < 9; i++) await policy.checkRateLimit("v4:10.0.0.1", 1);
  assert.equal(await policy.checkRateLimit("v4:10.0.0.1", 1), false, "and still stops at its own limit");

  // One /48 rotating through its /64s gets 8x a client's units in total, not 65,536x.
  const wide = new GatewayPolicyEngine({ programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "subsidized", mintPolicy: "any", maxRequestsPerMinute: 10 });
  let served = 0;
  for (let i = 0; i < 500; i++) if (await wide.checkRateLimit(`v6:2001:db8:aa:${i.toString(16)}`, 1)) served += 1;
  assert.equal(served, 80);
  assert.equal(await wide.checkRateLimit("v6:2001:db8:ab:1", 1), true, "the neighbouring /48 has its own");
  assert.equal(await wide.checkRateLimit("v4:198.51.100.7", 1), true);
  t.mock.timers.setTime(Date.now() + MINUTE);
  assert.equal(await wide.checkRateLimit("v6:2001:db8:aa:1", 1), true, "a new minute starts fresh");
});

test("A card swap's destination mint obeys the mint policy, and every 5xx error carries an error id that is logged", async () => {
  const allowed = newKey();
  const logged = [];
  const op = parseOperatorSecretKey("7a".repeat(32));
  const card = usdcCard(op);
  const policy = new GatewayPolicyEngine({
    programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "subsidized", mintPolicy: "allowlist",
    supportedMints: [USDC, allowed], inspector: rentInspector(), maxRequestsPerMinute: 100_000,
  });
  const { executor, calls } = relayExecutorMock();
  const pool = new ProofBufSlotAllocator({ programId: PID, feePayer: op.publicKey, maxConcurrentCard: 1 });
  const handler = createGatewayHandler({ sync: usedLedger(), pool, policy, verifyProof: () => true, executor, logger: (e) => logged.push(e) });
  const swapInto = (dstMint) => ixCardSwap({
    programId: PID, payer: op.publicKey, cardPda: card.cardPdaAddress, cardAta: card.cardAta, dstAta: newKey(), srcMint: USDC,
    srcTokProg: SPL_TOKEN_PROGRAM_ID, dstMint, dstTokProg: SPL_TOKEN_PROGRAM_ID, routerProg: ROUTER_PROGRAM,
    routerAccs: [{ pubkey: newKey(), isSigner: false, isWritable: true }], flags: 0, leafIdx: 1, maxIn: 5n, minOut: 1n, expirySlot: 9n,
    proof: new Uint8Array(CARD_PROOF_LEN).fill(1), routerIxData: new Uint8Array(8),
  });
  const denied = await relayCard(handler, swapInto(WSOL_MINT));
  assert.equal(denied.status, 422);
  assert.equal((await denied.json()).error, "MINT_NOT_ALLOWED");
  assert.equal(calls.card, 0);
  assert.equal((await relayCard(handler, swapInto(allowed))).status, 200);

  // A 503 the router produces itself (no free slot) carries an id, and the id is in the log.
  let release;
  executor.relayCard = () => new Promise((resolve) => { release = () => resolve({ status: "confirmed", signatures: ["c"], finalSignature: "c" }); });
  const running = relayCard(handler, swapInto(allowed));
  await new Promise((r) => setImmediate(r));
  const busy = await relayCard(handler, swapInto(allowed));
  const busyBody = await busy.json();
  assert.equal(busy.status, 503);
  assert.equal(busyBody.error, "SLOTS_BUSY");
  assert.match(busyBody.details.errorId, /^[0-9a-f]{16}$/);
  assert.ok(logged.some((l) => l.errorId === busyBody.details.errorId && l.name === "SLOTS_BUSY"));
  release();
  await running;

  // So does a 503 from a gateway that holds no operator key.
  const keyless = createGatewayHandler({ sync: usedLedger(), pool, policy, executor: { isOperatorSigned: false, relayVault: executor.relayVault, relayCard: executor.relayCard }, logger: (e) => logged.push(e) });
  const unavailable = await keyless(post("/v1/relay/vault", { kind: "exit" }));
  const unavailableBody = await unavailable.json();
  assert.equal(unavailable.status, 503);
  assert.match(unavailableBody.details.errorId, /^[0-9a-f]{16}$/);
  assert.ok(logged.some((l) => l.errorId === unavailableBody.details.errorId && l.name === "RELAY_UNAVAILABLE"));

  // An on-chain failure is reported to the caller and leaves a log line with the signature.
  executor.relayCard = async () => { throw new UpstreamError({ upstream: "rpc", method: "sendTransaction", kind: "rpc", rpcCode: -32002, programErrorCode: 7120 }); };
  const rejected = await (await relayCard(handler, swapInto(allowed))).json();
  assert.equal(rejected.error, "SETTLEMENT_REJECTED");
  assert.ok(logged.some((l) => l.errorId === rejected.details.errorId && l.level === "warn" && l.message.includes("7120")));
});

test("Two requests that arrive together under one operationId run one relay", async () => {
  let relays = 0;
  const records = new Map();
  const slowStore = {
    // Like a remote store: the answer reflects the moment the read was made, and arrives later.
    async get(id) { const seen = records.get(id) ?? null; await new Promise((resolve) => setTimeout(resolve, 20)); return seen; },
    async set(rec) { const follows = followsStoredOperation(records.get(rec.operationId) ?? null, rec); if (follows) records.set(rec.operationId, rec); return follows; },
  };
  const op = parseOperatorSecretKey("7b".repeat(32));
  const policy = new GatewayPolicyEngine({ programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "subsidized", mintPolicy: "any", inspector: rentInspector(), maxRequestsPerMinute: 100_000 });
  const { executor } = relayExecutorMock({
    async findMissingAccounts() { return []; },
    async relayVault() { relays += 1; await new Promise((r) => setTimeout(r, 30)); return { status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 1 }; },
  });
  const handler = createGatewayHandler({ sync: usedLedger(), pool: new ProofBufSlotAllocator({ programId: PID, feePayer: op.publicKey }), policy, verifyProof: () => true, executor, operations: slowStore, logger: () => {} });
  const ix = directExit(op, { nfByte: 0x21, recipient: op.publicKey });
  const request = () => relayVault(handler, "exit", ix, { operationId: "same-operation" });
  const [a, b] = await Promise.all([request(), request()]);
  assert.deepEqual([a.status, b.status].sort(), [200, 202], "one runs, the other is told it is in progress");
  assert.equal(relays, 1);
  const again = await request();
  assert.equal((await again.json()).idempotentReplay, true);
  assert.equal(relays, 1);
});

test("Health, info and quotes answer from the cached ledger; only a relay forces a fresh read, and RPC-supplied page counts are bounded", async () => {
  const reads = [];
  const snap = usedLedger().snapshot();
  let syncedAt = 0;
  let now = 1_000_000;
  const sync = {
    ...usedLedger(),
    ledgerAgeMs: () => (syncedAt === 0 ? Number.POSITIVE_INFINITY : now - syncedAt),
    async syncWithTtl(maxAgeMs, opts) {
      if (syncedAt !== 0 && now - syncedAt < maxAgeMs) return snap;
      reads.push({ maxAgeMs, priority: opts?.priority ?? "relay" });
      syncedAt = now;
      return snap;
    },
  };
  const gw = routedGateway({ pricingMode: "subsidized", sync, policy: { maxRequestsPerMinute: 1_000_000 } });
  for (let i = 0; i < 40; i++) {
    now += 500;
    const health = await (await gw.handler(new Request("https://gw.test/v1/health"))).json();
    const info = await (await gw.handler(new Request("https://gw.test/v1/info"))).json();
    assert.equal(health.ledgerMaxAgeMs, 30_000);
    assert.ok(health.ledgerAgeMs <= 30_000 && info.ledgerAgeMs <= 30_000, "the answer says how old its ledger is, and it is within the stated bound");
    await gw.handler(post("/v1/quote", { operation: "spend", mint: SYSTEM_PROGRAM_ID }));
  }
  assert.deepEqual(reads, [{ maxAgeMs: 30_000, priority: "public" }], "20 seconds of polling three routes caused one ledger read, at public priority");
  now += 10_000;
  assert.equal((await relayVault(gw.handler, "exit", directExit(gw.op, { nfByte: 0x31, recipient: gw.op.publicKey }))).status, 200);
  assert.deepEqual(reads.at(-1), { maxAgeMs: 2_000, priority: "relay" }, "a relay reads the ledger fresh, on the calls reserved for relays");
});

test("A settlement that needed a second try is counted with the first one, and the balance claim lasts until the proof buffer has its full size", async () => {
  const chain = mockChain();
  const { fetch } = chain;
  let finishes = 0;
  const locked = [];
  // Another spend of the same shard lands first: the first `0x14` fails with 7141 (stale witness).
  chain.fetch = async (url, init) => {
    const before = chain.sent.length;
    const res = await fetch(url, init);
    const last = chain.sent.length > before ? chain.sent.at(-1) : undefined;
    // (The mock's blockhash never changes, so both tries carry the same signature.)
    if (last && audrenIx(last, 0x14)) chain.failed[finishes++ === 0 ? "add" : "delete"](last.tx.signature);
    return res;
  };
  const gw = liveGateway({ chain });
  const claim = gw.policy.claimWorkingBalance.bind(gw.policy);
  gw.policy.claimWorkingBalance = async (...args) => {
    const c = await claim(...args);
    return { ...c, locked: async (lamports) => { locked.push([chain.sent.length, lamports]); await c.locked(lamports); } };
  };
  const built = resumableUsdcExit(gw.op, { nfA: nf(0x61), nfB: nf(0x62), recipient: usdcAta(newKey()) });
  const res = await gw.handler(post("/v1/relay/vault", built.body()));
  const body = await res.json();
  assert.equal(res.status, 200, JSON.stringify(body));
  assert.equal(chain.sent.length, 8, "five uploads, 0x13, and 0x14 twice");
  assert.equal(body.signatures.length, 8);
  assert.equal(await gw.policy.getDailySponsoredLamports(), 8n * BASE_FEE);
  // 48 + 18,293 bytes: the first upload creates 10,240 of them, the second adds the rest.
  assert.deepEqual(locked, [[2, rentOf(48 + 18_293)], [6, rentOf(4_288)]]);
});
