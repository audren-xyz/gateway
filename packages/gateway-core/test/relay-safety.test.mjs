// What a relay may cost the operator before, during and after settlement: every instruction here is
// built by the published SDK and driven through the router, and where a transaction is inspected,
// through the real RPC executor against a mock Solana RPC.
import test from "node:test";
import assert from "node:assert/strict";
import {
  createGatewayHandler,
  GatewayPolicyEngine,
  InMemoryCounterStore,
  MAX_IMT_WITNESS_BYTES,
  parseOperatorSecretKey,
  ProofBufSlotAllocator,
  SolanaRpcMintInspector,
  SolanaRpcRelayExecutor,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  UpstreamBudget,
  UpstreamError,
  validateMintRates,
  WSOL_MINT,
  followsStoredOperation,
  inspectSerializedTransaction,
} from "../dist/index.js";
import {
  IMT_SHARD_SIZE,
  CARD_PROOF_LEN,
  deriveAssetId,
  IX_TAG,
  ixCardSwap,
  ixFinishResumableSpend,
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
  onFastClock,
  until,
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
    pubAmount: 2_000_000n, recipient, assetId: deriveAssetId(USDC, 6), sb55: CHANGE_BACKUP, proofBuf: WSOL_MINT, ...feeFields,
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
    routerAccs: [{ pubkey: newKey(), isSigner: false, isWritable: true }], flags: 0, leafIdx: 1, maxIn: 5n, minOut: 1n, expirySlot: 900_000n,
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

test("A payout to a missing token account that is not a named owner's is refused before the operator pays", async () => {
  const stranger = newKey();
  const owner = newKey();
  const ownerAta = usdcAta(owner);
  const missing = new Set([stranger, ownerAta]);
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
  assert.equal(gw.calls.vault, 2, "only the two relays that can land reached the executor");
});

test("A SOL payout to a new wallet needs the rent Solana asks for now, and is not started while that rent cannot be read", async () => {
  const freshWallet = newKey();
  const gatewayWithRent = (emptyAccountRent) =>
    routedGateway({
      policy: {
        inspector: rentInspector({
          async getMinimumBalanceForRentExemption(space) { return space === 0 ? emptyAccountRent() : BigInt(space + 128) * 2_575n; },
        }),
      },
      executor: { async findMissingAccounts(addresses) { return addresses.filter((a) => a === freshWallet); } },
    });
  const pay = (gw, nfByte, recipient, pubAmount) => relayVault(gw.handler, "exit", directExit(gw.op, { nfByte, recipient, pubAmount }));

  for (const rent of [329_600n, 890_880n, 128n]) {
    const gw = gatewayWithRent(() => rent);
    const below = await pay(gw, 0x55, freshWallet, rent - 1n);
    const { error, message } = await below.json();
    assert.deepEqual([below.status, error], [422, "RECIPIENT_ACCOUNT_MISSING"], `${rent - 1n} lamports cannot open an account at a rent of ${rent}`);
    assert.match(message, new RegExp(`\\(${rent} lamports\\)`));
    assert.equal(gw.calls.vault, 0);
    assert.equal((await pay(gw, 0x56, freshWallet, rent)).status, 200, `${rent} lamports can`);
    assert.equal((await pay(gw, 0x57, newKey(), 1n)).status, 200, "any amount reaches a wallet that exists");
  }
  const unreadable = gatewayWithRent(() => { throw new UpstreamError({ upstream: "rpc", method: "getMinimumBalanceForRentExemption", kind: "timeout" }); });
  const unknown = await pay(unreadable, 0x58, freshWallet, 1n);
  assert.deepEqual([unknown.status, (await unknown.json()).error, unreadable.calls.vault], [503, "RPC_UNAVAILABLE", 0]);
});

test("Page rent in a quote and the working balance a relay needs follow the rent Solana reports", async () => {
  const at = async (perByte) => {
    const policy = new GatewayPolicyEngine({
      programId: PID, cluster: "mainnet-beta", feePayer: newKey(), pricingMode: "cost-recovery", solPriceUsd: 150,
      inspector: rentInspector({ async getMinimumBalanceForRentExemption(space) { return BigInt(space + 128) * perByte; } }),
    });
    const quote = await policy.quoteAsync({ operation: "spend", mint: SYSTEM_PROGRAM_ID, kemCount: 1 });
    return { ledger: BigInt(quote.amortizedLedgerRentLamports), kem: BigInt(quote.amortizedKemRentLamports), wallet: await policy.workingBalanceLamports() };
  };
  const [low, high] = [await at(1_000n), await at(4_000n)];
  // Each share is rounded up to a whole lamport, so four times the rent is at most a few lamports less than four times the share.
  for (const part of ["ledger", "kem"]) assert.ok(high[part] <= 4n * low[part] && high[part] > 4n * low[part] - 20n, `${part}: ${low[part]} -> ${high[part]}`);
  const fixed = (4n * low.wallet - high.wallet) / 3n;
  assert.equal(fixed, 5_060_000n, "the fees and the reserve in the working balance are not rent");
  // A two-input relay locks its proof (48 + 18,293 bytes, 128 more in rent) and its proof state at once.
  assert.equal(low.wallet - fixed, 1_000n * (48n + 18_293n + 128n + 4_288n + 128n));
});

test("Readiness weighs the operator's balance against the rent Solana reports, and says so when that rent cannot be read", async () => {
  const health = async (rentOf) => {
    const gw = routedGateway({
      policy: { inspector: rentInspector({ async getMinimumBalanceForRentExemption(space) { return rentOf(space); } }) },
      executor: { async getOperatorBalanceLamports() { return 100_000_000n; } },
    });
    return (await gw.handler(new Request("https://gw.test/v1/health"))).json();
  };
  assert.deepEqual((await health((space) => BigInt(space + 128) * 2_575n)).blockers, []);
  const dear = await health((space) => BigInt(space + 128) * 6_960n);
  assert.equal(dear.ready, false);
  assert.match(dear.blockers.join(), /has 0\.1000 SOL, below the 0\.1\d+ SOL one relay needs/);
  const unread = await health(() => { throw new UpstreamError({ upstream: "rpc", method: "getMinimumBalanceForRentExemption", kind: "timeout" }); });
  assert.equal(unread.ready, false);
  assert.match(unread.blockers.join(), /^Unable to read account rent from Solana RPC \(ref [0-9a-f]+\)\.$/);
});

test("Rent is read again after ten minutes, and the last known rent serves while it cannot be read", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  let rent = 890_880;
  let reads = 0;
  const inspector = new SolanaRpcMintInspector("https://rpc.test", async () => {
    reads += 1;
    return Response.json(rent === null ? { jsonrpc: "2.0", id: 1, error: { code: -32000, message: "down" } } : { jsonrpc: "2.0", id: 1, result: rent });
  });
  assert.equal(await inspector.getMinimumBalanceForRentExemption(0), 890_880n);
  rent = 329_600;
  assert.equal(await inspector.getMinimumBalanceForRentExemption(0), 890_880n);
  assert.equal(reads, 1, "a repeated question costs no RPC call");
  t.mock.timers.tick(10 * 60_000);
  assert.equal(await inspector.getMinimumBalanceForRentExemption(0), 329_600n);
  rent = null;
  t.mock.timers.tick(10 * 60_000);
  assert.equal(await inspector.getMinimumBalanceForRentExemption(0), 329_600n);
  await assert.rejects(inspector.getMinimumBalanceForRentExemption(165), (e) => e.name === "UpstreamError");
  rent = 0;
  await assert.rejects(inspector.getMinimumBalanceForRentExemption(165), (e) => e.kind === "malformed", "no account is free");
});

test("A slow answer about rent does not replace a newer one", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_000_000 });
  const answers = [];
  const inspector = new SolanaRpcMintInspector("https://rpc.test", () => { const a = Promise.withResolvers(); answers.push(a); return a.promise; });
  const reply = (i, rent) => answers[i].resolve(Response.json({ jsonrpc: "2.0", id: 1, result: rent }));
  const early = inspector.getMinimumBalanceForRentExemption(0);
  const late = inspector.getMinimumBalanceForRentExemption(0);
  await until(() => answers.length === 2);
  reply(1, 329_600);
  assert.equal(await late, 329_600n);
  reply(0, 890_880);
  assert.deepEqual([await early, await inspector.getMinimumBalanceForRentExemption(0), answers.length], [329_600n, 329_600n, 2]);

  // One that fails after another was answered has that answer to give.
  const failing = inspector.getMinimumBalanceForRentExemption(165);
  const answered = inspector.getMinimumBalanceForRentExemption(165);
  await until(() => answers.length === 4);
  reply(3, 754_475);
  assert.equal(await answered, 754_475n);
  answers[2].resolve(Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32000, message: "down" } }));
  assert.equal(await failing, 754_475n);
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
      async relayVault({ onBroadcast }) {
        if (gate) await gate.promise;
        if (fail) {
          ["s1", "s2", "s3", "s4"].forEach((s) => onBroadcast(s, s === "s4"));
          throw new Error("settlement reverted after the chunks were paid for");
        }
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
  const SHARD_RENT = rentOf(IMT_SHARD_SIZE);
  const shards = (n) => ({ pages: [], accounts: Array.from({ length: n }, () => ({ address: newKey(), space: IMT_SHARD_SIZE })) });
  // 18,293 B in 3,732 B chunks is 5 uploads; 0x13 and 0x14 make 7; four spare transactions.
  const base = { operation: "spend", suiteId: SUITE_2IN_UNION, isResumable: true, feeAmount: 0n, nOut: 2, kemCount: 0, missingAtaCount: 0 };
  const sponsored = mk("subsidized");
  const typical = await sponsored.checkRelay({ ...base, proofBytes: 18_293 });
  assert.deepEqual([typical.maxTxs, typical.rent, typical.repaid], [11, 0n, 0n]);
  assert.equal(await sponsored.getDailySponsoredLamports(), 0n, "checking a relay holds nothing");
  const largest = await sponsored.checkRelay({ ...base, proofBytes: 32_768 });
  assert.equal(largest.maxTxs, 9 + 2 + 4, "a proof is held for at its own size, not at a typical one");

  // Rent of two new shards sits in the ledger budget while the relay runs, and stays only if it confirms.
  const outcomes = {};
  for (const outcome of ["confirmed", "failed", "not_broadcast"]) {
    const policy = mk("subsidized");
    const held = await policy.reserveRelay(await policy.checkRelay({ ...base, proofBytes: 18_293, ledgerOpens: shards(2) }), "op_test");
    assert.equal(await policy.getDailySponsoredLamports("relay"), 11n * BASE_FEE);
    assert.equal(await policy.getDailySponsoredLamports("ledger"), 2n * SHARD_RENT);
    await policy.settleHold(held, outcome, 7);
    outcomes[outcome] = [await policy.getDailySponsoredLamports("relay"), await policy.getDailySponsoredLamports("ledger")];
  }
  assert.deepEqual(outcomes, {
    confirmed: [7n * BASE_FEE, 2n * SHARD_RENT], // the transactions it sent; the spare ones go back
    failed: [11n * BASE_FEE, 0n],
    not_broadcast: [0n, 0n],
  });

  // Cost recovery: the fee repays the relay's transactions, and its share for ledger rent refills the ledger budget.
  const paid = mk("cost-recovery");
  const paidQuote = await paid.quoteAsync({ operation: "exit", mint: SYSTEM_PROGRAM_ID, nOut: 0 });
  const feeParams = { operation: "exit", suiteId: SUITE_1IN_UNION, feeMint: SYSTEM_PROGRAM_ID, feeDest: op.publicKey, feeAmount: BigInt(paidQuote.totalFeeAtomic), nOut: 0, kemCount: 0, missingAtaCount: 0 };
  const covered = await paid.checkRelay({ ...feeParams, proofBytes: 12_000 });
  assert.ok(covered.repaid >= BigInt(covered.maxTxs - 3) * BASE_FEE, "the fee covers the transactions a successful relay sends");
  const amortized = BigInt(paidQuote.amortizedLedgerRentLamports) + BigInt(paidQuote.amortizedKemRentLamports);
  assert.ok(amortized > 0n);
  const withShard = await paid.reserveRelay(await paid.checkRelay({ ...feeParams, proofBytes: 12_000, ledgerOpens: shards(1) }), "op_test");
  await paid.settleHold(withShard, "confirmed", withShard.maxTxs - 3);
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
  const U64_MAX = "18446744073709551615";
  assert.deepEqual(validateMintRates({ [LIVE]: { flatFeeAtomic: U64_MAX } }), { rates: { [LIVE]: { flatFeeAtomic: U64_MAX } }, problems: [] });
  assert.equal(validateMintRates({ [LIVE]: { flatFeeAtomic: "18446744073709551616" } }).problems.length, 1, "a flat fee is a u64");
  assert.deepEqual(validateMintRates({ [LIVE]: { flatFeeAtomic: 5_000 } }).rates, { [LIVE]: { flatFeeAtomic: "5000" } });
  assert.equal(validateMintRates(JSON.parse(`{"${LIVE}":{"flatFeeAtomic":12345678901234567890}}`)).problems.length, 1, "a number that JSON has rounded is not the fee that was written");
  assert.equal(validateMintRates({ [LIVE]: { usdPrice: 1, flatFeeAtomic: "1" } }).problems.length, 1, "one way to price, not two");
  const misconfigured = new GatewayPolicyEngine({
    programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode: "cost-recovery", mintPolicy: "any", solPriceUsd: 150,
    inspector: rentInspector(), mintRates: { [LIVE]: { flatFeeAtomic: "-1" } },
  });
  assert.equal(misconfigured.config.configBlockers.length, 1, "a bad rate is a readiness blocker");
  await assert.rejects(() => misconfigured.quoteAsync({ operation: "exit", mint: LIVE, nOut: 0 }), (e) => e.code === "UNPRICED_MINT", "and never a free relay");
});

test("Rate-limit keys cannot crowd out the budget, a full rate table never closes the door on newcomers, and an IPv6 /48 has a bound of its own", async (t) => {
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
  // Clients that come later get the units of one client for each network they come from, whatever others use up.
  const admitted = async (address, n = 150) => { let served = 0; for (let i = 0; i < n; i++) if (await policy.checkRateLimit(address(i), 1)) served += 1; return served; };
  assert.equal(await admitted((i) => `v4:172.16.0.${i}`), 10, "one network");
  assert.equal(await admitted((i) => `v6:2001:db8:aa:${i.toString(16)}`), 10, "one IPv6 allocation");
  assert.ok(await admitted((i) => `v4:172.17.${i}.9`) >= 140, "clients of other networks are served as if the table had room");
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
    routerAccs: [{ pubkey: newKey(), isSigner: false, isWritable: true }], flags: 0, leafIdx: 1, maxIn: 5n, minOut: 1n, expirySlot: 900_000n,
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

test("Every proof-buffer nonce is a u64 drawn from the whole range", () => {
  const pool = new ProofBufSlotAllocator({ programId: PID, feePayer: newKey(), maxConcurrent: 1 });
  const nonces = Array.from({ length: 64 }, () => {
    const lease = pool.acquire();
    pool.release(lease.slotId, lease.sessionId);
    return lease.bufNonce;
  });
  for (const nonce of nonces) assert.ok(nonce > 0n && nonce < 1n << 64n, `${nonce} is not a u64`);
  // Every bit but the lowest, which is always set, takes both values.
  const [ever, always] = [nonces.reduce((a, b) => a | b), nonces.reduce((a, b) => a & b)];
  assert.deepEqual([ever, always], [(1n << 64n) - 1n, 1n]);
});

test("A relay whose first upload Solana refuses costs nothing and may be sent again at once", async () => {
  const chain = mockChain();
  const { fetch } = chain;
  const methods = [];
  let refusing = true;
  chain.fetch = async (url, init) => {
    const { method } = JSON.parse(String(init.body));
    methods.push(method);
    if (refusing && method === "sendTransaction") return Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32002, message: "Transaction simulation failed" } });
    return fetch(url, init);
  };
  const gw = liveGateway({ chain });
  const recipient = newKey();
  const pay = () => relayVault(gw.handler, "exit", directExit(gw.op, { nfByte: 0xd1, recipient }), { proofBase64: b64(new Uint8Array(15_103).fill(7)) });
  const refused = await pay();
  assert.notEqual(refused.status, 200);
  assert.equal(methods.filter((m) => m === "sendTransaction").length, 1, "there is no buffer to close");
  assert.equal(await gw.policy.getDailySponsoredLamports(), 0n);
  refusing = false;
  const again = await pay();
  assert.equal(again.status, 200, JSON.stringify(await again.json()));
});

test("The report of a failed relay names every transaction it sent, and a final one only if the settlement was sent", async (t) => {
  // Five uploads, 0x13, 0x14: each case stops at one of them, which Solana refuses, fails or never confirms.
  const tagOf = (tx) => tx.instructions.find((i) => i.programId === PID)?.data[0];
  for (const [step, how, reported, final, closed] of [
    [0x09, "fails", 1, false, [0x0a]],
    [0x13, "refused", 5, false, [0x0a]],
    [0x13, "fails", 6, false, [IX_TAG.CloseProofState, 0x0a]],
    [0x14, "refused", 6, false, [IX_TAG.CloseProofState, 0x0a]],
    [0x14, "fails", 7, true, [IX_TAG.CloseProofState, 0x0a]],
  ]) {
    await t.test(`0x${step.toString(16)} ${how}`, async () => {
      const chain = mockChain();
      const { fetch } = chain;
      chain.fetch = async (url, init) => {
        const { method, params } = JSON.parse(String(init.body));
        const tag = method === "sendTransaction" ? tagOf(inspectSerializedTransaction(Uint8Array.from(Buffer.from(params[0], "base64")))) : undefined;
        if (tag === step && how === "refused") return Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32002, message: "Transaction simulation failed" } });
        const res = await fetch(url, init);
        if (tag === step) chain.failed.add(chain.sent.at(-1).tx.signature);
        return res;
      };
      const gw = liveGateway({ chain });
      gw.executor.refreshWitness = undefined; // no second try
      const res = await gw.handler(post("/v1/relay/vault", { ...resumableUsdcExit(gw.op, { nfA: nf(0x63), nfB: nf(0x64), recipient: usdcAta(newKey()) }).body(), operationId: "stopped" }));
      assert.notEqual(res.status, 200);
      const steps = chain.sent.filter((s) => [0x09, 0x13, 0x14].includes(tagOf(s.tx))).map((s) => s.tx.signature);
      const report = await (await gw.handler(new Request("https://gw.test/v1/operations/stopped"))).json();
      assert.equal(report.status, "failed");
      assert.deepEqual(report.signatures, steps);
      assert.equal(steps.length, reported);
      assert.equal(report.finalSignature, final ? steps.at(-1) : undefined);
      assert.deepEqual(chain.sent.slice(steps.length).map((s) => tagOf(s.tx)), closed, "closes what was opened, nothing else");
    });
  }
});

test("A failure that two relays share tells neither what the other one sent", (t) => onFastClock(t, async () => {
  const gw = liveGateway({ chain: mockChain() });
  const { refreshWitness } = gw.executor;
  const down = new UpstreamError({ upstream: "rpc", method: "getMultipleAccounts", kind: "timeout" });
  let looks = 0;
  // The first relay reads the ledger once before its uploads; every read after that shares one failure.
  gw.executor.refreshWitness = async (...args) => { if (looks++ > 0) throw down; return refreshWitness(...args); };
  const pay = (nfByte, operationId) => relayVault(gw.handler, "exit", directExit(gw.op, { nfByte, recipient: newKey() }), { proofBase64: b64(new Uint8Array(15_103).fill(7)), operationId });
  const responses = [await pay(0xd2, "uploaded"), await pay(0xd3, "nothing-sent")];
  const report = async (id) => (await gw.handler(new Request(`https://gw.test/v1/operations/${id}`))).json();
  const [uploaded, nothing] = [await report("uploaded"), await report("nothing-sent")];
  const uploads = gw.chain.sent.filter((s) => audrenIx(s, 0x09)).map((s) => s.tx.signature);
  assert.ok(uploads.length > 1);
  assert.deepEqual([uploaded.status, uploaded.signatures], ["failed", uploads]);
  assert.deepEqual([nothing.status, nothing.signatures], ["failed", []]);
  assert.deepEqual(await Promise.all(responses.map(async (r) => (await r.json()).details.operationId)), ["uploaded", "nothing-sent"], "an error names its own relay");
  const spent = await gw.policy.getDailySponsoredLamports();
  assert.ok(spent > 0n);
  const codes = [(await (await pay(0xd2)).json()).error, (await (await pay(0xd3)).json()).error];
  assert.deepEqual(codes, ["RPC_UNAVAILABLE", "RPC_UNAVAILABLE"], "and neither note has to wait for what the gateway could not read");
  assert.equal(await gw.policy.getDailySponsoredLamports(), spent);
}));

test("A send counts as refused only when the answer says so", async () => {
  const reply = (body, status = 200) => () => Response.json({ jsonrpc: "2.0", id: 1, ...body }, { status });
  for (const [answer, landed] of [
    [reply({ error: { code: -32002, message: "preflight" } }), false],
    [reply({ error: { code: -32602, message: "invalid params" } }), false],
    [reply({}, 429), false],
    [reply({ error: false, result: "sig" }), true],
    [reply({ error: { message: "no code" } }), true],
    [reply({ error: { code: -32603, message: "internal" } }), true],
    [reply({ error: { code: -32000, message: "upstream timed out" } }), true],
    [reply({}, 408), true],
    [reply({}, 502), true],
  ]) {
    const chain = mockChain();
    const { fetch } = chain;
    chain.fetch = async (url, init) => {
      const res = await fetch(url, init);
      return JSON.parse(String(init.body)).method === "sendTransaction" ? answer() : res;
    };
    const gw = liveGateway({ chain });
    const card = usdcCard(gw.op, { nextTap: 3 });
    const res = await relayCard(gw.handler, card.tap());
    assert.equal(res.status === 200, landed, JSON.stringify(await answer().text()));
  }
});

test("Each transaction of a relay is preflighted by a node that has seen the one before it", async () => {
  const chain = mockChain();
  chain.blockhashSlot = 70;
  const { fetch } = chain;
  const asked = [];
  let behind = 1;
  chain.fetch = async (url, init) => {
    const { method, params } = JSON.parse(String(init.body));
    if (method === "sendTransaction") {
      asked.push(params[1].minContextSlot);
      if (asked.length === 2 && behind-- > 0) return Response.json({ jsonrpc: "2.0", id: 1, error: { code: -32016, message: "Minimum context slot has not been reached" } });
    }
    return fetch(url, init);
  };
  const gw = liveGateway({ chain });
  const res = await relayVault(gw.handler, "exit", directExit(gw.op, { nfByte: 0xd4, recipient: newKey() }), { proofBase64: b64(new Uint8Array(15_103).fill(7)) });
  assert.equal(res.status, 200);
  assert.equal(asked.length, chain.sent.length + 1, "the node that was behind sent nothing");
  assert.deepEqual(asked, [70, ...Array(asked.length - 1).fill(77)]);
});

test("A transaction the client signed is followed when the RPC's answer to it was lost", async () => {
  const chain = mockChain();
  const { fetch } = chain;
  chain.fetch = async (url, init) => {
    const res = await fetch(url, init);
    if (JSON.parse(String(init.body)).method === "sendTransaction") throw new TypeError("socket hang up");
    return res;
  };
  const client = parseOperatorSecretKey("7a".repeat(32));
  const card = usdcCard(client);
  const signer = liveGateway({ chain: mockChain(), secretByte: "7a" });
  assert.equal((await relayCard(signer.handler, card.tap())).status, 200);
  const wire = signer.chain.sent[0].raw;
  const passthrough = new SolanaRpcRelayExecutor({ rpcUrl: "https://rpc.test", programId: PID, fetch: chain.fetch, confirmTimeoutMs: 2_000 });
  const told = [];
  const res = await passthrough.relayCard({ serializedTxBytes: wire, onBroadcast: (...args) => told.push(args) });
  assert.equal(res.status, "confirmed");
  assert.deepEqual(told, [[res.finalSignature, true]]);
});

test("Waiting for a transaction the client signed takes few RPC calls, and none that a relay needs", async (t) => {
  const client = parseOperatorSecretKey("7a".repeat(32));
  const signer = liveGateway({ chain: mockChain(), secretByte: "7a" });
  assert.equal((await relayCard(signer.handler, usdcCard(client).tap())).status, 200);
  const wire = signer.chain.sent[0].raw;
  /** Forwards it over a Solana that never confirms it; `callsPerMinute` is the gateway's RPC ceiling. */
  const forward = async (callsPerMinute, { landsLate = false } = {}) => {
    const chain = mockChain();
    const { fetch } = chain;
    let polls = 0;
    let firstPollAt;
    chain.fetch = async (url, init) => {
      if (JSON.parse(String(init.body)).method !== "getSignatureStatuses") return fetch(url, init);
      polls += 1;
      firstPollAt ??= performance.now();
      if (landsLate && performance.now() - firstPollAt > 7_500) {
        await new Promise((r) => setTimeout(r, 3_500));
        return fetch(url, init);
      }
      return Response.json({ jsonrpc: "2.0", id: 1, result: { value: [null] } });
    };
    const executor = new SolanaRpcRelayExecutor({
      rpcUrl: "https://rpc.test", programId: PID, fetch: chain.fetch, rpcBudget: new UpstreamBudget({ name: "rpc", callsPerMinute }),
    });
    const startedAt = performance.now();
    const res = await executor.relayCard({ serializedTxBytes: wire });
    return { res, polls, tookMs: performance.now() - startedAt, sent: chain.sent.length };
  };
  await t.test("one that never lands, and one whose confirmation is only heard of after the time a client is told to wait", async () => {
    const [out, late] = await Promise.all([forward(1_000), forward(1_000, { landsLate: true })]);
    assert.equal(late.res.status, "submitted");
    assert.ok(late.tookMs < 11_000, `${late.tookMs} ms`);
    assert.deepEqual([out.res.status, out.res.finalSignature, out.sent], ["submitted", signer.chain.sent[0].tx.signature, 1]);
    assert.ok(out.polls >= 5 && out.polls <= 14, `${out.polls} looks`);
    assert.ok(out.tookMs < 12_000, `${out.tookMs} ms`);
  });
  await t.test("at the ceiling it is still sent, and reported as it stands", async () => {
    const out = await forward(3);
    assert.deepEqual([out.res.status, out.sent, out.polls], ["submitted", 1, 3], "the ceiling holds for the looks");
    assert.ok(out.tookMs < 3_000, "and nothing waits for the next minute");
  });
});

test("Only an answer that names the outcome of a transaction decides it", async (t) => {
  t.mock.timers.enable({ apis: ["Date"], now: 1_800_000_000_000 });
  const chain = mockChain();
  const { fetch } = chain;
  let answer = null;
  chain.fetch = async (url, init) => {
    const { method } = JSON.parse(String(init.body));
    return answer && method === "getSignatureStatuses" ? Response.json({ jsonrpc: "2.0", id: 1, result: answer }) : fetch(url, init);
  };
  const gw = liveGateway({ chain });
  const now = Date.now();
  await gw.operations.set({ operationId: "op_open", revision: 1, requestHash: "x", kind: "exit", status: "submitted", signatures: ["sig"], finalSignature: "sig", createdAtMs: now, updatedAtMs: now });
  const look = async () => (await (await gw.handler(new Request("https://gw.test/v1/operations/op_open"))).json()).status;
  t.mock.timers.setTime(now + 900_001);
  for (const malformed of [{ value: [{ slot: 7, confirmationStatus: "confirmed" }] }, { value: [{ err: null, confirmationStatus: "confirmed" }] }, { value: [] }, {},
    { value: [null, null] }, { value: [{ slot: -1, err: null, confirmationStatus: "confirmed" }] }, 
    ...[false, "", [], {}].map((err) => ({ value: [{ slot: 7, err, confirmationStatus: "confirmed" }] }))]) {
    answer = malformed;
    assert.equal(await look(), "submitted", JSON.stringify(malformed));
  }
  answer = { value: [null] };
  assert.equal(await look(), "failed", "Solana does not know it, and it is no longer valid");
});

test("A tap signed with a quoted fee stays payable when somebody else creates the recipient's account first", async () => {
  const missing = new Set();
  const inspector = rentInspector({ async accountExists(address) { return !missing.has(address); } });
  const gw = routedGateway({
    pricingMode: "cost-recovery", policy: { inspector },
    executor: { async findMissingAccounts(addresses) { return addresses.filter((a) => missing.has(a)); } },
  });
  const card = usdcCard(gw.op, { nextTap: 3 });
  const feeAccount = usdcAta(gw.op.publicKey);
  missing.add(card.recipientAta).add(feeAccount);
  const quote = await (await gw.handler(post("/v1/quote", { operation: "card_pay", mint: USDC, createRecipientAta: true }))).json();
  const tap = (extra) => relayCard(gw.handler, card.tap({ fee: BigInt(quote.totalFeeAtomic) }), { ensureAtas: [card.recipientHint], ...extra });
  missing.delete(card.recipientAta);
  assert.equal((await (await tap({ quoteId: "expired" })).json()).error, "QUOTE_EXPIRED", "a quoteId is never ignored");
  const free = routedGateway();
  const freeTap = await relayCard(free.handler, usdcCard(free.op, { nextTap: 3 }).tap(), { quoteId: "expired" });
  assert.equal((await freeTap.json()).error, "QUOTE_EXPIRED", "nor on a tap that pays no fee");
  const res = await tap({ quoteId: quote.quoteId });
  assert.equal(res.status, 200, JSON.stringify(await res.json()));
  assert.deepEqual(gw.calls.cardParams.at(-1).createAtas.map((a) => a.owner), [gw.op.publicKey], "the fee account it pays is created");
  assert.equal(await gw.policy.getDailySponsoredLamports("card"), 0n, "and it is no free tap");
});

test("No fee is quoted into an account that does not exist and that the gateway cannot create", async () => {
  const [feeOwner, feeAccount] = [newKey(), newKey()];
  const quoteWith = async (policy, body, exists) => {
    const gw = routedGateway({ pricingMode: "cost-recovery", policy: { inspector: rentInspector({ async accountExists() { return exists; } }), ...policy } });
    const res = await gw.handler(post("/v1/quote", { operation: "exit", ...body }));
    return [res.status, (await res.json()).error];
  };
  for (const [policy, body] of [[{ feeAtas: { [USDC]: feeAccount } }, { mint: USDC }], [{ feeOwner }, { mint: SYSTEM_PROGRAM_ID }]]) {
    assert.deepEqual(await quoteWith(policy, body, false), [503, "FEE_ACCOUNT_MISSING"]);
    assert.deepEqual(await quoteWith(policy, body, true), [200, undefined]);
  }
  assert.deepEqual(await quoteWith({ feeOwner }, { mint: USDC }, false), [200, undefined], "an associated token account is created");
  const priced = routedGateway({ pricingMode: "cost-recovery", policy: { feeOwner, inspector: rentInspector({ async accountExists() { return false; } }) } });
  const { ataCreationRentLamports } = await priced.policy.quoteAsync({ operation: "exit", mint: USDC, nOut: 0 });
  assert.equal(ataCreationRentLamports, String(rentOf(165)), "and its rent is part of the fee");
});
