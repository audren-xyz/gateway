// Red-team / blue-team regression tests: every request guaranteed to fail on-chain must be refused
// BEFORE uploading a single proof chunk or spending operator SOL.
import test from "node:test";
import assert from "node:assert/strict";
import {
  deriveAssociatedTokenAddress,
  GmaSyncEngine,
  InMemoryCounterStore,
  maintainLedger,
  parseOnChainMintData,
  parseSettlementPlan,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  WSOL_MINT,
} from "../dist/index.js";
import {
  ASSET_KIND,
  CARD_PROOF_LEN,
  deriveAssetId,
  hashRouterSpec,
  ixCardPay,
  ixCardReclaim,
  ixCardSwap,
  ixExecViaEscrowMasp,
  ixFinishResumableSpend,
  ixOpenDefiEscrow,
  ixSpendMasp,
  ixStartResumableSpend,
  ticketCancelHash,
} from "@audren-xyz/sdk";
import { blankWitness, b64, CHAIN_ACCOUNTS, ledgerSync, post, signCardIx, signCardReclaim, usedLedger } from "./fixtures.mjs";
import {
  assetOf,
  atomicSwap,
  CANCEL_KEY,
  CHANGE_BACKUP,
  COMPACT_MEMO,
  DIGEST,
  directExit,
  ESCROW_SALT,
  heavyOpen,
  heavySettle,
  newKey,
  nf,
  PID,
  PROOF,
  relayCard,
  relayVault,
  routedGateway,
  ROUTER_PROGRAM,
  routerAccounts,
  ticketFor,
  USDC,
  usdcAta,
  usdcCard,
  vaultAccountData,
  XWING_MAIL,
} from "./relay-harness.mjs";
import { SimulatedLedger } from "./simulated-ledger.mjs";

const SALTED = { escrowSalt: ESCROW_SALT, cancelHash: ticketCancelHash(CANCEL_KEY) };

/** A synced ledger of `leafCount` notes with one checkpoint, taken after the first `pinnedSeq` of them. */
function buildSyncWithCheckpoint({ leafCount = 300, pinnedSeq = 10 }) {
  const ledger = new SimulatedLedger().addNotes(pinnedSeq).pinCheckpoint().addNotes(leafCount - pinnedSeq);
  return new GmaSyncEngine(ledger.provider(), ledger.addrs);
}

test("1a: getForestSnapshotAt enforces useCheckpoint vs RootHistory exclusivity", async () => {
  const engine = buildSyncWithCheckpoint({ leafCount: 300, pinnedSeq: 10 });
  await engine.sync();

  // seq=295 is in RootHistory window (300-295=5 <= 256), NOT in CheckpointRing ([10])
  assert.ok(engine.getForestSnapshotAt(295, { useCheckpoint: false }) !== null);
  assert.equal(engine.getForestSnapshotAt(295, { useCheckpoint: true }), null, "non-pinned seq must be rejected when useCheckpoint=true");
  assert.equal(engine.getForestSnapshotAt(300, { useCheckpoint: true }), null, "live nextSeq not in CheckpointRing must be rejected when useCheckpoint=true");
  assert.equal(engine.getForestSnapshotAt(0xffff_ffff, { useCheckpoint: true }), null, "u32::MAX sentinel must be rejected when useCheckpoint=true");

  // seq=10 is in CheckpointRing ([10]), NOT in RootHistory window (300-10=290 > 256)
  assert.ok(engine.getForestSnapshotAt(10, { useCheckpoint: true }) !== null);
  assert.equal(engine.getForestSnapshotAt(10, { useCheckpoint: false }), null, "stale pinned seq must be rejected when useCheckpoint=false");
});

test("1b: router rejects paused pools pre-upload while preserving soft-pause exits and timeout refunds", async () => {
  // Soft pause (paused=1): blocks private transfer / swap / heavy_open / heavy_settle(mode=0), allows whole-note exit & heavy_settle(mode=1)
  const softGw = routedGateway({ sync: usedLedger({ paused: 1 }) });
  const privSpend = ixSpendMasp({
    programId: PID, payer: softGw.op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, liveNextSeq: 8, liveNfCount: 1,
    nf1: nf(0x91), imtWit1: blankWitness(1), cmChg: DIGEST, sb55: CHANGE_BACKUP, memoPage1: 0,
    assetKind: ASSET_KIND.NATIVE_SOL, assetId: deriveAssetId(SYSTEM_PROGRAM_ID, 9),
    proofBuf: { address: WSOL_MINT, autoClose: true }, proofInline: new Uint8Array(0),
  });
  const softPrivRes = await relayVault(softGw.handler, "spend", privSpend);
  assert.equal(softPrivRes.status, 503);
  assert.equal((await softPrivRes.json()).error, "POOL_PAUSED");

  const softExitRes = await relayVault(softGw.handler, "exit", directExit(softGw.op, { nfByte: 0x92, recipient: newKey() }));
  assert.equal(softExitRes.status, 200, "whole-note exit stays open under soft pause");

  const routerIxData = new Uint8Array(24).fill(1);
  const routerAccs = routerAccounts(nf(0x93), 8);
  const softOpenRes = await relayVault(softGw.handler, "heavy_open", heavyOpen(softGw.op, 0x93, { routerAccs, routerIxData, relayerFee: 5_000_000n, expirySlot: 100_000n }));
  assert.equal(softOpenRes.status, 503);
  assert.equal((await softOpenRes.json()).error, "POOL_PAUSED");

  const softSettleIx = heavySettle(softGw.op, 0x94, { routerAccs: routerAccounts(nf(0x94), 8), routerIxData });
  const softSettleRes = await relayVault(softGw.handler, "heavy_settle", softSettleIx, { proofBase64: undefined });
  assert.equal(softSettleRes.status, 503);
  assert.equal((await softSettleRes.json()).error, "POOL_PAUSED");

  // Hard pause (paused=2): blocks even whole-note exits, STILL allows heavy_settle mode=1 timeout refund!
  const hardGw = routedGateway({ sync: usedLedger({ paused: 2 }) });
  const hardExitRes = await relayVault(hardGw.handler, "exit", directExit(hardGw.op, { nfByte: 0x95, recipient: newKey() }));
  assert.equal(hardExitRes.status, 503);
  assert.equal((await hardExitRes.json()).error, "POOL_PAUSED");
  assert.equal(hardGw.calls.vault, 0);

  const expiredRoute = routerAccounts(nf(0x96), 8);
  const expiredSettle = heavySettle(hardGw.op, 0x96, { routerAccs: expiredRoute, routerIxData });
  CHAIN_ACCOUNTS.set(expiredSettle.keys[4].pubkey, ticketFor(expiredSettle, nf(0x96), { routerAccs: expiredRoute, routerIxData, expirySlot: 999n }));
  const refundRes = await relayVault(hardGw.handler, "heavy_settle", { data: new Uint8Array([0x0e, 1]), keys: expiredSettle.keys.slice(0, 18) }, { proofBase64: undefined });
  assert.equal(refundRes.status, 200, "timeout refund mode=1 remains open even under PAUSE_HARD");
});

test("1c: router rejects mismatched or all-zero boundRelayer before upload on 0x04, 0x05, 0x0D, and 0x13", async () => {
  const gw = routedGateway();
  const foreignRelayer = newKey();

  // 0x04 with mismatched boundRelayer
  const ix04 = directExit(gw.op, { nfByte: 0x81, recipient: newKey(), extra: { boundRelayer: foreignRelayer } });
  const r04 = await relayVault(gw.handler, "exit", ix04);
  assert.equal(r04.status, 400);
  assert.equal((await r04.json()).error, "RELAYER_MISMATCH");

  // 0x04 with all-zero boundRelayer (11111111111111111111111111111111)
  const ix04Zero = directExit(gw.op, { nfByte: 0x82, recipient: newKey(), extra: { boundRelayer: SYSTEM_PROGRAM_ID } });
  const r04z = await relayVault(gw.handler, "exit", ix04Zero);
  assert.equal(r04z.status, 400);
  assert.equal((await r04z.json()).error, "INVALID_SETTLEMENT_IX");

  // 0x13/0x14 with mismatched boundRelayer
  const nfA = nf(0x83);
  const recip = newKey();
  const start = ixStartResumableSpend({
    programId: PID, payer: gw.op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, pstateNonce: 1n, nf1: nfA,
    pubAmount: 1_000_000n, recipient: recip, assetId: deriveAssetId(SYSTEM_PROGRAM_ID, 9), proofBuf: WSOL_MINT,
    boundRelayer: foreignRelayer,
  });
  const finish = ixFinishResumableSpend({
    programId: PID, payer: gw.op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, proofState: start.proofStateAddress,
    proofBuf: WSOL_MINT, liveNextSeq: 8, liveNfCount: 1, nf1: nfA, imtWit1: blankWitness(1), hasChg: false,
    hasBob: false, pubAmount: 1_000_000n, recipient: recip, ...assetOf(false),
  });
  const r13 = await gw.handler(post("/v1/relay/vault", {
    kind: "resumable_spend", suiteId: SUITE_1IN_UNION, proofBase64: b64(PROOF),
    startIxBase64: b64(start.instruction.data), startAccounts: start.instruction.keys,
    settlementIxBase64: b64(finish.data), settlementAccounts: finish.keys,
  }));
  assert.equal(r13.status, 400);
  assert.equal((await r13.json()).error, "RELAYER_MISMATCH");

  // 0x0D with mismatched boundRelayer
  const routerIxData = new Uint8Array(16).fill(2);
  const routerAccs = routerAccounts(nf(0x84), 8);
  const { routerIxHash, routerAccsHash } = hashRouterSpec(routerIxData, routerAccs);
  const openForeign = ixOpenDefiEscrow({
    programId: PID, payer: gw.op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: 8, liveNextSeq: 8, liveNfCount: 1,
    nf1: nf(0x84), imtWit1: blankWitness(0), swapInAmount: 1_000_000n, relayerFee: 5_000_000n, minOut: 1n,
    expirySlot: 100_000n, refundLeftover: true, nRouter: routerAccs.length,
    srcAssetId: deriveAssetId(USDC, 6), srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: routerAccs[0].pubkey, escrowDstAta: routerAccs[1].pubkey,
    dstAssetId: deriveAssetId(WSOL_MINT, 9), routerProg: ROUTER_PROGRAM, routerIxHash, routerAccsHash,
    recBundle: new Uint8Array(146).fill(1), ...SALTED, feeDest: usdcAta(gw.op.publicKey),
    proofInline: new Uint8Array(0), boundRelayer: foreignRelayer,
  });
  const r0d = await relayVault(gw.handler, "heavy_open", openForeign);
  assert.equal(r0d.status, 400);
  assert.equal((await r0d.json()).error, "RELAYER_MISMATCH");

  assert.equal(gw.calls.vault, 0, "none of the mismatched boundRelayer relays reached the executor");
});

test("1d: 0x0D validates expirySlot range and applies mintPolicy to ensureAtas destination ATA", async () => {
  const gw = routedGateway({ policy: { mintPolicy: "allowlist", supportedMints: [USDC] } });
  const routerIxData = new Uint8Array(16).fill(3);
  const buildOpen = (nfByte, expirySlot) => {
    const routerAccs = routerAccounts(nf(nfByte), 8);
    const { routerIxHash, routerAccsHash } = hashRouterSpec(routerIxData, routerAccs);
    const escrowAuth = routerAccs[2].pubkey;
    return {
      escrowAuth,
      ix: ixOpenDefiEscrow({
        programId: PID, payer: gw.op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: 8, liveNextSeq: 8, liveNfCount: 1,
        nf1: nf(nfByte), imtWit1: blankWitness(0), swapInAmount: 1_000_000n, relayerFee: 5_000_000n, minOut: 1n,
        expirySlot, refundLeftover: true, nRouter: routerAccs.length,
        srcAssetId: deriveAssetId(USDC, 6), srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID,
        escrowSrcAta: routerAccs[0].pubkey, escrowDstAta: routerAccs[1].pubkey,
        dstAssetId: deriveAssetId(WSOL_MINT, 9), routerProg: ROUTER_PROGRAM, routerIxHash, routerAccsHash,
        recBundle: new Uint8Array(146).fill(1), ...SALTED, feeDest: usdcAta(gw.op.publicKey), proofInline: new Uint8Array(0),
      }),
    };
  };

  // Expired ticket (slot 1000 >= expirySlot 500)
  const exp = buildOpen(0x71, 500n);
  const rExp = await relayVault(gw.handler, "heavy_open", exp.ix);
  assert.equal(rExp.status, 409);
  assert.equal((await rExp.json()).error, "TICKET_EXPIRED");

  // Over MAX_TICKET_EXPIRY_SLOTS (1000 + 432000 = 433000 < 900000)
  const over = buildOpen(0x72, 900_000n);
  const rOver = await relayVault(gw.handler, "heavy_open", over.ix);
  assert.equal(rOver.status, 422);
  assert.equal((await rOver.json()).error, "TICKET_EXPIRY_OUT_OF_RANGE");

  // ensureAtas with disallowed destination mint (WSOL_MINT not in allowlist [USDC]) must be refused!
  const goodSlot = buildOpen(0x73, 100_000n);
  const rDisallowed = await relayVault(gw.handler, "heavy_open", goodSlot.ix, {
    ensureAtas: [{ owner: goodSlot.escrowAuth, mint: WSOL_MINT, tokenProgram: SPL_TOKEN_PROGRAM_ID }],
  });
  assert.equal(rDisallowed.status, 422);
  assert.equal((await rDisallowed.json()).error, "MINT_NOT_ALLOWED");
  assert.equal(gw.calls.vault, 0);
});

test("1e: 0x13/0x14 rejects invalid ttlSlots, forbidden flags/extFlags, tampered memos, and mismatched recipient/feeDest", async () => {
  const gw = routedGateway();
  const recip = usdcAta(newKey());
  const feeDest = usdcAta(gw.op.publicKey);
  const buildPair = (overrides = {}) => {
    const nf1 = nf(0x61);
    const nf2 = nf(0x62);
    const start = ixStartResumableSpend({
      programId: PID, payer: gw.op.publicKey, epoch: 0, suiteId: SUITE_2IN_UNION, pstateNonce: 1n,
      nf1, nf2, cmChg: DIGEST, cmBob: DIGEST,
      pubAmount: 1_000_000n, relayerFee: 100_000n, recipient: recip, feeDest,
      assetId: deriveAssetId(USDC, 6), sb55: CHANGE_BACKUP, bobCh55: COMPACT_MEMO, proofBuf: WSOL_MINT,
    });
    const finish = ixFinishResumableSpend({
      programId: PID, payer: gw.op.publicKey, epoch: 0, suiteId: SUITE_2IN_UNION,
      proofState: start.proofStateAddress, proofBuf: WSOL_MINT, liveNextSeq: 8, liveNfCount: 1,
      nf1, imtWit1: blankWitness(1), nf2: { nf: nf2, imtWit: blankWitness(1) },
      hasChg: true, hasBob: true, pubAmount: 1_000_000n, relayerFee: 100_000n,
      recipient: overrides.finishRecipient ?? recip, feeDest: overrides.finishFeeDest ?? feeDest,
      ...assetOf(true), sb55: overrides.finishSb55 ?? CHANGE_BACKUP, bobCh55: overrides.finishBobCh55 ?? COMPACT_MEMO,
      memoPage1: 0,
    });
    return { start: start.instruction, finish };
  };

  // Invalid ttlSlots = 0 and > 3600
  for (const badTtl of [0n, 3_601n]) {
    const { start, finish } = buildPair();
    assert.equal(new DataView(start.data.buffer, start.data.byteOffset).getBigUint64(13, true), 600n);
    new DataView(start.data.buffer, start.data.byteOffset).setBigUint64(13, badTtl, true);
    assert.throws(
      () => parseSettlementPlan({ kind: "resumable_spend", startIxBytes: start.data, startAccounts: start.keys, settlementIxBytes: finish.data, settlementAccounts: finish.keys }),
      (e) => e?.status === 400 && e?.code === "INVALID_SETTLEMENT_IX",
      `ttlSlots=${badTtl} must be rejected`,
    );
  }

  // Forbidden 0x13 extFlags bit 0x08 and flags bit 0x01 / 0x40
  const base = buildPair();
  const badExt = Uint8Array.from(base.start.data);
  badExt[3] |= 0x08;
  assert.throws(
    () => parseSettlementPlan({ kind: "resumable_spend", startIxBytes: badExt, startAccounts: base.start.keys, settlementIxBytes: base.finish.data, settlementAccounts: base.finish.keys }),
    (e) => e?.status === 400 && e?.code === "INVALID_SETTLEMENT_IX",
  );
  const badFlag = Uint8Array.from(base.start.data);
  badFlag[2] |= 0x01;
  assert.throws(
    () => parseSettlementPlan({ kind: "resumable_spend", startIxBytes: badFlag, startAccounts: base.start.keys, settlementIxBytes: base.finish.data, settlementAccounts: base.finish.keys }),
    (e) => e?.status === 400 && e?.code === "INVALID_SETTLEMENT_IX",
  );

  // Tampered 0x14 sb55 memo vs 0x13 sbHash
  const tamperedSb = buildPair({ finishSb55: { viewTag: CHANGE_BACKUP.viewTag, backup55: new Uint8Array(55).fill(0xaa) } });
  assert.throws(
    () => parseSettlementPlan({ kind: "resumable_spend", startIxBytes: tamperedSb.start.data, startAccounts: tamperedSb.start.keys, settlementIxBytes: tamperedSb.finish.data, settlementAccounts: tamperedSb.finish.keys }),
    (e) => e?.status === 400 && e?.code === "INVALID_SETTLEMENT_IX",
    "0x14 tampered sb55 memo must be rejected before upload",
  );

  // Tampered 0x14 bobCh55 memo vs 0x13 bobMailHash
  const tamperedBob = buildPair({ finishBobCh55: { viewTag: COMPACT_MEMO.viewTag, memo55: new Uint8Array(55).fill(0xbb) } });
  assert.throws(
    () => parseSettlementPlan({ kind: "resumable_spend", startIxBytes: tamperedBob.start.data, startAccounts: tamperedBob.start.keys, settlementIxBytes: tamperedBob.finish.data, settlementAccounts: tamperedBob.finish.keys }),
    (e) => e?.status === 400 && e?.code === "INVALID_SETTLEMENT_IX",
    "0x14 tampered bobCh55 memo must be rejected before upload",
  );

  // Mismatched 0x14 recipient vs 0x13 recipBytes
  const badRecip = buildPair({ finishRecipient: usdcAta(newKey()) });
  assert.throws(
    () => parseSettlementPlan({ kind: "resumable_spend", startIxBytes: badRecip.start.data, startAccounts: badRecip.start.keys, settlementIxBytes: badRecip.finish.data, settlementAccounts: badRecip.finish.keys }),
    (e) => e?.status === 400 && e?.code === "INVALID_SETTLEMENT_IX",
    "0x14 mismatched recipient must be rejected before upload",
  );

  // Mismatched 0x14 feeDest vs 0x13 feeDestBytes
  const badFee = buildPair({ finishFeeDest: usdcAta(newKey()) });
  assert.throws(
    () => parseSettlementPlan({ kind: "resumable_spend", startIxBytes: badFee.start.data, startAccounts: badFee.start.keys, settlementIxBytes: badFee.finish.data, settlementAccounts: badFee.finish.keys }),
    (e) => e?.status === 400 && e?.code === "INVALID_SETTLEMENT_IX",
    "0x14 mismatched feeDest must be rejected before upload",
  );
});

test("1g: 0x0F CardPay and 0x12 CardSwap reject expired taps, invalid flags/amounts, and router firewall violations pre-relay", async () => {
  const gw = routedGateway(); // slot 1,000
  const card = usdcCard(gw.op);

  // Expired 0x0F CardPay (expirySlot 999 < slot 1000)
  const expiredPay = ixCardPay({
    programId: PID, payer: gw.op.publicKey, cardPda: card.cardPdaAddress, assetKind: ASSET_KIND.SPL_TOKEN,
    cardAta: card.cardAta, mint: USDC, tokenProg: SPL_TOKEN_PROGRAM_ID, recipient: card.recipientAta,
    flags: 0, leafIdx: 3, amount: 1_000n, fee: 0n, expirySlot: 999n, proof: new Uint8Array(CARD_PROOF_LEN),
  });
  const rExpPay = await relayCard(gw.handler, expiredPay);
  assert.equal(rExpPay.status, 422);
  assert.equal((await rExpPay.json()).error, "CARD_TAP_EXPIRED");

  // Invalid 0x0F: fee > 0 with bind_payer (flags=2), which the SDK builds for nobody.
  const badBind = ixCardPay({
    programId: PID, payer: gw.op.publicKey, cardPda: card.cardPdaAddress, assetKind: ASSET_KIND.SPL_TOKEN,
    cardAta: card.cardAta, mint: USDC, tokenProg: SPL_TOKEN_PROGRAM_ID, recipient: card.recipientAta,
    feeDest: usdcAta(gw.op.publicKey), flags: 0, leafIdx: 3, amount: 1_000n, fee: 500n, expirySlot: 900_000n,
    proof: new Uint8Array(CARD_PROOF_LEN),
  });
  badBind.data[1] = 2;
  const rBadBind = await relayCard(gw.handler, badBind);
  assert.equal(rBadBind.status, 400);
  assert.equal((await rBadBind.json()).error, "INVALID_CARD_INSTRUCTION");

  // Expired 0x12 CardSwap (expirySlot 999 < slot 1000)
  const expiredSwap = ixCardSwap({
    programId: PID, payer: gw.op.publicKey, cardPda: card.cardPdaAddress, cardAta: card.cardAta, dstAta: newKey(),
    srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID, dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: ROUTER_PROGRAM, routerAccs: [{ pubkey: newKey(), isSigner: false, isWritable: true }],
    flags: 0, leafIdx: 3, maxIn: 5n, minOut: 1n, expirySlot: 999n, proof: new Uint8Array(CARD_PROOF_LEN),
    routerIxData: new Uint8Array(8).fill(1),
  });
  const rExpSwap = await relayCard(gw.handler, expiredSwap);
  assert.equal(rExpSwap.status, 422);
  assert.equal((await rExpSwap.json()).error, "CARD_TAP_EXPIRED");

  // 0x12 CardSwap router firewall: routerProg === Audren program ID, which the SDK refuses to build
  const badRouterSwap = ixCardSwap({
    programId: PID, payer: gw.op.publicKey, cardPda: card.cardPdaAddress, cardAta: card.cardAta, dstAta: newKey(),
    srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID, dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: ROUTER_PROGRAM, routerAccs: [{ pubkey: newKey(), isSigner: false, isWritable: true }],
    flags: 0, leafIdx: 3, maxIn: 5n, minOut: 1n, expirySlot: 900_000n, proof: new Uint8Array(CARD_PROOF_LEN),
    routerIxData: new Uint8Array(8).fill(1),
  });
  const routerAccount = badRouterSwap.keys.filter((k) => k.pubkey === ROUTER_PROGRAM);
  assert.equal(routerAccount.length, 1);
  routerAccount[0].pubkey = PID;
  const rBadRouter = await relayCard(gw.handler, badRouterSwap);
  assert.equal(rBadRouter.status, 400);
  assert.equal((await rBadRouter.json()).error, "INVALID_CARD_ACCOUNTS");

  // 0x11 CardReclaim wrong account count (SPL card requires exactly 6 accounts, not 5)
  const rBadReclaim = await gw.handler(post("/v1/relay/card", {
    instructionBase64: b64(new Uint8Array([0x11, 1])),
    accounts: [
      { pubkey: gw.op.publicKey, isSigner: true, isWritable: true },
      { pubkey: card.cardPdaAddress, isSigner: false, isWritable: true },
      { pubkey: card.cardAta, isSigner: false, isWritable: true },
      { pubkey: USDC, isSigner: false, isWritable: false },
      { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    ],
  }));
  assert.equal(rBadReclaim.status, 400);
  assert.equal((await rBadReclaim.json()).error, "INVALID_CARD_ACCOUNTS");

  assert.equal(gw.calls.card, 0, "no rejected card tap or swap reached the executor");
});

test("1f: 0x04 and 0x05 reject invalid flags, zero amounts, and router firewall violations pre-upload", async () => {
  const gw = routedGateway();
  const base04 = directExit(gw.op, { nfByte: 0x51, recipient: newKey() });
  // HAS_SB55 without HAS_CHG
  const badFlags04 = Uint8Array.from(base04.data);
  badFlags04[2] |= 0x08;
  assert.throws(
    () => parseSettlementPlan({ kind: "exit", settlementIxBytes: badFlags04, settlementAccounts: base04.keys }),
    (e) => e?.status === 400 && e?.code === "INVALID_SETTLEMENT_IX",
  );
  // Zero pubAmount with HAS_PUB_AMOUNT set
  const zeroPub04 = Uint8Array.from(base04.data);
  zeroPub04.fill(0, 40, 48);
  assert.throws(
    () => parseSettlementPlan({ kind: "exit", settlementIxBytes: zeroPub04, settlementAccounts: base04.keys }),
    (e) => e?.status === 400 && e?.code === "INVALID_SETTLEMENT_IX",
  );

  // 0x05 with routerProg === programId and mismatched boundRelayer
  const nf05 = nf(0x52);
  const escAccs = routerAccounts(nf05, 8);
  const badRouter05 = ixExecViaEscrowMasp({
    programId: PID, payer: gw.op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: 8, liveNextSeq: 8, liveNfCount: 1,
    nf1: nf05, imtWit1: blankWitness(0), swapInAmount: 1_000n, relayerFee: 0n, minOut: 1n, refundLeftover: true,
    srcAssetId: deriveAssetId(USDC, 6), srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: escAccs[0].pubkey, escrowDstAta: escAccs[1].pubkey,
    dstAssetId: deriveAssetId(WSOL_MINT, 9), dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: ROUTER_PROGRAM, routerAccs: escAccs, routerIxData: new Uint8Array(8).fill(1),
    recBundle: new Uint8Array(146).fill(1), escrowSalt: ESCROW_SALT, memoPage1: 0, proofInline: new Uint8Array(0),
  });
  badRouter05.keys.find((k) => k.pubkey === ROUTER_PROGRAM).pubkey = PID;
  assert.throws(
    () => parseSettlementPlan({ kind: "escrow", settlementIxBytes: badRouter05.data, settlementAccounts: badRouter05.keys }),
    (e) => e?.status === 400 && e?.code === "INVALID_SETTLEMENT_IX",
  );

  const foreign05 = ixExecViaEscrowMasp({
    programId: PID, payer: gw.op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: 8, liveNextSeq: 8, liveNfCount: 1,
    nf1: nf05, imtWit1: blankWitness(0), swapInAmount: 1_000n, relayerFee: 0n, minOut: 1n, refundLeftover: true,
    srcAssetId: deriveAssetId(USDC, 6), srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: escAccs[0].pubkey, escrowDstAta: escAccs[1].pubkey,
    dstAssetId: deriveAssetId(WSOL_MINT, 9), dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: ROUTER_PROGRAM, routerAccs: escAccs, routerIxData: new Uint8Array(8).fill(1),
    recBundle: new Uint8Array(146).fill(1), escrowSalt: ESCROW_SALT, memoPage1: 0, proofInline: new Uint8Array(0), boundRelayer: newKey(),
  });
  const r05 = await relayVault(gw.handler, "escrow", foreign05);
  assert.equal(r05.status, 400);
  assert.equal((await r05.json()).error, "RELAYER_MISMATCH");
  assert.equal(gw.calls.vault, 0);
});

test("1g: a swap whose header has no escrow salt, or whose ticket nobody could cancel, is refused before anything is sent", async () => {
  const gw = routedGateway();
  const without = (bytes, at, length) => Uint8Array.from([...bytes.subarray(0, at), ...bytes.subarray(at + length)]);
  const refused = async (kind, ix) => {
    const res = await relayVault(gw.handler, kind, ix);
    const { error, message } = await res.json();
    assert.deepEqual([res.status, error], [400, "INVALID_SETTLEMENT_IX"], message);
    return message;
  };
  const routerIxData = new Uint8Array(16).fill(1);
  const routerAccs = routerAccounts(nf(0x57), 8);
  const swap = atomicSwap(gw.op, 0x56);
  const open = heavyOpen(gw.op, 0x57, { routerAccs, routerIxData, relayerFee: 5_000_000n });
  assert.deepEqual(swap.data.slice(72, 104), ESCROW_SALT);
  assert.deepEqual([open.data.slice(320, 352), open.data.slice(352, 384)], [SALTED.escrowSalt, SALTED.cancelHash]);
  await refused("escrow", { ...swap, data: without(swap.data, 72, 32) });
  await refused("heavy_open", { ...open, data: without(open.data, 320, 32) });
  await refused("heavy_open", { ...open, data: without(open.data, 320, 64) });
  assert.match(await refused("heavy_open", { ...open, data: open.data.slice().fill(0, 352, 384) }), /cancel_hash.*Nothing was sent and your funds are safe/);

  // Another salt means another escrow authority: the accounts named here are then not this swap's.
  for (const [kind, ix, at] of [["escrow", swap, 72], ["heavy_open", open, 320]]) {
    const res = await relayVault(gw.handler, kind, { ...ix, data: ix.data.slice().fill(9, at, at + 32) });
    assert.deepEqual([res.status, (await res.json()).error], [400, "INVALID_SETTLEMENT_ACCOUNTS"], kind);
  }
  assert.equal(gw.calls.vault, 0);
  assert.equal(await gw.policy.getDailySponsoredLamports(), 0n);
  for (const [kind, ix] of [["escrow", swap], ["heavy_open", open]]) assert.equal((await relayVault(gw.handler, kind, ix)).status, 200, `${kind}, as the SDK builds it`);
});

test("Alpha #1 & #2 Gateway guards: refuse 0x0D near epoch capacity and refuse Token-2022 2-hop dust rounding to zero", async () => {
  const nearCapGw = routedGateway({ sync: usedLedger({ nextSeq: 889_192_448 - 10 }) });
  const routerIxData = new Uint8Array(16).fill(1);
  const routerAccs = routerAccounts(nf(0x41), 8);
  const openNearCap = heavyOpen(nearCapGw.op, 0x41, { routerAccs, routerIxData, relayerFee: 5_000_000n, liveNextSeq: 889_192_448 - 10 });
  const rCap = await relayVault(nearCapGw.handler, "heavy_open", openNearCap);
  assert.equal(rCap.status, 503);
  assert.equal((await rCap.json()).error, "EPOCH_NEAR_CAPACITY");
  assert.equal(nearCapGw.calls.vault, 0);

  // Token-2022 250 bps transfer fee with swapInAmount=2 -> hop1=1, hop2=0 -> MUST reject with 422 DUST_SWAP_AMOUNT!
  const t22Mint = newKey();
  const t22Prog = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
  const t22Gw = routedGateway({
    policy: {
      inspector: {
        async inspectMint(m) {
          return {
            mint: m, tokenProgram: t22Prog, isToken2022: true, decimals: 6, initialized: true,
            hasPermanentDelegate: false, isNonTransferable: false, defaultFrozen: false,
            hasTransferFee: m === t22Mint, transferFeeBps: m === t22Mint ? 250 : 0, transferFeeMax: 1_000_000n,
            hasTransferHook: false, ataSpace: 182,
          };
        },
        async accountExists() { return true; },
        async getMinimumBalanceForRentExemption(space) { return BigInt(space + 128) * 2575n; },
      },
    },
  });
  const nfT22 = nf(0x42);
  const rAccs = routerAccounts(nfT22, 8);
  const { routerIxHash, routerAccsHash } = hashRouterSpec(routerIxData, rAccs);
  const dustOpen = ixOpenDefiEscrow({
    programId: PID, payer: t22Gw.op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: 8, liveNextSeq: 8, liveNfCount: 1,
    nf1: nfT22, imtWit1: blankWitness(0), swapInAmount: 2n, relayerFee: 5_000_000n, minOut: 1n, expirySlot: 100_000n,
    refundLeftover: true, nRouter: rAccs.length, srcAssetId: deriveAssetId(t22Mint, 6), srcMint: t22Mint, srcTokProg: t22Prog,
    escrowSrcAta: rAccs[0].pubkey, escrowDstAta: rAccs[1].pubkey, dstAssetId: deriveAssetId(WSOL_MINT, 9),
    routerProg: ROUTER_PROGRAM, routerIxHash, routerAccsHash, recBundle: new Uint8Array(146).fill(1), ...SALTED,
    feeDest: usdcAta(t22Gw.op.publicKey), proofInline: new Uint8Array(0),
  });
  CHAIN_ACCOUNTS.set(dustOpen.keys[7].pubkey, vaultAccountData({ mint: t22Mint, tokenProgram: t22Prog, assetKind: ASSET_KIND.TOKEN_2022 }));
  const rDust = await relayVault(t22Gw.handler, "heavy_open", dustOpen);
  assert.equal(rDust.status, 422);
  assert.equal((await rDust.json()).error, "DUST_SWAP_AMOUNT");
  assert.equal(t22Gw.calls.vault, 0);
});

test("Round 2 Blue Team: scheduled Token-2022 fees, 64-merge RootHistory cap, checkpoint cache refresh, 0x0D expiry/minDeposit, optional getSlot, 0x05 capacity, 0x11 trailing accounts, and strict card_ata", async () => {
  // MEDIUM #1: RootHistory enforces BOTH 256-op AND 64-merge ring caps (at seq=300, target=104 needs 65 merges -> null; target=132 within 168 -> ok!)
  const engine = buildSyncWithCheckpoint({ leafCount: 300, pinnedSeq: 10 });
  await engine.sync();
  assert.equal(
    engine.getForestSnapshotAt(104, { useCheckpoint: false }),
    null,
    "target=104 at nextSeq=300 requires 65 merges (> 64 HIST_MERGES_CAP) and must return null",
  );
  assert.ok(
    engine.getForestSnapshotAt(132, { useCheckpoint: false }) !== null,
    "target=132 at nextSeq=300 is within the 168-append guaranteed RootHistory window",
  );

  // MEDIUM #2: maintainLedger calls ledgerChanged() on checkpoint pin, AND router refreshes once on checkpoint miss!
  let changedCalls = 0;
  const mockPolicy = {
    config: { baseTxFeeLamports: 5_000n },
    state: new InMemoryCounterStore(),
    async workingBalanceLamports() { return 0n; },
    async claimWorkingBalance() { return { async release() {} }; },
    async hold() { return { id: "h", part: "ledger", lamports: 5_000n, txFee: 5_000n, maxTxs: 1, rent: 0n, repaid: 0n, ledgerOpens: [], ledgerCredit: 0n, budgetDay: "2026-01-01" }; },
    async settleHold() {},
    async isOpening() { return false; },
  };
  const mRes = await maintainLedger({
    sync: {
      async sync() {
        return { nextSeq: 10, checkpointSeqs: [], lastCheckpointSlot: "0", minCkptIntervalSlots: "1", pagesToOpen: [] };
      },
      ledgerChanged() { changedCalls += 1; },
    },
    policy: mockPolicy,
    executor: {
      isOperatorSigned: true,
      async getOperatorBalanceLamports() { return 10_000_000_000n; },
      async getSlot() { return 100n; },
      async openLedgerPage() { return null; },
      async pinCheckpoint() { return "PinSig1111111111111111111111111111111111111"; },
      async sweepStaleProofAccounts() {},
      async listExpiredSwapTickets() { return { slot: 100n, tickets: [] }; },
      async refundExpiredSwap() { return null; },
    },
  });
  assert.equal(mRes.pinned, "PinSig1111111111111111111111111111111111111");
  assert.equal(changedCalls, 1, "maintainLedger must call ledgerChanged() after pinning a checkpoint");

  let ckptRefreshed = false;
  const staleCkptSync = usedLedger({ checkpointSeqs: [] });
  staleCkptSync.getForestSnapshotAt = (seq, opts) => {
    if (opts?.useCheckpoint && seq === 8 && ckptRefreshed) {
      return { forestRoots: Array.from({ length: 256 }, () => new Uint32Array(8)), forestBasePos: new Uint32Array(256) };
    }
    return null;
  };
  // The router reads the ledger once before the checks and, on a miss, once more when that read is no longer fresh.
  let ckptReads = 0;
  staleCkptSync.lastReadAgeMs = () => 2_000;
  staleCkptSync.syncWithTtl = async () => {
    ckptRefreshed = ++ckptReads === 2;
    return staleCkptSync.snapshot();
  };
  const ckptGw = routedGateway({ sync: staleCkptSync });
  const ckptExit = directExit(ckptGw.op, { nfByte: 0x31, recipient: newKey(), extra: { useCheckpoint: true, targetSeq: 8 } });
  const rCkpt = await relayVault(ckptGw.handler, "exit", ckptExit);
  assert.equal(rCkpt.status, 200, "router must refresh once on checkpoint miss and accept freshly pinned checkpoint");
  assert.equal(ckptRefreshed, true);

  // HIGH #3: Token-2022 scheduled future transfer-fee increase (250 bps -> 5100 bps) with swapInAmount=3 rejected!
  const t22Mint = newKey();
  const t22Prog = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
  const t22MintData = new Uint8Array(166 + 4 + 108);
  t22MintData[44] = 6;
  t22MintData[45] = 1;
  t22MintData[165] = 1;
  const mdv = new DataView(t22MintData.buffer);
  mdv.setUint16(166, 1, true); // TransferFeeConfig
  mdv.setUint16(168, 108, true);
  mdv.setBigUint64(170 + 72, 0n, true); // older epoch
  mdv.setBigUint64(170 + 72 + 8, 1_000_000n, true); // older max
  mdv.setUint16(170 + 72 + 16, 250, true); // older 250 bps
  mdv.setBigUint64(170 + 90, 999n, true); // newer epoch 999
  mdv.setBigUint64(170 + 90 + 8, 1_000_000n, true); // newer max
  mdv.setUint16(170 + 90 + 16, 5_100, true); // newer 5,100 bps -> hop2 of 2 drops to 0!
  const parsedT22 = parseOnChainMintData(t22Mint, t22Prog, t22MintData, 500n);
  assert.equal(parsedT22.transferFeeBps, 250);
  assert.equal(parsedT22.scheduledTransferFeeBps, 5_100);
  const schedGw = routedGateway({
    policy: {
      inspector: {
        async inspectMint(m) {
          return m === t22Mint ? parsedT22 : {
            mint: m, tokenProgram: SPL_TOKEN_PROGRAM_ID, isToken2022: false, decimals: 6, initialized: true,
            hasPermanentDelegate: false, isNonTransferable: false, defaultFrozen: false,
            hasTransferFee: false, transferFeeBps: 0, transferFeeMax: 0n, hasTransferHook: false, ataSpace: 165,
          };
        },
        async accountExists() { return true; },
        async getMinimumBalanceForRentExemption(space) { return BigInt(space + 128) * 2575n; },
      },
    },
  });
  const routerIxData = new Uint8Array(16).fill(1);
  const nfSched = nf(0x32);
  const rAccsSched = routerAccounts(nfSched, 8);
  const { routerIxHash: rihS, routerAccsHash: rahS } = hashRouterSpec(routerIxData, rAccsSched);
  const schedOpen = ixOpenDefiEscrow({
    programId: PID, payer: schedGw.op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: 8, liveNextSeq: 8, liveNfCount: 1,
    nf1: nfSched, imtWit1: blankWitness(0), swapInAmount: 3n, relayerFee: 5_000_000n, minOut: 1n, expirySlot: 100_000n,
    refundLeftover: true, nRouter: rAccsSched.length, srcAssetId: deriveAssetId(t22Mint, 6), srcMint: t22Mint, srcTokProg: t22Prog,
    escrowSrcAta: rAccsSched[0].pubkey, escrowDstAta: rAccsSched[1].pubkey, dstAssetId: deriveAssetId(WSOL_MINT, 9),
    routerProg: ROUTER_PROGRAM, routerIxHash: rihS, routerAccsHash: rahS, recBundle: new Uint8Array(146).fill(1), ...SALTED,
    feeDest: usdcAta(schedGw.op.publicKey), proofInline: new Uint8Array(0),
  });
  CHAIN_ACCOUNTS.set(schedOpen.keys[7].pubkey, vaultAccountData({ mint: t22Mint, tokenProgram: t22Prog, assetKind: ASSET_KIND.TOKEN_2022 }));
  const rSched = await relayVault(schedGw.handler, "heavy_open", schedOpen);
  assert.equal(rSched.status, 422);
  assert.equal((await rSched.json()).error, "DUST_SWAP_AMOUNT");

  // MEDIUM #3: 0x0D with expirySlot = curSlot + 60n (1..149 ahead) is ACCEPTED (matches defi.rs:847)
  const shortExpGw = routedGateway(); // slot = 1,000
  const rAccsShort = routerAccounts(nf(0x33), 8);
  const openShort = heavyOpen(shortExpGw.op, 0x33, { routerAccs: rAccsShort, routerIxData, relayerFee: 5_000_000n, expirySlot: 1_060n });
  const rShort = await relayVault(shortExpGw.handler, "heavy_open", openShort);
  assert.equal(rShort.status, 200, "0x0D expirySlot=curSlot+60 must be accepted without artificial 150-slot minimum");

  // MEDIUM #4: 0x0D swapInAmount below source AssetVault.minDeposit rejected with 422 SWAP_BELOW_VAULT_MINIMUM
  const minVaultGw = routedGateway();
  const rAccsMin = routerAccounts(nf(0x34), 8);
  const openBelowMin = heavyOpen(minVaultGw.op, 0x34, { routerAccs: rAccsMin, routerIxData, relayerFee: 5_000_000n, swapInAmount: 500n });
  const sourceVault = openBelowMin.keys[7].pubkey;
  CHAIN_ACCOUNTS.set(sourceVault, vaultAccountData({ minDeposit: 10_000n }));
  try {
    const rBelowMin = await relayVault(minVaultGw.handler, "heavy_open", openBelowMin);
    assert.equal(rBelowMin.status, 422);
    assert.equal((await rBelowMin.json()).error, "SWAP_BELOW_VAULT_MINIMUM");
  } finally {
    CHAIN_ACCOUNTS.set(sourceVault, vaultAccountData());
  }

  // LOW #1: 0x05 atomic swap is NOT blocked by 0x0D's EPOCH_NEAR_CAPACITY headroom
  const nearCapSeq = 889_192_448 - 10;
  const nearCap05Gw = routedGateway({
    sync: usedLedger({
      nextSeq: nearCapSeq,
      pages: {
        leafPages: Math.floor(nearCapSeq / 256) + 1,
        nextLeafPageExists: true,
        activeMemoPageExists: true,
        nextMemoPageExists: true,
        activeMemoCount: 0,
        activeCtPageExists: true,
        nextCtPageExists: true,
      },
    }),
  });
  const nf05 = nf(0x35);
  const escAccs = routerAccounts(nf05, 8);
  const atomic05 = ixExecViaEscrowMasp({
    programId: PID, payer: nearCap05Gw.op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: nearCapSeq,
    liveNextSeq: nearCapSeq, liveNfCount: 1, nf1: nf05, imtWit1: blankWitness(0), swapInAmount: 1_000n,
    relayerFee: 0n, minOut: 1n, refundLeftover: false, srcAssetId: deriveAssetId(USDC, 6), srcMint: USDC,
    srcTokProg: SPL_TOKEN_PROGRAM_ID, escrowSrcAta: escAccs[0].pubkey, escrowDstAta: escAccs[1].pubkey,
    dstAssetId: deriveAssetId(WSOL_MINT, 9), dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: ROUTER_PROGRAM, routerAccs: escAccs, routerIxData: new Uint8Array(8).fill(1),
    recBundle: new Uint8Array(146).fill(1), escrowSalt: ESCROW_SALT, memoPage1: 0, proofInline: new Uint8Array(0),
  });
  const r05Cap = await relayVault(nearCap05Gw.handler, "escrow", atomic05);
  assert.equal(r05Cap.status, 200, "atomic 0x05 swap must NOT be blocked by 0x0D ticket epoch-capacity guard");

  // MEDIUM #6 / Round 4 LOW #2 + LOW #3: fail-closed when getSlot or getAccountInfo is missing; 0x11 trailing accounts; strict card_ata
  const noSlotGw = routedGateway({ executor: { getSlot: undefined } });
  const card = usdcCard(noSlotGw.op);
  const okTap = card.tap({ fee: 0n, leafIdx: 3 });
  const rNoSlot = await relayCard(noSlotGw.handler, okTap);
  assert.equal(rNoSlot.status, 503, "operator-signed card relay without getSlot must fail closed with 503 RPC_UNAVAILABLE");
  assert.equal((await rNoSlot.json()).error, "RPC_UNAVAILABLE");

  // Missing getAccountInfo on 0x0D must also fail closed with 503 RPC_UNAVAILABLE (never 200!)
  const noAccGw = routedGateway({ executor: { getAccountInfo: undefined } });
  const openNoAcc = heavyOpen(noAccGw.op, 0x3b, { routerAccs: routerAccounts(nf(0x3b), 8), routerIxData, relayerFee: 5_000_000n });
  const rNoAcc = await relayVault(noAccGw.handler, "heavy_open", openNoAcc);
  assert.equal(rNoAcc.status, 503);
  assert.equal((await rNoAcc.json()).error, "RPC_UNAVAILABLE");

  // LOW #3: wrong card_ata in account #2 must be strictly rejected
  const liveCardGw = routedGateway();
  const liveCard = usdcCard(liveCardGw.op);
  const wrongAtaIx = ixCardPay({
    programId: PID, payer: liveCardGw.op.publicKey, cardPda: liveCard.cardPdaAddress, assetKind: ASSET_KIND.SPL_TOKEN,
    cardAta: newKey(), mint: USDC, tokenProg: SPL_TOKEN_PROGRAM_ID, recipient: liveCard.recipientAta,
    flags: 0, leafIdx: 4, amount: 1_000n, fee: 0n, expirySlot: 900_000n, proof: new Uint8Array(CARD_PROOF_LEN),
  });
  const rWrongAta = await relayCard(liveCardGw.handler, wrongAtaIx);
  assert.equal(rWrongAta.status, 400);
  assert.equal((await rWrongAta.json()).error, "INVALID_CARD_ACCOUNTS");

  // LOW #2: 0x11 CardReclaim accepts trailing extra accounts (matching card.rs minimum length check)
  const reclaimBase = ixCardReclaim({
    programId: PID, payer: liveCardGw.op.publicKey, cardPda: liveCard.cardPdaAddress, assetKind: ASSET_KIND.SPL_TOKEN,
    cardAta: liveCard.cardAta, mint: USDC, tokenProg: SPL_TOKEN_PROGRAM_ID, reclaimDest: WSOL_MINT,
    coldSig: signCardReclaim(WSOL_MINT),
  });
  const rTrailing = await liveCardGw.handler(post("/v1/relay/card", {
    instructionBase64: b64(reclaimBase.data),
    accounts: [...reclaimBase.keys, { pubkey: newKey(), isSigner: false, isWritable: false }],
  }));
  assert.equal(rTrailing.status, 200, "0x11 CardReclaim must allow trailing extra accounts");

  // Round 3 MEDIUM #3: checkpoint refresh moving 255 -> 256 MUST recompute ledgerOpens & include LeafPage #1 in openPages!
  let openedDuringRelay = [];
  let seq256Refreshed = false;
  const stale255Sync = usedLedger({
    nextSeq: 255,
    checkpointSeqs: [],
    pages: {
      leafPages: 1, nextLeafPageExists: false, activeMemoPageExists: true, nextMemoPageExists: true,
      activeMemoCount: 0, activeCtPageExists: true, nextCtPageExists: true,
    },
  });
  stale255Sync.getForestSnapshotAt = (seq, opts) => {
    if (opts?.useCheckpoint && seq === 255 && seq256Refreshed) {
      return { forestRoots: Array.from({ length: 256 }, () => new Uint32Array(8)), forestBasePos: new Uint32Array(256) };
    }
    return null;
  };
  let seq256Reads = 0;
  stale255Sync.lastReadAgeMs = () => 2_000;
  stale255Sync.syncWithTtl = async () => {
    if (++seq256Reads < 2) return stale255Sync.snapshot();
    seq256Refreshed = true;
    return {
      ...stale255Sync.snapshot(),
      nextSeq: 256,
      checkpointSeqs: [255],
      pages: {
        leafPages: 1, nextLeafPageExists: false, activeMemoPageExists: true, nextMemoPageExists: true,
        activeMemoCount: 0, activeCtPageExists: true, nextCtPageExists: true,
      },
    };
  };
  const ckpt256Gw = routedGateway({
    sync: stale255Sync,
    executor: {
      async relayVault(p) {
        openedDuringRelay = p.openPages ?? [];
        return { status: "confirmed", signatures: ["s"], finalSignature: "s", slot: 5 };
      },
    },
  });
  const ckpt256Spend = ixSpendMasp({
    programId: PID, payer: ckpt256Gw.op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, useCheckpoint: true, targetSeq: 255,
    liveNextSeq: 256, liveNfCount: 0, nf1: nf(0x36), imtWit1: blankWitness(1), cmChg: DIGEST, sb55: CHANGE_BACKUP,
    memoPage1: 0, assetKind: ASSET_KIND.NATIVE_SOL, assetId: deriveAssetId(SYSTEM_PROGRAM_ID, 9),
    proofBuf: { address: WSOL_MINT, autoClose: true }, proofInline: new Uint8Array(0),
  });
  const r256 = await relayVault(ckpt256Gw.handler, "spend", ckpt256Spend);
  assert.equal(r256.status, 200, "checkpoint refresh 255->256 must succeed with refreshed leaf page planning");
  assert.ok(openedDuringRelay.some((p) => p.kind === "leaf" && p.pageId === 1), "refreshed 255->256 spend must open LeafPage #1");

  // Round 3 MEDIUM #4: a source AssetVault that is not there is refused with 422 VAULT_NOT_FOUND pre-upload!
  const missingVaultGw = routedGateway();
  const openMissingVault = heavyOpen(missingVaultGw.op, 0x37, { routerAccs: routerAccounts(nf(0x37), 8), routerIxData, relayerFee: 5_000_000n });
  CHAIN_ACCOUNTS.delete(sourceVault);
  try {
    const rMissingVault = await relayVault(missingVaultGw.handler, "heavy_open", openMissingVault);
    assert.equal(rMissingVault.status, 422);
    assert.equal((await rMissingVault.json()).error, "VAULT_NOT_FOUND");
    assert.equal(missingVaultGw.calls.vault, 0);
  } finally {
    CHAIN_ACCOUNTS.set(sourceVault, vaultAccountData());
  }

  // Round 3 MEDIUM #5: custom executor without getSlot MUST NOT allow expired 0x04 validUntilSlot or 0x0D expirySlot!
  const expired04 = directExit(noSlotGw.op, { nfByte: 0x38, recipient: newKey(), extra: { validUntilSlot: 1n } });
  const rNoSlot04 = await relayVault(noSlotGw.handler, "exit", expired04);
  assert.equal(rNoSlot04.status, 503);
  assert.equal((await rNoSlot04.json()).error, "RPC_UNAVAILABLE");
  const expired0D = heavyOpen(noSlotGw.op, 0x39, { routerAccs: routerAccounts(nf(0x39), 8), routerIxData, relayerFee: 5_000_000n, expirySlot: 1n });
  const rNoSlot0D = await relayVault(noSlotGw.handler, "heavy_open", expired0D);
  assert.equal(rNoSlot0D.status, 503);
  assert.equal((await rNoSlot0D.json()).error, "RPC_UNAVAILABLE");

  // Round 3 & 4 MEDIUM #3: 3 atomic units at 250 bps active + 4,000 bps activating NEXT epoch (501) with 431,000 slots left MUST be ACCEPTED!
  const t22MintSolvent = newKey();
  const t22SolventData = new Uint8Array(166 + 4 + 108);
  t22SolventData[44] = 6;
  t22SolventData[45] = 1;
  t22SolventData[165] = 1;
  const sdv = new DataView(t22SolventData.buffer);
  sdv.setUint16(166, 1, true);
  sdv.setUint16(168, 108, true);
  sdv.setBigUint64(170 + 72, 0n, true);
  sdv.setBigUint64(170 + 72 + 8, 1_000_000n, true);
  sdv.setUint16(170 + 72 + 16, 250, true);
  sdv.setBigUint64(170 + 90, 501n, true); // activates next epoch (431,000 slots away!)
  sdv.setBigUint64(170 + 90 + 8, 1_000_000n, true);
  sdv.setUint16(170 + 90 + 16, 4_000, true); // hop1(250)=2, hop2(4000)=1 > 0 -> solvent!
  const parsedSolvent = parseOnChainMintData(t22MintSolvent, t22Prog, t22SolventData, 500n, 431_000n);
  const solventGw = routedGateway({
    policy: {
      mintRates: { [t22MintSolvent]: { usdPrice: 1 } },
      inspector: {
        async inspectMint(m) {
          return m === t22MintSolvent ? parsedSolvent : {
            mint: m, tokenProgram: SPL_TOKEN_PROGRAM_ID, isToken2022: false, decimals: 6, initialized: true,
            hasPermanentDelegate: false, isNonTransferable: false, defaultFrozen: false,
            hasTransferFee: false, transferFeeBps: 0, transferFeeMax: 0n, hasTransferHook: false, ataSpace: 165,
          };
        },
        async accountExists() { return true; },
        async getMinimumBalanceForRentExemption(space) { return BigInt(space + 128) * 2575n; },
        async getTokenPriceUsd() { return 1; },
      },
    },
  });
  const nfSolv = nf(0x3a);
  const rAccsSolv = routerAccounts(nfSolv, 8);
  const { routerIxHash: rihV, routerAccsHash: rahV } = hashRouterSpec(routerIxData, rAccsSolv);
  const solventOpen = ixOpenDefiEscrow({
    programId: PID, payer: solventGw.op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: 8, liveNextSeq: 8, liveNfCount: 1,
    nf1: nfSolv, imtWit1: blankWitness(0), swapInAmount: 3n, relayerFee: 5_000_000n, minOut: 1n, expirySlot: 1_060n,
    refundLeftover: true, nRouter: rAccsSolv.length, srcAssetId: deriveAssetId(t22MintSolvent, 6), srcMint: t22MintSolvent, srcTokProg: t22Prog,
    escrowSrcAta: rAccsSolv[0].pubkey, escrowDstAta: rAccsSolv[1].pubkey, dstAssetId: deriveAssetId(WSOL_MINT, 9),
    routerProg: ROUTER_PROGRAM, routerIxHash: rihV, routerAccsHash: rahV, recBundle: new Uint8Array(146).fill(1), ...SALTED,
    feeDest: deriveAssociatedTokenAddress(solventGw.op.publicKey, t22MintSolvent, t22Prog), proofInline: new Uint8Array(0),
  });
  CHAIN_ACCOUNTS.set(solventOpen.keys[7].pubkey, vaultAccountData({ mint: t22MintSolvent, tokenProgram: t22Prog, assetKind: ASSET_KIND.TOKEN_2022 }));
  try {
    const rSolv = await relayVault(solventGw.handler, "heavy_open", solventOpen);
    assert.equal(rSolv.status, 200, "solvent 3-unit ticket with 250 bps active and 4,000 bps activating 431,000 slots later must be accepted");
  } finally {
    CHAIN_ACCOUNTS.delete(solventOpen.keys[7].pubkey);
  }
});
