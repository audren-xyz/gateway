// Harness shared by the relay tests: SDK-built instructions, a mock Solana RPC that records every
// broadcast transaction, and gateways wired over the real executor or a recording stand-in.
import assert from "node:assert/strict";
import {
  createGatewayHandler,
  DEFAULT_PROGRAM_ID,
  deriveAssociatedTokenAddress,
  GatewayPolicyEngine,
  ImtClient,
  InMemoryOperationStore,
  inspectSerializedTransaction,
  MAX_IMT_WITNESS_BYTES,
  MAX_INSTRUCTION_ACCOUNT_REFERENCES,
  measureSpendRelay,
  parseOperatorSecretKey,
  parseSettlementPlan,
  ProofBufSlotAllocator,
  SOLANA_TX_SIZE_SIMD_0742,
  SOLANA_TX_V1_MAX_SIZE,
  SolanaRpcRelayExecutor,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  USDC_MINT_MAINNET,
  WSOL_MINT,
} from "../dist/index.js";
import {
  ASSET_KIND,
  CARD_PROOF_LEN,
  CARD_RECLAIM_SIG_LEN,
  defiTicketPda,
  deriveAssetId,
  deriveNativeSolAssetId,
  escrowAuthPda,
  generateEd25519Signer,
  hashRouterSpec,
  imtActiveDepth,
  ixCardPay,
  ixCardReclaim,
  ixCardSwap,
  ixExecViaEscrowMasp,
  ixFinishResumableSpend,
  ixOpenDefiEscrow,
  ixSettleDefiEscrow,
  ixSpendMasp,
  ixStartResumableSpend,
  STEALTH_XWING_MAIL_LEN,
} from "@audren-xyz/sdk";
import { b64, cardAccountData, ledgerSync, post, relayExecutorMock, rentInspector, rpcFetch, usedLedger } from "./fixtures.mjs";

export const PID = DEFAULT_PROGRAM_ID;
export const USDC = USDC_MINT_MAINNET;
export const BASE_FEE = 6_000n;
export const newKey = () => generateEd25519Signer().signer.publicKey;
export const nf = (byte) => new Uint8Array(32).fill(byte);
export const DIGEST = [1, 2, 3, 4, 5, 6, 7, 8];
export const CHANGE_BACKUP = { viewTag: new Uint8Array([1, 2, 3]), backup55: new Uint8Array(55).fill(7) };
export const COMPACT_MEMO = { viewTag: new Uint8Array([4, 5, 6]), memo55: new Uint8Array(55).fill(8) };
export const XWING_MAIL = new Uint8Array(STEALTH_XWING_MAIL_LEN).fill(9);
export const PROOF = new Uint8Array(64).fill(7);
export const usdcAta = (owner) => deriveAssociatedTokenAddress(owner, USDC, SPL_TOKEN_PROGRAM_ID);

/** A mock Solana RPC that records every broadcast transaction and lets a test hold back confirmations. */
export function mockChain({ missing = new Set(), accounts = new Map() } = {}) {
  const sent = [];
  const chain = {
    sent,
    /** Signatures the chain does not report yet. */
    pending: new Set(),
    /** Signatures the chain reports as failed. */
    failed: new Set(),
    /** Decides, per broadcast transaction, whether it starts out unreported. */
    holdBack: () => false,
  };
  chain.fetch = rpcFetch({
    getLatestBlockhash: () => ({ value: { blockhash: WSOL_MINT, lastValidBlockHeight: 1 } }),
    getSlot: () => 1_000,
    getBalance: () => ({ value: 5_000_000_000 }),
    sendTransaction: (params) => {
      const raw = Uint8Array.from(Buffer.from(params[0], "base64"));
      const tx = inspectSerializedTransaction(raw);
      sent.push({ raw, tx });
      if (chain.holdBack(tx)) chain.pending.add(tx.signature);
      return tx.signature;
    },
    getSignatureStatuses: (params) => ({
      value: params[0].map((sig) => {
        if (chain.pending.has(sig)) return null;
        if (chain.failed.has(sig)) return { slot: 77, err: { InstructionError: [0, { Custom: 7_141 }] }, confirmationStatus: "confirmed" };
        return { slot: 77, err: null, confirmationStatus: "confirmed" };
      }),
    }),
    getMultipleAccounts: (params) => ({
      value: params[0].map((address) => {
        if (missing.has(address)) return null;
        const acc = accounts.get(address) ?? { owner: SPL_TOKEN_PROGRAM_ID, lamports: 2_039_280n, data: new Uint8Array(165) };
        const slice = params[1]?.dataSlice ?? { offset: 0, length: acc.data.length };
        const data = Buffer.from(acc.data.subarray(slice.offset, slice.offset + slice.length)).toString("base64");
        return { owner: acc.owner, lamports: Number(acc.lamports), data: [data, "base64"], executable: false, rentEpoch: 0 };
      }),
    }),
  });
  return chain;
}

/** The Audren instruction of a broadcast transaction, with its account references resolved to keys. */
export function audrenIx(entry, tag) {
  const ix = entry.tx.instructions.find((i) => i.programId === PID && i.data[0] === tag);
  return ix ? { ...ix, accounts: ix.accountIndexes.map((i) => entry.tx.accountKeys[i]) } : undefined;
}

/** A gateway over the real executor and a mock chain. */
export function liveGateway({ pricingMode = "subsidized", maxTxSize = SOLANA_TX_V1_MAX_SIZE, chain = mockChain(), policy: policyOverrides = {}, sync, imt, confirmTimeoutMs = 2_000, secretByte = "71" } = {}) {
  const ledger = sync ?? usedLedger();
  const op = parseOperatorSecretKey(secretByte.repeat(32));
  const policy = new GatewayPolicyEngine({
    programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode, mintPolicy: "any", solPriceUsd: 150, marginBps: 0,
    maxTxSize, maxRequestsPerMinute: 100_000, inspector: rentInspector(), ...policyOverrides,
  });
  const witnessSource = imt ?? ledger.getImt();
  const executor = new SolanaRpcRelayExecutor({
    rpcUrl: "https://rpc.test", programId: PID, operatorSigner: op, maxTxSize, fetch: chain.fetch, confirmTimeoutMs,
    autoCreateAtas: policy.config.autoCreateAtas,
    refreshWitness: async (n1, n2) => ({
      wit1: witnessSource.buildWitness(n1), wit2: n2 ? witnessSource.buildWitness(n2) : undefined, nfCount: ledger.snapshot().nfCount,
    }),
  });
  const operations = new InMemoryOperationStore();
  const handler = createGatewayHandler({
    sync: ledger, pool: new ProofBufSlotAllocator({ programId: PID, feePayer: op.publicKey }),
    policy, verifyProof: () => true, executor, operations, logger: () => {},
  });
  return { op, policy, executor, handler, chain, operations };
}

/** A gateway over a recording executor stand-in: for checks that end at the router. */
export function routedGateway({ pricingMode = "subsidized", policy: policyOverrides = {}, executor: executorOverrides = {}, sync, secretByte = "72" } = {}) {
  const op = parseOperatorSecretKey(secretByte.repeat(32));
  const policy = new GatewayPolicyEngine({
    programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode, mintPolicy: "any", solPriceUsd: 150, marginBps: 0,
    maxRequestsPerMinute: 100_000, inspector: rentInspector(), ...policyOverrides,
  });
  const { executor, calls } = relayExecutorMock({ async findMissingAccounts() { return []; }, ...executorOverrides });
  const handler = createGatewayHandler({
    sync: sync ?? usedLedger(), pool: new ProofBufSlotAllocator({ programId: PID, feePayer: op.publicKey }),
    policy, verifyProof: () => true, executor, logger: () => {},
  });
  return { op, policy, executor, calls, handler };
}

export const relayVault = (handler, kind, ix, extra = {}) =>
  handler(post("/v1/relay/vault", {
    kind, suiteId: SUITE_1IN_UNION, proofBase64: b64(PROOF), settlementIxBase64: b64(ix.data), settlementAccounts: ix.keys, ...extra,
  }));

/** Asset fields of a spend in native SOL or USDC, as the SDK takes them. */
export const assetOf = (token) =>
  token
    ? { assetKind: ASSET_KIND.SPL_TOKEN, assetId: deriveAssetId(USDC), mint: USDC, tokenProg: SPL_TOKEN_PROGRAM_ID }
    : { assetKind: ASSET_KIND.NATIVE_SOL, assetId: deriveNativeSolAssetId() };

/** `0x0D OpenDefiEscrow` for a USDC -> WSOL swap whose router call takes `routerAccs`. */
export function heavyOpen(op, nfByte, { relayerFee = 0n, routerAccs, routerIxData, liveNextSeq = 8 } = {}) {
  const nf1 = nf(nfByte);
  const escrowAuth = escrowAuthPda(PID, 0, nf1).address;
  const { routerIxHash, routerAccsHash } = hashRouterSpec(routerIxData, routerAccs);
  return ixOpenDefiEscrow({
    programId: PID, payer: op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: liveNextSeq, liveNextSeq, liveNfCount: 0,
    nf1, imtWit1: new Uint8Array(72), cmChg: DIGEST, sb55: CHANGE_BACKUP,
    swapInAmount: 1_000_000n, relayerFee, minOut: 1n, expirySlot: 900_000n, refundLeftover: true, nRouter: routerAccs.length,
    srcAssetId: deriveAssetId(USDC), srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: usdcAta(escrowAuth), escrowDstAta: deriveAssociatedTokenAddress(escrowAuth, WSOL_MINT, SPL_TOKEN_PROGRAM_ID),
    dstAssetId: deriveAssetId(WSOL_MINT), routerProg: ROUTER_PROGRAM, routerIxHash, routerAccsHash,
    recBundle: new Uint8Array(146).fill(1), feeAta: relayerFee > 0n ? usdcAta(op.publicKey) : undefined, memoPage: 0,
    proofInline: new Uint8Array(0),
  });
}

/** `0x0E SettleDefiEscrow` of the ticket `heavyOpen` opened for the same nullifier. */
export function heavySettle(op, nfByte, { routerAccs, routerIxData, liveNextSeq = 8, memoPage2 } = {}) {
  const nf1 = nf(nfByte);
  const escrowAuth = escrowAuthPda(PID, 0, nf1).address;
  return ixSettleDefiEscrow({
    programId: PID, payer: op.publicKey, epoch: 0, nf1,
    srcAssetId: deriveAssetId(USDC), srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: usdcAta(escrowAuth), escrowDstAta: deriveAssociatedTokenAddress(escrowAuth, WSOL_MINT, SPL_TOKEN_PROGRAM_ID),
    dstAssetId: deriveAssetId(WSOL_MINT), dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID,
    liveNextSeq, refundLeftover: true, memoPage1: 0, memoPage2,
    executeRouter: { routerProg: ROUTER_PROGRAM, routerAccs, routerIxData },
  });
}

export const ROUTER_PROGRAM = newKey();

/**
 * Router accounts of a multi-hop swap: the escrow's own accounts and mints, which the settle
 * instruction already lists, followed by pool accounts that appear nowhere else.
 */
export function routerAccounts(nf1, total) {
  const escrowAuth = escrowAuthPda(PID, 0, nf1).address;
  const shared = [
    { pubkey: usdcAta(escrowAuth), isSigner: false, isWritable: true },
    { pubkey: deriveAssociatedTokenAddress(escrowAuth, WSOL_MINT, SPL_TOKEN_PROGRAM_ID), isSigner: false, isWritable: true },
    { pubkey: escrowAuth, isSigner: false, isWritable: false },
    { pubkey: SPL_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: USDC, isSigner: false, isWritable: false },
    { pubkey: WSOL_MINT, isSigner: false, isWritable: false },
  ];
  const pools = Array.from({ length: total - shared.length }, (_, i) => ({ pubkey: newKey(), isSigner: false, isWritable: i % 2 === 0 }));
  return [...shared, ...pools];
}

export const ATA_PROGRAM = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";

/** Token accounts a broadcast transaction creates: account #1 of each associated-token-program instruction. */
export const createdAtas = (entry) =>
  entry.tx.instructions.filter((i) => i.programId === ATA_PROGRAM).map((i) => entry.tx.accountKeys[i.accountIndexes[1]]);

/** A USDC spending card, its on-chain account, and SDK-built taps against it. */
export function usdcCard(op) {
  const cardPdaAddress = newKey();
  const cardAta = newKey();
  const recipientOwner = newKey();
  const recipientAta = usdcAta(recipientOwner);
  const tap = ({ fee = 0n, recipient = recipientAta } = {}) =>
    ixCardPay({
      programId: PID, payer: op.publicKey, cardPda: cardPdaAddress, assetKind: ASSET_KIND.SPL_TOKEN, cardAta, mint: USDC,
      tokenProg: SPL_TOKEN_PROGRAM_ID, recipient, feeDest: fee > 0n ? usdcAta(op.publicKey) : undefined, flags: 0, leafIdx: 3,
      amount: 2_000_000n, fee, expirySlot: 900_000n, proof: new Uint8Array(CARD_PROOF_LEN).fill(6),
    });
  return {
    cardPdaAddress, cardAta, recipientOwner, recipientAta, tap,
    account: cardAccountData({ assetKind: ASSET_KIND.SPL_TOKEN, mint: USDC }),
    recipientHint: { owner: recipientOwner, mint: USDC, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  };
}

export const relayCard = (handler, ix, extra = {}) =>
  handler(post("/v1/relay/card", { instructionBase64: b64(ix.data), accounts: ix.keys, ...extra }));
