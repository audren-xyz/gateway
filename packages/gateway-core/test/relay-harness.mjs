// Harness shared by the relay tests: SDK-built instructions, a mock Solana RPC that records every
// broadcast transaction, and gateways wired over the real executor or a recording stand-in.
import {
  base58Decode,
  createGatewayHandler,
  DEFAULT_PROGRAM_ID,
  deriveAssociatedTokenAddress,
  GatewayPolicyEngine,
  InMemoryOperationStore,
  inspectSerializedTransaction,
  parseOperatorSecretKey,
  ProofBufSlotAllocator,
  SOLANA_TX_V1_MAX_SIZE,
  SolanaRpcRelayExecutor,
  SPL_TOKEN_PROGRAM_ID,
  SUITE_1IN_UNION,
  SYSTEM_PROGRAM_ID,
  USDC_MINT_MAINNET,
  WSOL_MINT,
} from "../dist/index.js";
import {
  ASSET_KIND,
  ASSET_VAULT_SIZE,
  assetVaultPda,
  CARD_PROOF_LEN,
  DEFI_TICKET_SIZE,
  deriveAssetId,
  deriveNativeSolAssetId,
  escrowAuthPda,
  generateEd25519Signer,
  hashRouterSpec,
  ixCardPay,
  ixExecViaEscrowMasp,
  ixFinishResumableSpend,
  ixOpenDefiEscrow,
  ixSettleDefiEscrow,
  ixSpendMasp,
  ixStartResumableSpend,
  MAGIC,
  STEALTH_XWING_MAIL_LEN,
  SUITE_2IN_UNION,
  vaultAtaPda,
} from "@audren-xyz/sdk";
import { b64, cardAccountData, CHAIN_ACCOUNTS, post, relayExecutorMock, rentInspector, rpcFetch, signCardIx, usedLedger } from "./fixtures.mjs";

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

/** An open token account, by default for USDC. `extensions` are Token-2022's, as `[type, bytes]`. */
export function recipientAccountData({ mint = USDC, owner = SYSTEM_PROGRAM_ID, state = 1, tokenProgram = SPL_TOKEN_PROGRAM_ID, extensions = [] } = {}) {
  const tail = extensions.flatMap(([type, bytes]) => [type, 0, bytes.length & 0xff, bytes.length >> 8, ...bytes]);
  const data = new Uint8Array(tail.length > 0 ? 166 + tail.length : 165);
  data.set(base58Decode(mint), 0);
  data.set(base58Decode(owner), 32);
  data[108] = state;
  if (tail.length > 0) data.set([2, ...tail], 165);
  return { owner: tokenProgram, lamports: 2_039_280n, data };
}

/** A mock Solana RPC that records every broadcast transaction and lets a test hold back confirmations. */
export function mockChain({ missing = new Set(), accounts = new Map() } = {}) {
  const sent = [];
  const chain = {
    sent,
    /** Signatures the chain does not report yet. */
    pending: new Set(),
    /** Signatures the chain reports as failed, and the program's error: by default a witness that another spend made stale. */
    failed: new Set(),
    failCode: 7_141,
    /** Decides, per broadcast transaction, whether it starts out unreported. */
    holdBack: () => false,
    /** The slot the node that gives out blockhashes has reached. */
    blockhashSlot: 1_000,
    /** The slot Solana has reached. */
    slot: 1_000,
    /** The height of its last block. Not every slot has a block, so the two drift apart. */
    height: 800,
  };
  chain.fetch = rpcFetch({
    getLatestBlockhash: () => ({ context: { slot: chain.blockhashSlot }, value: { blockhash: WSOL_MINT, lastValidBlockHeight: chain.height + 150 } }),
    getSlot: () => chain.slot,
    getEpochInfo: () => ({ absoluteSlot: chain.slot, blockHeight: chain.height, epoch: 0, slotIndex: chain.slot, slotsInEpoch: 432_000 }),
    getBalance: () => ({ value: 5_000_000_000 }),
    sendTransaction: (params) => {
      const raw = Uint8Array.from(Buffer.from(params[0], "base64"));
      const tx = inspectSerializedTransaction(raw);
      sent.push({ raw, tx });
      if (chain.holdBack(tx)) chain.pending.add(tx.signature);
      return tx.signature;
    },
    getSignatureStatuses: (params) => ({
      context: { slot: chain.slot },
      value: params[0].map((sig) => {
        if (chain.pending.has(sig)) return null;
        if (chain.failed.has(sig)) return { slot: 77, err: { InstructionError: [0, { Custom: chain.failCode }] }, confirmationStatus: "confirmed" };
        return { slot: 77, err: null, confirmationStatus: "confirmed" };
      }),
    }),
    getMultipleAccounts: (params) => ({
      value: params[0].map((address) => {
        if (missing.has(address)) return null;
        const acc = accounts.get(address) ?? CHAIN_ACCOUNTS.get(address) ?? recipientAccountData();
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
export function liveGateway({ pricingMode = "subsidized", maxTxSize = SOLANA_TX_V1_MAX_SIZE, chain = mockChain(), policy: policyOverrides = {}, sync, imt, confirmTimeoutMs = 2_000, secretByte = "71", operations = new InMemoryOperationStore() } = {}) {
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
  const handler = createGatewayHandler({
    sync: ledger, pool: new ProofBufSlotAllocator({ programId: PID, feePayer: op.publicKey }),
    policy, verifyProof: () => true, executor, operations, logger: () => {},
  });
  return { op, policy, executor, handler, chain, operations };
}

/** A gateway over a recording executor stand-in: for checks that end at the router. */
export function routedGateway({ pricingMode = "subsidized", policy: policyOverrides = {}, executor: executorOverrides = {}, sync, secretByte = "72", operations = new InMemoryOperationStore() } = {}) {
  const op = parseOperatorSecretKey(secretByte.repeat(32));
  const policy = new GatewayPolicyEngine({
    programId: PID, cluster: "mainnet-beta", feePayer: op.publicKey, pricingMode, mintPolicy: "any", solPriceUsd: 150, marginBps: 0,
    maxRequestsPerMinute: 100_000, inspector: rentInspector(), ...policyOverrides,
  });
  const { executor, calls } = relayExecutorMock({ async findMissingAccounts() { return []; }, ...executorOverrides });
  const handler = createGatewayHandler({
    sync: sync ?? usedLedger(), pool: new ProofBufSlotAllocator({ programId: PID, feePayer: op.publicKey }),
    policy, verifyProof: () => true, executor, operations, logger: () => {},
  });
  return { op, policy, executor, calls, handler, operations };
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

/** `0x04 SpendMasp` paying `pubAmount` to `recipient` in SOL or USDC, with an optional relayer fee. */
export function directExit(op, { nfByte, token = false, recipient, pubAmount = 2_000_000n, fee = 0n, extra = {} }) {
  return ixSpendMasp({
    programId: PID, payer: op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, liveNextSeq: 8, liveNfCount: 0, nf1: nf(nfByte),
    imtWit1: new Uint8Array(104), pubAmount, recipient, relayerFee: fee, ...assetOf(token),
    ...(fee > 0n ? { feeDest: token ? usdcAta(op.publicKey) : op.publicKey } : {}),
    proofBuf: { address: WSOL_MINT, autoClose: true }, proofInline: new Uint8Array(0), ...extra,
  });
}

/**
 * `/v1/relay/vault` body of a two-input `0x13` / `0x14` spend: a transfer with change and a compact memo or an
 * X-Wing mail for the recipient or, with `pubAmount`, a withdrawal with change.
 */
export function resumableSpend(op, { xwing = false, ttlSlots, validUntilSlot, liveNextSeq = 8, token = false, pubAmount, recipient } = {}) {
  const common = { programId: PID, payer: op.publicKey, epoch: 0, suiteId: SUITE_2IN_UNION, sb55: CHANGE_BACKUP };
  const output = pubAmount ? { pubAmount, recipient } : { cmBob: DIGEST, ...(xwing ? { bobXwing: XWING_MAIL } : { bobCh55: COMPACT_MEMO }) };
  const [nfA, nfB] = [nf(0x71), nf(0x72)];
  const start = ixStartResumableSpend({
    ...common, ...output, pstateNonce: 1n, nf1: nfA, nf2: nfB, cmChg: DIGEST, proofBuf: WSOL_MINT, assetId: assetOf(token).assetId,
    ...(ttlSlots === undefined ? {} : { ttlSlots }),
    ...(validUntilSlot === undefined ? {} : { validUntilSlot }),
  });
  const finish = ixFinishResumableSpend({
    ...common, ...output, ...assetOf(token), proofState: start.proofStateAddress, proofBuf: WSOL_MINT, liveNextSeq, liveNfCount: 1, nf1: nfA,
    imtWit1: new Uint8Array(104), nf2: { nf: nfB, imtWit: new Uint8Array(104) }, hasChg: true, hasBob: !pubAmount, memoPage1: 0, ctPage: 0,
  });
  return {
    kind: "resumable_spend", suiteId: SUITE_2IN_UNION, proofBase64: b64(new Uint8Array(18_293).fill(5)),
    startIxBase64: b64(start.instruction.data), startAccounts: start.instruction.keys, settlementIxBase64: b64(finish.data), settlementAccounts: finish.keys,
  };
}

/** Valid 288-byte on-chain `AssetVault` (`AUDRVLT1`) fixture for test chain mocks. */
export function vaultAccountData({
  epoch = 0, minDeposit = 0n, mint, assetKind = ASSET_KIND.SPL_TOKEN, tokenProgram = SPL_TOKEN_PROGRAM_ID, attester, tvlCap = 0n, trackedTvl = 0n, guard,
} = {}) {
  const data = new Uint8Array(ASSET_VAULT_SIZE);
  data.set(new TextEncoder().encode(MAGIC.VAULT), 0);
  const dv = new DataView(data.buffer);
  dv.setUint32(8, epoch, true);
  dv.setBigUint64(128, minDeposit, true);
  if (mint) {
    deriveAssetId(mint).forEach((limb, i) => dv.setUint32(12 + 4 * i, limb, true));
    data[20] = assetKind;
    data.set(base58Decode(mint), 32);
    data.set(base58Decode(tokenProgram), 64);
    data.set(base58Decode(vaultAtaPda(PID, epoch, deriveAssetId(mint)).address), 96);
  }
  if (guard) {
    data[24] = 1;
    [guard.maxOut, guard.maxSingle, guard.windowSlots, guard.windowStart, guard.out, guard.in].forEach((v, i) => dv.setBigUint64(136 + 8 * i, v ?? 0n, true));
  }
  dv.setBigUint64(192, tvlCap, true);
  dv.setBigUint64(200, trackedTvl, true);
  if (attester) data.set(base58Decode(attester), 208);
  return { owner: PID, lamports: 3_000_000n, data };
}

/** An open token account, by default for USDC; `state` 2 is a frozen one. `extensions` are Token-2022's, as `[type, bytes]`. */
export function tokenAccountData({
  mint = USDC, owner = SYSTEM_PROGRAM_ID, state = 1, tokenProgram = SPL_TOKEN_PROGRAM_ID, extensions = [], delegate = false, closeAuthority = false,
} = {}) {
  const tail = extensions.flatMap(([type, bytes]) => [type, 0, bytes.length & 0xff, bytes.length >> 8, ...bytes]);
  const data = new Uint8Array(tail.length > 0 ? 166 + tail.length : 165);
  if (tail.length > 0) data.set([2, ...tail], 165);
  data.set(base58Decode(mint), 0);
  data.set(base58Decode(owner), 32);
  data[72] = Number(delegate);
  data[108] = state;
  data[129] = Number(closeAuthority);
  return { owner: tokenProgram, lamports: 2_039_280n, data };
}

/** Puts what a USDC -> WSOL swap of `nf1` needs on the test chain, unless it is there: the output's vault and the escrow's token accounts. */
function seedSwapAccounts(nf1) {
  const escrow = escrowAuthPda(PID, 0, nf1).address;
  for (const [address, account] of [
    [assetVaultPda(PID, 0, deriveAssetId(WSOL_MINT)).address, vaultAccountData({ mint: WSOL_MINT })],
    [usdcAta(escrow), tokenAccountData({ mint: USDC, owner: escrow })],
    [deriveAssociatedTokenAddress(escrow, WSOL_MINT, SPL_TOKEN_PROGRAM_ID), tokenAccountData({ mint: WSOL_MINT, owner: escrow })],
  ]) {
    if (!CHAIN_ACCOUNTS.has(address)) CHAIN_ACCOUNTS.set(address, account);
  }
}

/** `0x05 ExecViaEscrowMasp`: a USDC -> WSOL swap in one transaction, with change, an input refund and three memos. */
export function atomicSwap(op, nfByte, { routerAccs, minOut = 1n, swapInAmount = 1_000n, liveNextSeq = 8, memoPage = 0, extra = {} } = {}) {
  const nf1 = nf(nfByte);
  seedSwapAccounts(nf1);
  const escrow = escrowAuthPda(PID, 0, nf1).address;
  return ixExecViaEscrowMasp({
    programId: PID, payer: op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: liveNextSeq, liveNextSeq, liveNfCount: 1,
    nf1, imtWit1: new Uint8Array(72), cmChg: DIGEST, sb55: CHANGE_BACKUP, swapInAmount, relayerFee: 0n, minOut, refundLeftover: true,
    srcAssetId: deriveAssetId(USDC), srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: usdcAta(escrow), escrowDstAta: deriveAssociatedTokenAddress(escrow, WSOL_MINT, SPL_TOKEN_PROGRAM_ID),
    dstAssetId: deriveAssetId(WSOL_MINT), dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID,
    routerProg: ROUTER_PROGRAM, routerAccs: routerAccs ?? routerAccounts(nf1, 8), routerIxData: new Uint8Array(8).fill(1),
    recBundle: new Uint8Array(146).fill(1), memoPage1: memoPage, proofInline: new Uint8Array(0), ...extra,
  });
}

/** `0x0D OpenDefiEscrow` for a USDC -> WSOL swap whose router call takes `routerAccs`. */
export function heavyOpen(op, nfByte, { swapInAmount = 1_000_000n, relayerFee = 0n, routerAccs, routerIxData, liveNextSeq = 8, expirySlot = 100_000n, seedSrcVault = true, recBundle = new Uint8Array(146).fill(1) } = {}) {
  const nf1 = nf(nfByte);
  const escrowAuth = escrowAuthPda(PID, 0, nf1).address;
  const { routerIxHash, routerAccsHash } = hashRouterSpec(routerIxData, routerAccs);
  const ix = ixOpenDefiEscrow({
    programId: PID, payer: op.publicKey, epoch: 0, suiteId: SUITE_1IN_UNION, targetSeq: liveNextSeq, liveNextSeq, liveNfCount: 0,
    nf1, imtWit1: new Uint8Array(72), cmChg: DIGEST, sb55: CHANGE_BACKUP,
    swapInAmount, relayerFee, minOut: 1n, expirySlot, refundLeftover: true, nRouter: routerAccs.length,
    srcAssetId: deriveAssetId(USDC), srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: usdcAta(escrowAuth), escrowDstAta: deriveAssociatedTokenAddress(escrowAuth, WSOL_MINT, SPL_TOKEN_PROGRAM_ID),
    dstAssetId: deriveAssetId(WSOL_MINT), routerProg: ROUTER_PROGRAM, routerIxHash, routerAccsHash,
    recBundle, feeAta: relayerFee > 0n ? usdcAta(op.publicKey) : undefined, memoPage: 0,
    proofInline: new Uint8Array(0),
  });
  if (seedSrcVault && !CHAIN_ACCOUNTS.has(ix.keys[7].pubkey)) {
    CHAIN_ACCOUNTS.set(ix.keys[7].pubkey, vaultAccountData());
  }
  seedSwapAccounts(nf1);
  return ix;
}

/** The open `DefiTicket` that `ix` settles, as the program stores it. */
export function ticketFor(ix, nf1, { routerAccs, routerIxData, expirySlot = 900_000n }) {
  const data = new Uint8Array(DEFI_TICKET_SIZE);
  const view = new DataView(data.buffer);
  const { routerIxHash, routerAccsHash } = hashRouterSpec(routerIxData, routerAccs);
  data.set(new TextEncoder().encode(MAGIC.TKT), 0);
  data.set([1, routerAccs.length], 14);
  view.setBigUint64(32, expirySlot, true);
  data.set(nf1, 56);
  [[5, 88], [12, 120], [10, 402], [11, 434]].forEach(([account, at]) => data.set(base58Decode(ix.keys[account].pubkey), at));
  data.set(base58Decode(ROUTER_PROGRAM), 152);
  data.set(routerIxHash, 184);
  data.set(routerAccsHash, 216);
  return { owner: PID, lamports: 4_231_200n, data };
}

/** `0x0E SettleDefiEscrow` of the ticket `heavyOpen` opened for the same nullifier, which is put on the test chain. */
export function heavySettle(op, nfByte, { routerAccs, routerIxData, liveNextSeq = 8, memoPage2 } = {}) {
  const nf1 = nf(nfByte);
  const escrowAuth = escrowAuthPda(PID, 0, nf1).address;
  const ix = ixSettleDefiEscrow({
    programId: PID, payer: op.publicKey, epoch: 0, nf1,
    srcAssetId: deriveAssetId(USDC), srcMint: USDC, srcTokProg: SPL_TOKEN_PROGRAM_ID,
    escrowSrcAta: usdcAta(escrowAuth), escrowDstAta: deriveAssociatedTokenAddress(escrowAuth, WSOL_MINT, SPL_TOKEN_PROGRAM_ID),
    dstAssetId: deriveAssetId(WSOL_MINT), dstMint: WSOL_MINT, dstTokProg: SPL_TOKEN_PROGRAM_ID,
    liveNextSeq, refundLeftover: true, memoPage1: 0, memoPage2,
    executeRouter: { routerProg: ROUTER_PROGRAM, routerAccs, routerIxData },
  });
  CHAIN_ACCOUNTS.set(ix.keys[4].pubkey, ticketFor(ix, nf1, { routerAccs, routerIxData }));
  return ix;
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

/** A USDC spending card on the test chain, and SDK-built taps against it. */
export function usdcCard(op, state = {}) {
  const cardPdaAddress = newKey();
  const cardAta = state.cardAta ?? newKey();
  const account = cardAccountData({ assetKind: ASSET_KIND.SPL_TOKEN, mint: USDC, cardAta, ...state });
  CHAIN_ACCOUNTS.set(cardPdaAddress, account);
  const recipientOwner = newKey();
  const recipientAta = usdcAta(recipientOwner);
  const tap = ({ fee = 0n, recipient = recipientAta, leafIdx = 3 } = {}) =>
    ixCardPay({
      programId: PID, payer: op.publicKey, cardPda: cardPdaAddress, assetKind: ASSET_KIND.SPL_TOKEN, cardAta, mint: USDC,
      tokenProg: SPL_TOKEN_PROGRAM_ID, recipient, feeDest: fee > 0n ? usdcAta(op.publicKey) : undefined, flags: 0, leafIdx,
      amount: 2_000_000n, fee, expirySlot: 900_000n, proof: new Uint8Array(CARD_PROOF_LEN).fill(6),
    });
  return {
    cardPdaAddress, cardAta, recipientOwner, recipientAta, tap,
    account,
    recipientHint: { owner: recipientOwner, mint: USDC, tokenProgram: SPL_TOKEN_PROGRAM_ID },
  };
}

/** Sends a Card instruction signed by the Card's holder. */
export const relayCard = (handler, ix, extra = {}) =>
  handler(post("/v1/relay/card", { instructionBase64: b64(signCardIx(ix.data, ix.keys)), accounts: ix.keys, ...extra }));

/** Waits until `ready()` holds, and fails when it never does. */
export async function until(ready) {
  for (let turn = 0; turn < 100_000; turn++) {
    if (ready()) return;
    await new Promise((r) => setImmediate(r));
  }
  throw new Error("What this test waits for never happened");
}

let holds = 0;
/** Takes a plain hold of `lamports` on one part of a gateway's daily budget. */
export const holdLamports = (policy, lamports, part = "relay") =>
  policy.hold(`test-hold-${holds++}`, { part, txFee: lamports, maxTxs: 1, rent: 0n, repaid: 0n, ledgerOpens: [], ledgerCredit: 0n });

/** A counter store behind asynchronous calls, as a shared one is; `before` and `after` see every call. */
export const remoteStore = (backing, { before = async () => {}, after = async () => {} } = {}) =>
  Object.fromEntries(["apply", "add", "subtract", "get", "set", ...(backing.getAll ? ["getAll"] : [])].map((m) => [m, async (...args) => {
    await before(m, args);
    const result = backing[m](...args);
    await after(m, args, result);
    return result;
  }]));
