/**
 * Production Operator-Signed Solana Transaction v1 (`0x81`, `4,096 B`) & v2 (`0x82`, SIMD-0759)
 * Relay Executor, Adaptive `0x09 WriteProofChunk` / `0x0A CloseProofBuf` Pipeline, Live Depth-30
 * IMT Witness + `NullifierPage` Refresher, and atomic creation of the token accounts and ledger
 * pages a settlement needs.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import {
  PROOF_BUF_HDR,
  ASSET_KIND,
  bytesEqual,
  checkpointRingPda,
  COMPACT_MEMO_CAP,
  computeDefiCtx,
  computeSpendCtx,
  computeTicketOpenCtx,
  ctPagePda,
  DEFAULT_PROGRAM_ID,
  ASSET_VAULT_SIZE,
  DEFI_TICKET_SIZE,
  defiTicketPda,
  escrowAuthPda,
  imtShardPda,
  ixFinishResumableSpend,
  ixSpendMasp,
  ixStartResumableSpend,
  LEAF_PAGE_CAP,
  leafPagePda,
  MAGIC,
  CU_LIMITS,
  IMT_DEPTH,
  IMT_WITNESS_HDR,
  imtShardOf,
  IMT_RING,
  ixFoldNullifiers,
  maspPoolPda,
  MAX_PSTATE_TTL_SLOTS,
  memoPagePda,
  poolConfigPda,
  PROOF_STATE_SIZE,
  rootHistPda,
  DEFI_REC_LEN,
  deriveNativeSolAssetId,
  digestFromBytes,
  EXEC_EXT_FLAGS,
  EXEC_FLAGS,
  FINISH_FLAGS,
  IX_TAG,
  ixPinCheckpoint,
  ixSettleDefiEscrow,
  MASP_POOL_SIZE,
  parseAssetVault,
  parseDefiTicket,
  parseMaspPool,
  parsePoolConfig,
  POOL_CONFIG_SIZE,
  nfPagePda,
  planProofChunks,
  PROOF_ASM_CAP,
  proofBufPda,
  proofStatePda,
  sha256Slices,
  SPEND_EXT_FLAGS,
  SPEND_FLAGS,
  STEALTH_XWING_MAIL_LEN,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  TKT_FLAGS,
} from "@audren-xyz/sdk";

const CU_LIMIT_START_RESUMABLE = 1_300_000;
/** `0x13 StartResumableSpend` account slots the gateway fills with its own `ProofBuf` and `ProofState`. */
const START_PROOF_BUF_ACCOUNT_INDEX = 4;
const START_PROOF_STATE_ACCOUNT_INDEX = 5;
/** Where `0x13 StartResumableSpend` says how many slots its `ProofState` lives. */
const START_TTL_OFFSET = 13;
/** `0x14 FinishResumableSpend` account slots the gateway fills with its own `ProofState` and `ProofBuf`. */
const FINISH_PROOF_STATE_ACCOUNT_INDEX = 4;
const FINISH_PROOF_BUF_ACCOUNT_INDEX = 5;
/** `0x0E SettleDefiEscrow` names its active leaf page here, and its active memo page right after it. */
const SETTLE_LEAF_PAGE_ACCOUNT_INDEX = 16;
const CU_LIMIT_FINISH_RESUMABLE = 950_000;
import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  base58Decode,
  base58Encode,
  deriveAssociatedTokenAddress,
  findProgramAddress,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
} from "./pda.js";
import { base64ToBytes, JsonRpcClient, NODE_BEHIND_CODE, readAccountHeads, type RpcAccountHead } from "./bounded-fetch.js";
import { MAX_PROOF_CHUNK_BYTES, PROOF_BUF_GROWTH_BYTES } from "./bounds.js";
import type { GatewayCounterStore, UpstreamBudget } from "./counter-store.js";
import { TOKEN_ACCOUNT_READ_BYTES, tokenAccountRefusal } from "./instruction-auth.js";
import {
  ledgerOpensFor,
  ledgerPageAccount,
  ledgerPageRef,
  nullifierPageOpened,
  openPageInstruction,
  type LedgerAccount,
  type LedgerCursorState,
  type LedgerPageRef,
} from "./ledger-rent.js";
import { grownWitnessLen, type NullifierShard } from "./ledger-state.js";
import { deriveQuoteKey } from "./quote-token.js";
import {
  ConfirmationTimeoutError,
  extractProgramErrorCode,
  GatewayHttpError,
  isAudrenProgramErrorCode,
  isRpcOutage,
  OnChainFailureError,
  programErrorCodeOf,
  programThatFailed,
  raisedByOf,
  signatureOf,
  UpstreamError,
} from "./errors.js";
import type { BroadcastListener, EnsureAtaSpec, RelayAccountMeta, RelayExecutor, RelayResult, RelayVaultParams, SettlementRecorder } from "./router.js";
import {
  feeAccountUnusable,
  refuseExpiredProof,
  VAULT_FLOW_READ_BYTES,
  vaultFlowAccounts,
  verifyVaultFlow,
  type SettlementAccountLayout,
  type VaultAccounts,
  type VaultFlow,
} from "./settlement-accounts.js";
import { assertAudrenOnlyTransaction } from "./tx-inspect.js";

export const SOLANA_TX_V1_PREFIX = 0x81;
export const SOLANA_TX_V2_PREFIX = 0x82; // SIMD-0759 Typed Transaction Signers
export const SOLANA_TX_V1_MAX_SIZE = 4_096;
export const SOLANA_TX_SIZE_SIMD_0742 = 8_192; // Planned SIMD-0742 (merged, pending activation)
export const SOLANA_TX_SIZE_12KB = 12_288; // Hypothetical 12 kB ceiling (not an accepted SIMD)
export const SOLANA_TX_V1_MAX_ACCOUNTS = 64;
export const SOLANA_TX_MAX_ACCOUNTS_SIMD_0743 = 128;
export const ED25519_TYPED_SIG_LEN = 65;
export const ML_DSA_44_PK_LEN = 1_312;
export const ML_DSA_44_SIG_LEN = 2_420;
export const ML_DSA_44_TYPED_SIG_LEN = 1 + 1 + ML_DSA_44_PK_LEN + ML_DSA_44_SIG_LEN; // 3,734 B
const SIMD_0759_TYPED_SIGNER_SEED = new TextEncoder().encode("typed-signer");
const SIMD_0759_ML_DSA_44_DERIVE_PREFIX = new TextEncoder().encode("solana-ml-dsa-44-key-derive-v1");
const SOLANA_TX_V1_DEFAULT_LOADED_DATA = 64 * 1024 * 1024;
export const SOLANA_TX_V1_ZK_HEAP_SIZE = 262_144;
const CONFIG_MASK_PRIORITY_FEE = 0b11;
const CONFIG_MASK_COMPUTE_UNIT_LIMIT = 0b100;
const CONFIG_MASK_LOADED_DATA = 0b1000;
const CONFIG_MASK_HEAP_SIZE = 0b10000;
const VALID_CARD_RELAY_OPCODES = new Set<number>([IX_TAG.CardPay, IX_TAG.CardReclaim, IX_TAG.CardSwap]);
/** Compute units a card instruction is given unless the caller asks for more. */
const CU_LIMIT_CARD = 300_000;
/** Compute units budgeted for one associated-token-account creation inside a settlement. */
const ATA_CREATE_COMPUTE_UNITS = 40_000;
/** Compute units budgeted for opening one ledger page inside a settlement. */
const OPEN_PAGE_COMPUTE_UNITS = 30_000;
/** Solana's per-transaction compute ceiling; no relay may request more. */
export const MAX_COMPUTE_UNIT_LIMIT = 1_400_000;
/** Longest IMT non-membership witness: that of a full shard. */
export const MAX_IMT_WITNESS_BYTES = IMT_WITNESS_HDR + IMT_DEPTH * 32;
/** Where a `CompactMemoPage` keeps the number of its memos (u16). */
const MEMO_PAGE_COUNT_OFFSET = 16;
/** Pending nullifiers one transaction has the compute for to move into their trees. */
const FOLDS_PER_TX = Math.floor(MAX_COMPUTE_UNIT_LIMIT / CU_LIMITS.FOLD_NULLIFIERS);
/**
 * So many nullifiers wait in a shard before a settlement folds them first; as many more can still land there before
 * it does. A fold moves as many as its transaction holds, at least three in the deepest tree, so it costs every
 * spend a third of a transaction fee at most, which the margin in its quote covers.
 */
export const FOLD_FROM = IMT_RING / 2;
const NF_PAGE_ENTRIES = 256;

/** Stand-ins for the witnesses of `ledger`, as long as they can get before the settlement. */
function grownWitnesses({ witnesses, shards }: LiveWitness, plan: ParsedSettlementPlan): Uint8Array[] {
  const nullifiers = nullifiersOf(plan);
  return witnesses.map((witness, i) => new Uint8Array(Math.max(witness.length, grownWitnessLen(shards.get(imtShardOf(nullifiers[i]))?.claimed() ?? 0))));
}

const nullifiersOf = (plan: ParsedSettlementPlan): Uint8Array[] => (plan.nf2 ? [plan.nf1, plan.nf2] : [plan.nf1]);

/**
 * `nfCount` as the settlement may find it for sizing purposes: when the active `NullifierPage` is
 * within `appends` entries of its boundary, the count is moved to the boundary so the preview carries
 * the second page account; otherwise it is left as it is.
 */
function nfCountForSizing(nfCount: number, appends: number): number {
  const remaining = NF_PAGE_ENTRIES - (nfCount % NF_PAGE_ENTRIES);
  return remaining <= appends ? nfCount - (nfCount % NF_PAGE_ENTRIES) + (NF_PAGE_ENTRIES - 1) : nfCount;
}

export interface SpendRelayShape {
  programId: string;
  epoch: number;
  feePayer: string;
  maxTxSize: number;
  txVersion: 1 | 2;
  signerScheme: OperatorSignerScheme;
  /** 2-stage `0x13` / `0x14` relay (always the case for two inputs). */
  resumable: boolean;
  twoInputs: boolean;
  hasChange: boolean;
  hasRecipientNote: boolean;
  /** How the recipient note's memo travels: a 58-byte compact memo or a 1,166-byte X-Wing mail. */
  recipientMemo: "none" | "compact" | "xwing";
  publicAmount: boolean;
  relayerFee: boolean;
  /** SPL / Token-2022 asset (three more accounts than native SOL). */
  tokenAsset: boolean;
  /** Bytes of each IMT witness the settlement may carry. */
  witnessBytes: number;
  liveNextSeq: number;
  liveNfCount: number;
  /** Token accounts created inside the settlement transaction. */
  ataCreations: number;
  /** Ledger pages opened inside the settlement transaction. */
  openPages: readonly LedgerPageRef[];
}

function placeholderKey(label: string): string {
  return base58Encode(sha256(UTF8_ENCODER.encode(`audren-gateway/size-preview/${label}`)));
}
const UTF8_ENCODER = new TextEncoder();

/**
 * Size of the largest transaction a spend of the given shape needs, measured on the instructions
 * the SDK builds for it. The quote route uses it to refuse, before a client proves anything, a shape
 * this gateway's transaction size cannot carry. A quote does not say which optional fields the
 * relay will use, so every one the relay-time check would count is assumed present: the checkpoint
 * account, a `validUntilSlot`, a bound relayer, a second memo page when two compact memos are
 * written, and every token-account creation.
 */
export function measureSpendRelay(shape: SpendRelayShape): ReturnType<typeof measureV1TxSize> {
  const nf1 = new Uint8Array(32).fill(1);
  const nf2 = new Uint8Array(32).fill(2);
  const witness = new Uint8Array(Math.min(MAX_IMT_WITNESS_BYTES, Math.max(IMT_WITNESS_HDR, shape.witnessBytes)));
  const mint = placeholderKey("mint");
  const digest = [1, 2, 3, 4, 5, 6, 7, 8] as unknown as Parameters<typeof ixSpendMasp>[0]["cmChg"];
  const changeBackup = shape.hasChange
    ? { viewTag: new Uint8Array(3), backup55: new Uint8Array(55) }
    : undefined;
  const compactMemo =
    shape.hasRecipientNote && shape.recipientMemo === "compact"
      ? { viewTag: new Uint8Array(3), memo55: new Uint8Array(55) }
      : undefined;
  const xwingMail =
    shape.hasRecipientNote && shape.recipientMemo === "xwing" ? new Uint8Array(STEALTH_XWING_MAIL_LEN) : undefined;
  const asset = {
    assetKind: shape.tokenAsset ? ASSET_KIND.SPL_TOKEN : ASSET_KIND.NATIVE_SOL,
    // Any id: the size of the instruction does not depend on it.
    assetId: deriveNativeSolAssetId(),
    ...(shape.tokenAsset ? { mint, tokenProg: SPL_TOKEN_PROGRAM_ID } : {}),
    ...(shape.publicAmount ? { pubAmount: 1n, recipient: placeholderKey("recipient") } : {}),
    ...(shape.relayerFee ? { relayerFee: 1n, feeDest: placeholderKey("fee") } : {}),
  };
  const memoPages = { memoPage1: 0, ctPage: 0, ...(changeBackup && compactMemo ? { memoPage2: 1 } : {}) };
  const setupIxs: CompiledIx[] = shape.openPages.map((page) =>
    openPageInstruction({ programId: shape.programId, epoch: shape.epoch, payer: shape.feePayer, page }),
  );
  for (let i = 0; i < shape.ataCreations; i++) {
    setupIxs.push(
      buildCreateAtaIdempotentIx({
        payer: shape.feePayer,
        ata: placeholderKey(`ata-${i}`),
        owner: placeholderKey(`owner-${i}`),
        mint,
      }),
    );
  }
  const measure = (instructions: CompiledIx[]) =>
    measureV1TxSize({
      feePayer: shape.feePayer,
      instructions,
      priorityFeeLamports: 1n,
      heapSize: SOLANA_TX_V1_ZK_HEAP_SIZE,
      maxTxSize: shape.maxTxSize,
      txVersion: shape.txVersion,
      signerScheme: shape.signerScheme,
    });

  if (shape.resumable || shape.twoInputs) {
    const suiteId = shape.twoInputs ? SUITE_2IN_UNION : SUITE_1IN_UNION;
    const start = ixStartResumableSpend({
      programId: shape.programId,
      payer: shape.feePayer,
      epoch: shape.epoch,
      suiteId,
      pstateNonce: 1n,
      targetSeq: shape.liveNextSeq,
      useCheckpoint: true,
      nf1,
      ...(shape.twoInputs ? { nf2 } : {}),
      cmChg: shape.hasChange ? digest : undefined,
      cmBob: shape.hasRecipientNote ? digest : undefined,
      assetId: asset.assetId,
      ...(shape.publicAmount ? { pubAmount: 1n, recipient: placeholderKey("recipient") } : {}),
      ...(shape.relayerFee ? { relayerFee: 1n, feeDest: placeholderKey("fee") } : {}),
      sb55: changeBackup,
      bobCh55: compactMemo,
      bobXwing: xwingMail,
      proofBuf: placeholderKey("proof-buf"),
      boundRelayer: shape.feePayer,
      validUntilSlot: 1n,
    }).instruction;
    const finish = ixFinishResumableSpend({
      programId: shape.programId,
      payer: shape.feePayer,
      epoch: shape.epoch,
      suiteId,
      proofState: placeholderKey("proof-state"),
      proofBuf: placeholderKey("proof-buf"),
      liveNextSeq: shape.liveNextSeq,
      liveNfCount: nfCountForSizing(shape.liveNfCount, shape.twoInputs ? 2 : 1),
      nf1,
      imtWit1: witness,
      ...(shape.twoInputs ? { nf2: { nf: nf2, imtWit: witness } } : {}),
      hasChg: shape.hasChange,
      hasBob: shape.hasRecipientNote,
      ...asset,
      sb55: changeBackup,
      bobCh55: compactMemo,
      bobXwing: xwingMail,
      ...memoPages,
    });
    const startFit = measure([start]);
    const finishFit = measure([...setupIxs, finish]);
    return !startFit.fits || (finishFit.fits && startFit.wireLength > finishFit.wireLength) ? startFit : finishFit;
  }
  const spend = ixSpendMasp({
    programId: shape.programId,
    payer: shape.feePayer,
    epoch: shape.epoch,
    suiteId: SUITE_1IN_UNION,
    targetSeq: shape.liveNextSeq,
    useCheckpoint: true,
    liveNextSeq: shape.liveNextSeq,
    liveNfCount: shape.liveNfCount,
    nf1,
    imtWit1: witness,
    cmChg: shape.hasChange ? digest : undefined,
    cmBob: shape.hasRecipientNote ? digest : undefined,
    ...asset,
    sb55: changeBackup,
    bobCh55: compactMemo,
    bobXwing: xwingMail,
    ...memoPages,
    proofBuf: { address: placeholderKey("proof-buf"), autoClose: true },
    proofInline: new Uint8Array(0),
    boundRelayer: shape.feePayer,
    validUntilSlot: 1n,
  });
  return measure([...setupIxs, spend]);
}
/** Audren program errors the executor reacts to. */
const ERR_BAD_IX = 7_101;
const ERR_BAD_PDA = 7_103;
const ERR_BAD_MAGIC = 7_104;
const ERR_MEMO_FULL = 7_126;
const ERR_LEAF_PAGE = 7_134;
const ERR_EXPIRED = 7_136;
const ERR_BAD_IMT_WITNESS = 7_141;
const ERR_BAD_MEMO_PAGE = 7_142;
const ERR_CHECKPOINT_TOO_SOON = 7_146;
const ERR_ATTESTER_REQUIRED = 7_148;
const ERR_NULLIFIER_QUEUE_FULL = 7_151;
/** What the program answers when other spends changed a nullifier shard. The gateway makes the witnesses itself, so no request can bring these about. */
const SHARD_RACE_ERRORS: ReadonlySet<number> = new Set([ERR_BAD_IMT_WITNESS, ERR_NULLIFIER_QUEUE_FULL]);
/** What the program answers when other settlements moved the ledger on after this one was built. */
const LEDGER_RACE_ERRORS: ReadonlySet<number> = new Set([...SHARD_RACE_ERRORS, ERR_MEMO_FULL, ERR_LEAF_PAGE, ERR_BAD_MEMO_PAGE]);
/** What it can also answer to a page that is no longer the active one, though it says the same to a malformed instruction. */
const POSSIBLE_LEDGER_RACE_ERRORS: ReadonlySet<number> = new Set([...LEDGER_RACE_ERRORS, ERR_BAD_IX, ERR_BAD_PDA, ERR_BAD_MAGIC]);

/** Times one settlement is sent at most. Solana's preflight refuses most of the stale ones, which costs nothing. */
const SETTLE_SENDS = 8;
/** Transactions a settlement may take, each at the cost of a fee, unless the relay's budget has room for more: folds, and settlements that land and fail. */
const SETTLE_PAID_SENDS = 2;
/** No settlement is sent again after this long: the client is waiting, and the relay's locks and proof accounts are not kept for ever. */
const SETTLE_RETRY_MS = 90_000;
/** Pauses in a row for a node that does not show yet why a settlement was refused, or the log of a transaction: 0.4 s, then twice as long each time. */
const LEDGER_LAG_WAITS = 3;
const LEDGER_LAG_PAUSE_MS = 400;
/** The longest pause between two tries while Solana RPC fails; the first is as short as `LEDGER_LAG_PAUSE_MS`. */
const RPC_OUTAGE_PAUSE_MAX_MS = 5_000;
/** Most that is read to find the log of one transaction, which comes with the transaction and every call in it. */
const TRANSACTION_READ_MAX_BYTES = 1024 * 1024;
const pauseFor = (ms: number): Promise<void> => new Promise((resolve) => setTimeout(resolve, ms));
/** Slots a transaction sent now may need to land. */
const LANDING_SLOTS = 32n;
/** A `ProofState` lives at least this long (five minutes or more), whatever the client asked for: the time a relay may need to settle it. */
const MIN_PROOF_STATE_TTL_SLOTS = 1_500n;
/**
 * Slots a swap ticket must have left when its relay starts: a minute at 200 ms a slot. The first 150 are for
 * the upload and the opening, the margin every proof deadline must leave: usually five or six transactions
 * that confirm within 10 to 20 seconds. The other 150 are for the settlement that has to follow before the
 * ticket expires, as long as one transaction stays valid. A ticket that expires sooner would most likely be
 * paid for by the operator only to be refunded.
 */
const MIN_TICKET_LIFE_SLOTS = 300n;
/** Bytes a settlement grows by when a page fills up during the upload: one more page account, or one instruction that opens a page. */
const PAGE_ACCOUNT_BYTES = 33;
const OPEN_PAGE_BYTES = 18;

/**
 * A relay that was not completed because other settlements kept changing the ledger under it, or needed
 * a new ledger page nobody told the executor how to count. It is thrown only when the program refused a witness the
 * gateway made or had no room for the nullifier, when a settlement built again from the ledger came out different
 * from the one the program refused or outgrew a transaction, or when Solana accepted the settlement and the ledger moved before it landed,
 * so no request can bring it about by itself. A swap runs a program that the client chose, which can return the same
 * codes: there it takes the transaction's log to show that the Audren program raised the error, and the ledger to show
 * that it moved. It is nobody's fault: `ledgerMoved` tells the caller to put neither the note nor the client on a cooldown for it.
 */
export class LedgerContentionError extends GatewayHttpError {
  readonly ledgerMoved = true;

  constructor(
    cause?: unknown,
    message = "Other payments kept changing the ledger while this one was being settled, so it was not completed. Your notes were not spent and your funds are safe. Refresh pool state (GET /v1/info), rebuild the settlement instruction and send it again; the proof stays valid and there is no need to wait.",
  ) {
    super(409, "LEDGER_CONTENTION", message, { retryable: true });
    this.name = "LedgerContentionError";
    this.cause = cause;
  }
}

const DEADLINE_PASSED =
  "The deadline of this payment passed while other payments, or Solana RPC, held up the gateway that was settling it. Your notes were not spent and your funds are safe. Make the payment again with a later deadline; there is no need to wait.";

/** A `ProofBuf` or `ProofState` still there this long after a sweep first met it belongs to no live relay: none runs half as long. */
export const STALE_PROOF_ACCOUNT_MS = 900_000;
/** Where a `DefiTicket` keeps its expiry slot, and the nullifier of the note that paid for it. */
const TICKET_EXPIRY_OFFSET = 32;
const TICKET_NULLIFIER_OFFSET = 56;
/** Most calls, time and tickets one look for expired swaps takes; the next look goes on where it stopped. */
const TICKET_LIST_CALLS = 64;
const TICKET_LIST_MS = 40_000;
const TICKET_LIST_MAX = 5_000;
/**
 * The tickets are listed in parts by the leading bytes of their nullifier: `[]` is all of them, `[7]`
 * those that start with 7. This many bytes at most, so that a part fits one integer: its bytes as a
 * number, and how many of them count.
 */
const TICKET_PART_BYTES = 5;
const encodeTicketPart = (part: readonly number[]): number =>
  Array.from({ length: TICKET_PART_BYTES }, (_, i) => part[i] ?? 0).reduce((n, byte) => n * 256 + byte, 0) * 8 + part.length;
/** The part a number stands for; all of them for a number that stands for none. */
function decodeTicketPart(value: number): number[] {
  const length = value % 8;
  if (!Number.isSafeInteger(value) || value <= 0 || length > TICKET_PART_BYTES) return [];
  const bytes = Math.floor(value / 8);
  return Array.from({ length }, (_, i) => Math.floor(bytes / 256 ** (TICKET_PART_BYTES - 1 - i)) % 256);
}
/** The part that starts where `part` ends, or `null` after the last one. */
function ticketPartAfter(part: readonly number[]): number[] | null {
  let last = part.length - 1;
  while (last >= 0 && part[last] === 255) last -= 1;
  return last < 0 ? null : [...part.slice(0, last), part[last] + 1];
}
/** Whether a node could not give one answer to a listing, but may well give a shorter one. */
function answerTooLarge(err: unknown): boolean {
  if (!(err instanceof UpstreamError)) return false;
  if (err.kind === "http") return err.httpStatus === 413 || (err.httpStatus ?? 0) >= 500;
  return err.kind === "too_large" || err.kind === "timeout" || err.kind === "rpc";
}
/** `0x0E` mode 1 takes about 55,000 units for SPL tokens, and more when both sides are Token-2022 with a transfer fee. */
const REFUND_COMPUTE_UNITS = 400_000;
/** Times a refund is built again when the ledger moved on before it was sent. */
const REFUND_SENDS = 3;
/** How long a sweep remembers a proof account it has met. */
const PROOF_ACCOUNT_MEMORY_MS = 24 * 3_600_000;
/**
 * When a sweep first met a proof account, in ms. A relay may write it for its `ProofBuf` before a sweep
 * does, and again while it runs: its proof accounts are closed `STALE_PROOF_ACCOUNT_MS` after the last time
 * it wrote. With a time in the past they are closed that much sooner once the relay has stopped.
 */
const proofMetKey = (address: string): string => `proof-account|${address}`;
/** Where a `ProofState` keeps the nonce of its own address. */
const PROOF_STATE_NONCE_OFFSET = 4_272;

/**
 * Compute-unit limit for one transaction. The gateway decides it: `required` is what the instruction
 * kind needs, and a caller's value can only raise it (up to Solana's ceiling), never lower it, so a
 * request cannot make the operator pay for a settlement that is certain to run out of compute.
 */
export function resolveComputeUnitLimit(requested: unknown, required: number): number {
  if (requested === undefined || requested === null) return required;
  if (typeof requested !== "number" || !Number.isInteger(requested) || requested < 1 || requested > MAX_COMPUTE_UNIT_LIMIT) {
    throw new GatewayHttpError(
      400,
      "INVALID_REQUEST",
      `computeUnitLimit must be an integer between 1 and ${MAX_COMPUTE_UNIT_LIMIT}.`,
    );
  }
  return Math.max(required, requested);
}

function toB64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  let len = 0;
  for (const p of parts) len += p.length;
  const out = new Uint8Array(len);
  let off = 0;
  for (const p of parts) {
    out.set(p, off);
    off += p.length;
  }
  return out;
}

function u16le(n: number): Uint8Array {
  const b = new Uint8Array(2);
  new DataView(b.buffer).setUint16(0, n, true);
  return b;
}

function u32le(n: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, n >>> 0, true);
  return b;
}

function u64le(n: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, n, true);
  return b;
}

function readU16Le(bytes: Uint8Array, off: number): number {
  return new DataView(bytes.buffer, bytes.byteOffset + off, 2).getUint16(0, true);
}

function readU32Le(bytes: Uint8Array, off: number): number {
  return new DataView(bytes.buffer, bytes.byteOffset + off, 4).getUint32(0, true);
}

function readU64Le(bytes: Uint8Array, off: number): bigint {
  return new DataView(bytes.buffer, bytes.byteOffset + off, 8).getBigUint64(0, true);
}

export type OperatorSignerScheme = "ed25519" | "ml-dsa-44";

export interface OperatorSigner {
  readonly publicKey: string;
  readonly scheme?: OperatorSignerScheme;
  readonly typedSignatureLength?: number;
  /** Authenticates the quotes this operator issues (`deriveQuoteKey`). */
  readonly quoteKey?: Uint8Array;
  sign(message: Uint8Array): Uint8Array;
  signTyped?(message: Uint8Array): Uint8Array;
}

/**
 * Parses the operator signing key (base58, hex, or JSON byte array; 32 or 64 bytes). A malformed
 * value raises one fixed message: no part of the secret, and no parser error derived from it, is
 * ever included in an error.
 */
export function parseOperatorSecretKey(raw: string, scheme: OperatorSignerScheme = "ed25519"): OperatorSigner {
  let bytes: Uint8Array | null = null;
  try {
    const trimmed = raw.trim();
    if (trimmed.startsWith("[")) {
      const arr: unknown = JSON.parse(trimmed);
      if (Array.isArray(arr) && arr.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) {
        bytes = new Uint8Array(arr as number[]);
      }
    } else if (/^[0-9a-fA-F]{64}$/.test(trimmed) || /^[0-9a-fA-F]{128}$/.test(trimmed)) {
      bytes = new Uint8Array(trimmed.length / 2);
      for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
    } else if (/^[1-9A-HJ-NP-Za-km-z]{32,90}$/.test(trimmed)) {
      bytes = base58Decode(trimmed);
    }
  } catch {
    bytes = null;
  }
  if (!bytes || (bytes.length !== 32 && bytes.length !== 64)) {
    throw new Error("RELAYER_SECRET_KEY is malformed (expected a 32- or 64-byte key as base58, hex, or a JSON byte array).");
  }
  const seed = bytes.slice(0, 32);
  const quoteKey = deriveQuoteKey(seed);
  if (scheme === "ml-dsa-44") {
    const xi = sha256(concat(SIMD_0759_ML_DSA_44_DERIVE_PREFIX, seed));
    const { publicKey: pk, secretKey: sk } = ml_dsa44.keygen(xi);
    const pkHash = sha256(pk);
    const pda = findProgramAddress([SIMD_0759_TYPED_SIGNER_SEED, new Uint8Array([0x01]), pkHash], SYSTEM_PROGRAM_ID);
    const addrBytes = base58Decode(pda.address);
    return {
      scheme: "ml-dsa-44",
      publicKey: pda.address,
      typedSignatureLength: ML_DSA_44_TYPED_SIG_LEN,
      quoteKey,
      sign(message: Uint8Array): Uint8Array {
        return ml_dsa44.sign(message, sk, { context: addrBytes });
      },
      signTyped(message: Uint8Array): Uint8Array {
        const sig = ml_dsa44.sign(message, sk, { context: addrBytes });
        return concat(new Uint8Array([0x01, pda.bump]), pk, sig);
      },
    };
  }
  const pub = ed25519.getPublicKey(seed);
  return {
    scheme: "ed25519",
    publicKey: base58Encode(pub),
    typedSignatureLength: ED25519_TYPED_SIG_LEN,
    quoteKey,
    sign(message: Uint8Array): Uint8Array {
      return ed25519.sign(message, seed);
    },
    signTyped(message: Uint8Array): Uint8Array {
      return concat(new Uint8Array([0x00]), ed25519.sign(message, seed));
    },
  };
}

export interface CompiledIx {
  programId: string;
  keys: RelayAccountMeta[];
  data: Uint8Array;
}

export function buildCreateAtaIdempotentIx(params: {
  payer: string;
  ata: string;
  owner: string;
  mint: string;
  tokenProgram?: string;
}): CompiledIx {
  const tp = params.tokenProgram ?? SPL_TOKEN_PROGRAM_ID;
  return {
    programId: ASSOCIATED_TOKEN_PROGRAM_ID,
    keys: [
      { pubkey: params.payer, isSigner: true, isWritable: true },
      { pubkey: params.ata, isSigner: false, isWritable: true },
      { pubkey: params.owner, isSigner: false, isWritable: false },
      { pubkey: params.mint, isSigner: false, isWritable: false },
      { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
      { pubkey: tp, isSigner: false, isWritable: false },
    ],
    data: new Uint8Array([1]),
  };
}

export function measureV1TxSize(params: {
  feePayer: string;
  instructions: CompiledIx[];
  priorityFeeLamports?: bigint;
  heapSize?: number;
  maxTxSize?: number;
  maxAccountLocks?: number;
  txVersion?: 1 | 2;
  signerScheme?: OperatorSignerScheme;
}): { wireLength: number; accountCount: number; fits: boolean; maxTxSize: number; maxAccountLocks: number } {
  const maxTxSize = params.maxTxSize ?? SOLANA_TX_V1_MAX_SIZE;
  const maxAccountLocks =
    params.maxAccountLocks ??
    (maxTxSize > SOLANA_TX_V1_MAX_SIZE ? SOLANA_TX_MAX_ACCOUNTS_SIMD_0743 : SOLANA_TX_V1_MAX_ACCOUNTS);
  const signerScheme = params.signerScheme ?? "ed25519";
  const txVersion: 1 | 2 = params.txVersion ?? (signerScheme === "ml-dsa-44" ? 2 : 1);
  const sigBytes =
    txVersion === 2
      ? signerScheme === "ml-dsa-44"
        ? ML_DSA_44_TYPED_SIG_LEN
        : ED25519_TYPED_SIG_LEN
      : 64;
  const unique = new Set<string>([params.feePayer]);
  let ixBytes = 0;
  for (const ix of params.instructions) {
    unique.add(ix.programId);
    for (const k of ix.keys) unique.add(k.pubkey);
    ixBytes += 4 + ix.keys.length + ix.data.byteLength;
  }
  const hasPrio = params.priorityFeeLamports !== undefined && params.priorityFeeLamports > 0n;
  const hasHeap = params.heapSize !== undefined;
  const cfgBytes = (hasPrio ? 8 : 0) + 4 + 4 + (hasHeap ? 4 : 0);
  const wireLength = 4 + 4 + 32 + 2 + unique.size * 32 + cfgBytes + ixBytes + sigBytes;
  return {
    wireLength,
    accountCount: unique.size,
    fits: wireLength <= maxTxSize && unique.size <= maxAccountLocks,
    maxTxSize,
    maxAccountLocks,
  };
}

export interface SignedGatewayTx {
  wire: Uint8Array;
  /**
   * Transaction identifier computed from the signed bytes: base58 of the fee payer's raw signature
   * (`64 B` Ed25519, `2,420 B` ML-DSA-44 per SIMD-0759). The gateway tracks its transactions by this
   * value and never by a signature string an RPC returns.
   */
  signature: string;
}

export function compileAndSignV1Tx(params: {
  signer: OperatorSigner;
  recentBlockhash: string;
  instructions: CompiledIx[];
  computeUnitLimit: number;
  priorityFeeLamports?: bigint;
  heapSize?: number;
  maxTxSize?: number;
  maxAccountLocks?: number;
  txVersion?: 1 | 2;
}): SignedGatewayTx {
  const maxTxSize = params.maxTxSize ?? SOLANA_TX_V1_MAX_SIZE;
  const maxAccountLocks =
    params.maxAccountLocks ??
    (maxTxSize > SOLANA_TX_V1_MAX_SIZE ? SOLANA_TX_MAX_ACCOUNTS_SIMD_0743 : SOLANA_TX_V1_MAX_ACCOUNTS);
  const signerScheme = params.signer.scheme ?? "ed25519";
  const txVersion: 1 | 2 = params.txVersion ?? (signerScheme === "ml-dsa-44" ? 2 : 1);
  const prefixByte = txVersion === 2 ? SOLANA_TX_V2_PREFIX : SOLANA_TX_V1_PREFIX;
  if (txVersion === 1 && signerScheme === "ml-dsa-44") {
    throw new Error("ML-DSA-44 operator signer requires Transaction v2 (0x82, SIMD-0759)");
  }
  const feePayer = params.signer.publicKey;
  const bh = base58Decode(params.recentBlockhash);
  if (bh.length !== 32) throw new Error("Invalid recentBlockhash");

  const map = new Map<string, { pk: Uint8Array; b58: string; isSigner: boolean; isWritable: boolean }>();
  const add = (b58: string, isSigner: boolean, isWritable: boolean) => {
    const prev = map.get(b58);
    if (!prev) map.set(b58, { pk: base58Decode(b58), b58, isSigner, isWritable });
    else {
      prev.isSigner = prev.isSigner || isSigner;
      prev.isWritable = prev.isWritable || isWritable;
    }
  };
  add(feePayer, true, true);
  for (const ix of params.instructions) {
    for (const k of ix.keys) add(k.pubkey, k.isSigner, k.isWritable);
    add(ix.programId, false, false);
  }
  const cmp32 = (a: Uint8Array, b: Uint8Array) => {
    for (let i = 0; i < 32; i++) if (a[i] !== b[i]) return a[i] - b[i];
    return 0;
  };
  const metas = Array.from(map.values()).sort((a, b) => {
    const af = a.b58 === feePayer ? 0 : 1;
    const bf = b.b58 === feePayer ? 0 : 1;
    if (af !== bf) return af - bf;
    const r = (m: { isSigner: boolean; isWritable: boolean }) => (m.isSigner ? 0 : 2) + (m.isWritable ? 0 : 1);
    return r(a) - r(b) || cmp32(a.pk, b.pk);
  });
  if (metas.length > maxAccountLocks) {
    throw new Error(`V${txVersion} tx account count ${metas.length} > ${maxAccountLocks}`);
  }
  const numReqSigs = metas.filter((m) => m.isSigner).length;
  if (numReqSigs !== 1) throw new Error(`Operator-signed V${txVersion} tx must have exactly 1 signer, got ${numReqSigs}`);
  const numRoSigned = metas.filter((m) => m.isSigner && !m.isWritable).length;
  const numRoUnsigned = metas.filter((m) => !m.isSigner && !m.isWritable).length;
  const idxMap = new Map<string, number>();
  metas.forEach((m, i) => idxMap.set(m.b58, i));

  let mask = CONFIG_MASK_COMPUTE_UNIT_LIMIT | CONFIG_MASK_LOADED_DATA;
  const cfgVals: Uint8Array[] = [];
  if (params.priorityFeeLamports !== undefined && params.priorityFeeLamports > 0n) {
    mask |= CONFIG_MASK_PRIORITY_FEE;
    cfgVals.push(u64le(params.priorityFeeLamports));
  }
  if (
    !Number.isInteger(params.computeUnitLimit) ||
    params.computeUnitLimit < 1 ||
    params.computeUnitLimit > MAX_COMPUTE_UNIT_LIMIT
  ) {
    throw new RangeError(`Invalid computeUnitLimit: ${params.computeUnitLimit}`);
  }
  cfgVals.push(u32le(params.computeUnitLimit));
  cfgVals.push(u32le(SOLANA_TX_V1_DEFAULT_LOADED_DATA));
  if (params.heapSize !== undefined) {
    if (!Number.isInteger(params.heapSize) || params.heapSize < 32_768 || params.heapSize > 262_144 || params.heapSize % 1_024 !== 0) {
      throw new RangeError(`Invalid V1 heapSize: ${params.heapSize}`);
    }
    mask |= CONFIG_MASK_HEAP_SIZE;
    cfgVals.push(u32le(params.heapSize));
  }

  const headers: Uint8Array[] = [];
  const payloads: Uint8Array[] = [];
  for (const ix of params.instructions) {
    const pidIdx = idxMap.get(ix.programId)!;
    const accIdx = new Uint8Array(ix.keys.map((k) => idxMap.get(k.pubkey)!));
    headers.push(concat(new Uint8Array([pidIdx, accIdx.length]), u16le(ix.data.byteLength)));
    payloads.push(accIdx, ix.data);
  }
  const msg = concat(
    new Uint8Array([prefixByte, numReqSigs, numRoSigned, numRoUnsigned]),
    u32le(mask),
    bh,
    new Uint8Array([params.instructions.length, metas.length]),
    ...metas.map((m) => m.pk),
    ...cfgVals,
    ...headers,
    ...payloads,
  );
  const sig =
    txVersion === 2
      ? params.signer.signTyped
        ? params.signer.signTyped(msg)
        : concat(new Uint8Array([0x00]), params.signer.sign(msg))
      : params.signer.sign(msg);
  const wire = concat(msg, sig);
  if (wire.length > maxTxSize) {
    throw new Error(`Compiled V${txVersion} tx size ${wire.length} B exceeds ${maxTxSize} B`);
  }
  const rawSigLen = signerScheme === "ml-dsa-44" ? ML_DSA_44_SIG_LEN : 64;
  return { wire, signature: base58Encode(sig.subarray(sig.length - rawSigLen)) };
}

export interface ParsedProofVerifyContext {
  suiteId: 1 | 3;
  targetSeq: number;
  useCheckpoint: boolean;
  domainCtx: Uint8Array;
  nf1: Uint8Array;
  nf2?: Uint8Array;
  cmChg?: Uint8Array;
  hasChg: boolean;
  cmBob?: Uint8Array;
  hasBob: boolean;
  /** What leaves the pool. The proof commits to its asset as well: the one of the first of the plan's `vaults`. */
  pubTotal: bigint;
}

export interface ParsedSettlementPlan {
  operation: "spend" | "swap" | "heavy_swap" | "exit";
  discriminant: number;
  suiteId: number;
  is2In: boolean;
  nf1: Uint8Array;
  nf2?: Uint8Array;
  feeAmount: bigint;
  feeMint?: string;
  feeDest?: string;
  feeTokenProgram?: string;
  /** Public amount paid out to `recipient` (0 for a private transfer or a swap). */
  pubAmount: bigint;
  /** Account credited with `pubAmount`: a token account for an SPL / Token-2022 asset, any account for native SOL. */
  recipient?: { address: string; isTokenAccount: boolean };
  /** Notes the settlement appends, at most. */
  nOut: number;
  /** Compact memos among them. */
  compactMemos: number;
  /** X-Wing mails among them. */
  kemCount: number;
  /** Optional user-set on-chain proof expiry slot (`validUntilSlot`) parsed from `0x04`, `0x05`, or `0x13`. */
  validUntilSlot?: bigint;
  /** On-chain ticket expiry slot parsed from `0x0D OpenDefiEscrow`. */
  ticketExpirySlot?: bigint;
  /** On-chain `swap_in_amount` parsed from `0x0D OpenDefiEscrow` (used for Token-2022 2-hop refund & vault min checks). */
  ticketSwapInAmount?: bigint;
  /** Optional relayer fee-payer pubkey cryptographically bound inside `0x04`, `0x05`, `0x0D`, or `0x13`. */
  boundRelayer?: string;
  /** Exact public inputs extracted from the instruction + accounts for pre-upload local SmallWood+GKR verification. */
  proofVerify?: ParsedProofVerifyContext;
  /** Byte offsets inside `settlementIxBytes` for surgical live IMT witness + `proofInline` splicing. */
  offsets: {
    flagsOff: number;
    proofInlineLenOff: number;
    imtWit1LenOff: number;
    imtWit2LenOff?: number;
    imtWit1Start: number;
    imtWit1Len: number;
    imtWit2Len: number;
    proofInlineStart: number;
    proofInlineLen: number;
  };
  /** Account index of `nf_page1`. */
  nfPage1AccIdx: number;
  /** True only when `is2In` + `leaf_page2` possible + `rem === 2` (resolved cryptographically via `nfPagePda` in `spliceFreshSettlementIx`). */
  ambiguousLeaf2OrNf2?: boolean;
  hasProofBufAcc: boolean;
  autoAtas: Array<{ ata: string; owner: string; mint: string; tokenProgram: string; role: string }>;
  allowedRecipientOrTokenAccounts: Set<string>;
  /** The vaults the instruction names together with their mints (that of the public asset, or a swap's source and destination). */
  vaults: VaultAccounts[];
  /** What the settlement moves through the pool's vaults; absent when it moves nothing. */
  vaultFlow?: VaultFlow;
  /** Program-determined accounts of the settlement instruction. */
  layout: SettlementAccountLayout;
  /** Program-determined accounts of `0x13 StartResumableSpend` (resumable relays only). */
  startLayout?: SettlementAccountLayout;
}

function isSupportedTokenProgram(pk?: string): boolean {
  return pk === SPL_TOKEN_PROGRAM_ID || pk === TOKEN_2022_PROGRAM_ID;
}

const ZERO32 = new Uint8Array(32);
const UTF8 = new TextEncoder();
const U64_MAX = 0xffff_ffff_ffff_ffffn;
const MAX_ROUTER_ACCOUNTS = 64;
/** Fixed part of `0x0D OpenDefiEscrow`: the swap's terms, its recovery bundle, the escrow salt and the cancel hash. */
const OPEN_ESCROW_HDR = 174 + DEFI_REC_LEN + 64;
/**
 * Refuses a swap's recovery bundle that the program would: its ephemeral key and both note randomizers
 * must be digests in canonical form, and not zero (`DefiRecBundle::parse`). The proof commits to the
 * bundle's bytes only, so a valid proof does not show this.
 */
function assertRecoveryBundle(label: string, bundle: Uint8Array): void {
  for (const [i, field] of ["ephemeral key", "output note randomizer", "refund note randomizer"].entries()) {
    const value = bundle.subarray(32 * i, 32 * (i + 1));
    if (isAllZeroBytes(value) || digestFromBytes(value) === null) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `${label} recovery bundle: the ${field} is ${isAllZeroBytes(value) ? "all zero" : "not a canonical digest"}, which the program refuses. Nothing was sent and your funds are safe. Build the swap again with a new recovery bundle.`,
      );
    }
  }
}

function isAllZeroBytes(b: Uint8Array): boolean {
  for (let i = 0; i < b.length; i++) if (b[i] !== 0) return false;
  return true;
}
/** Index of the `0x09 WriteProofChunk` after which a `ProofBuf` for `bytes` of proof has its full size, and its rent. */
const lastProofBufGrowth = (bytes: number): number => Math.ceil((PROOF_BUF_HDR + bytes) / PROOF_BUF_GROWTH_BYTES) - 1;

function spendAccountLayout(p: {
  head: SettlementAccountLayout["fixed"];
  vaultIdx: number;
  vaultIsSpl: boolean;
  pubTotal: bigint;
  recipientIdx: number;
  feeDestIdx: number;
  pagesStart: number;
  pagesEnd: number;
  hasChg: boolean;
  hasBob: boolean;
  memoPages: number;
  compactMemos: number;
  ctPages: number;
  nfPagesMax: number;
  invalidReason?: string;
}): SettlementAccountLayout {
  const caller: SettlementAccountLayout["caller"] = [];
  let invalidReason = p.invalidReason;
  if (p.pubTotal > 0n) {
    if (p.vaultIdx < 0) {
      invalidReason ??= "a public amount or relayer fee requires the asset vault accounts";
    } else {
      caller.push({ index: p.vaultIdx, role: "asset vault", writable: true });
      caller.push({ index: p.vaultIdx + 1, role: "vault authority", writable: !p.vaultIsSpl });
      if (p.vaultIsSpl) caller.push({ index: p.vaultIdx + 2, role: "vault token account", writable: true });
      if (p.recipientIdx >= 0) caller.push({ index: p.recipientIdx, role: "recipient", writable: true });
      if (p.feeDestIdx >= 0) caller.push({ index: p.feeDestIdx, role: "fee destination", writable: true });
    }
  }
  return {
    fixed: p.head,
    caller,
    pagesStart: p.pagesStart,
    pagesEnd: p.pagesEnd,
    leafPagesMax: p.hasChg || p.hasBob ? (p.hasChg && p.hasBob ? 2 : 1) : 0,
    notes: (p.hasChg ? 1 : 0) + (p.hasBob ? 1 : 0),
    memoPages: p.memoPages,
    compactMemos: p.compactMemos,
    ctPages: p.ctPages,
    nfPagesMin: 1,
    nfPagesMax: p.nfPagesMax,
    ...(invalidReason ? { invalidReason } : {}),
  };
}

/** The vault a spend pays its public amount and its relayer fee from. */
function spendVault(vaultIdx: number, vaultIsSpl: boolean, mint = SYSTEM_PROGRAM_ID, tokenProgram = SYSTEM_PROGRAM_ID): VaultAccounts[] {
  if (vaultIdx < 0) return [];
  return [{ mint, tokenProgram, vault: vaultIdx, authority: vaultIdx + 1, ...(vaultIsSpl ? { token: vaultIdx + 2 } : {}) }];
}

/**
 * Decodes a settlement instruction (`0x04 SpendMasp`, `0x05 ExecViaEscrowMasp`, `0x0D OpenDefiEscrow`
 * or `0x13`/`0x14` ResumableSpend) before its first proof chunk is uploaded: fee amount, mint and
 * destination, IMT witness and proof byte offsets, the `nf_page1` position, and the token accounts
 * it may need created.
 */
export function parseSettlementPlan(params: {
  kind: "spend" | "resumable_spend" | "transact" | "escrow" | "heavy_open" | "exit";
  settlementIxBytes: Uint8Array;
  settlementAccounts?: RelayAccountMeta[];
  startIxBytes?: Uint8Array;
  startAccounts?: RelayAccountMeta[];
  feeOwner?: string;
  programId?: string;
  epoch?: number;
}): ParsedSettlementPlan {
  const pid = params.programId ?? DEFAULT_PROGRAM_ID;
  const epoch = params.epoch ?? 0;
  const accs = params.settlementAccounts ?? [];
  const d = params.settlementIxBytes;
  const autoAtas: ParsedSettlementPlan["autoAtas"] = [];
  const allowedTargets = new Set<string>();

  if (params.kind === "resumable_spend") {
    const s = params.startIxBytes;
    const sAccs = params.startAccounts ?? [];
    if (
      !s ||
      s.length < 53 ||
      s[0] !== IX_TAG.StartResumableSpend ||
      sAccs.length < 7 ||
      d.length < 6 ||
      d[0] !== IX_TAG.FinishResumableSpend ||
      accs.length < 9
    ) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        "resumable_spend requires valid 0x13 StartResumableSpend (startIxBase64/startAccounts) and 0x14 FinishResumableSpend (settlementIxBase64/settlementAccounts).",
      );
    }
    const suiteId = s[1];
    if (suiteId !== SUITE_1IN_UNION && suiteId !== SUITE_2IN_UNION) {
      throw new GatewayHttpError(400, "INVALID_SUITE", `Unsupported suiteId ${suiteId} (expected 1 or 3).`);
    }
    const is2In = suiteId === SUITE_2IN_UNION;
    const flags = s[2];
    if ((flags & (SPEND_FLAGS.PROOF_IN_ACC | SPEND_FLAGS.AUTO_CLOSE_PROOF)) !== 0) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `0x13 StartResumableSpend forbids PROOF_IN_ACC/AUTO_CLOSE_PROOF flags (got 0x${flags.toString(16)}).`,
      );
    }
    const extFlags = s[3];
    if ((extFlags & ~0x37) !== 0) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `Unsupported 0x13 StartResumableSpend extension flags 0x${extFlags.toString(16)}.`,
      );
    }
    const hasChg = (flags & SPEND_FLAGS.HAS_CHG) !== 0;
    const hasBob = (flags & SPEND_FLAGS.HAS_BOB) !== 0;
    const hasSb55 = (flags & SPEND_FLAGS.HAS_SB55) !== 0;
    const hasBobCh55 = (flags & SPEND_FLAGS.HAS_BOB_CH55) !== 0;
    const hasBobXwing = (flags & SPEND_FLAGS.HAS_BOB_XWING) !== 0;
    const hasBoundRelayer = (flags & SPEND_FLAGS.BOUND_RELAYER) !== 0;
    const hasPubAmount = (extFlags & SPEND_EXT_FLAGS.HAS_PUB_AMOUNT) !== 0;
    const hasRelayerFee = (extFlags & SPEND_EXT_FLAGS.HAS_RELAYER_FEE) !== 0;
    const hasTargetSeq = (extFlags & SPEND_EXT_FLAGS.HAS_TARGET_SEQ) !== 0;
    const useCheckpoint = (extFlags & SPEND_EXT_FLAGS.USE_CHECKPOINT) !== 0;
    const hasValidUntil = (extFlags & SPEND_EXT_FLAGS.HAS_VALID_UNTIL) !== 0;
    if (
      (hasBobCh55 && hasBobXwing) ||
      (hasSb55 && !hasChg) ||
      ((hasBobCh55 || hasBobXwing) && !hasBob) ||
      (useCheckpoint && !hasTargetSeq)
    ) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Invalid 0x13 StartResumableSpend flag combination.");
    }
    const ttlSlots = readU64Le(s, 13);
    if (ttlSlots === 0n || ttlSlots > MAX_PSTATE_TTL_SLOTS) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `0x13 StartResumableSpend ttlSlots (${ttlSlots}) must be in 1..=${MAX_PSTATE_TTL_SLOTS}.`,
      );
    }

    const nf1 = s.slice(21, 53);
    if (isAllZeroBytes(nf1)) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x13 StartResumableSpend nf1 must not be all-zero.");
    }
    let pos = 53;
    let targetSeq = 0xffff_ffff;
    if (hasTargetSeq) {
      if (s.length < pos + 4) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 targetSeq.");
      targetSeq = readU32Le(s, pos);
      pos += 4;
    }
    let validUntilSlot: bigint | undefined;
    if (hasValidUntil) {
      if (s.length < pos + 8) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 validUntilSlot.");
      validUntilSlot = readU64Le(s, pos);
      pos += 8;
    }
    let pubAmount = 0n;
    if (hasPubAmount) {
      if (s.length < pos + 8) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 pubAmount.");
      pubAmount = readU64Le(s, pos);
      if (pubAmount === 0n) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x13 pubAmount flag set with zero amount.");
      pos += 8;
    }
    let relayerFee = 0n;
    if (hasRelayerFee) {
      if (s.length < pos + 8) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 relayerFee.");
      relayerFee = readU64Le(s, pos);
      if (relayerFee === 0n) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x13 relayerFee flag set with zero fee.");
      pos += 8;
    }
    if (pubAmount + relayerFee > U64_MAX) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x13 pubAmount + relayerFee overflows u64.");
    }
    if (is2In && s.length < pos + 32) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 nf2.");
    }
    const nf2 = is2In ? s.slice(pos, pos + 32) : undefined;
    if (is2In) {
      if (isAllZeroBytes(nf2!) || bytesEqual(nf1, nf2!)) {
        throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x13 nf2 must be non-zero and distinct from nf1.");
      }
      pos += 32;
    }
    const cmChg = hasChg && s.length >= pos + 32 ? s.slice(pos, pos + 32) : undefined;
    if (hasChg) {
      if (s.length < pos + 32) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 cmChg.");
      if (isAllZeroBytes(cmChg!)) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x13 cmChg must not be all-zero.");
      pos += 32;
    }
    const cmBob = hasBob && s.length >= pos + 32 ? s.slice(pos, pos + 32) : undefined;
    if (hasBob) {
      if (s.length < pos + 32) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 cmBob.");
      if (isAllZeroBytes(cmBob!)) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x13 cmBob must not be all-zero.");
      pos += 32;
    }
    const recipBytes = pubAmount > 0n ? (s.length >= pos + 32 ? s.slice(pos, pos + 32) : null) : ZERO32;
    if (pubAmount > 0n) {
      if (!recipBytes) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 recipient.");
      if (isAllZeroBytes(recipBytes)) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x13 recipient must not be all-zero.");
      pos += 32;
    }
    const feeDestBytes = relayerFee > 0n ? (s.length >= pos + 32 ? s.slice(pos, pos + 32) : null) : ZERO32;
    if (relayerFee > 0n) {
      if (!feeDestBytes) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 feeDest.");
      if (isAllZeroBytes(feeDestBytes)) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x13 feeDest must not be all-zero.");
      pos += 32;
    }
    const sbHash = hasSb55 ? (s.length >= pos + 32 ? s.slice(pos, pos + 32) : null) : ZERO32;
    if (hasSb55) {
      if (!sbHash) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 sbHash.");
      pos += 32;
    }
    const bobMailHash = hasBobCh55 || hasBobXwing ? (s.length >= pos + 32 ? s.slice(pos, pos + 32) : null) : ZERO32;
    if (hasBobCh55 || hasBobXwing) {
      if (!bobMailHash) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 bobMailHash.");
      pos += 32;
    }
    const boundRelayerBytes = hasBoundRelayer ? (s.length >= pos + 32 ? s.slice(pos, pos + 32) : null) : ZERO32;
    let boundRelayer: string | undefined;
    if (hasBoundRelayer) {
      if (!boundRelayerBytes) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 boundRelayer.");
      if (isAllZeroBytes(boundRelayerBytes)) {
        throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x13 boundRelayer must not be all-zero.");
      }
      boundRelayer = base58Encode(boundRelayerBytes);
      pos += 32;
    }
    // The program rejects an instruction with bytes after its last field, so the gateway does too.
    if (pos !== s.length) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `Invalid 0x13 StartResumableSpend length (its fields end at ${pos} B, got ${s.length} B).`,
      );
    }

    const finFlags = d[1];
    if ((finFlags & ~0x03) !== 0) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `Unsupported 0x14 FinishResumableSpend flags 0x${finFlags.toString(16)}.`,
      );
    }
    const hasMemoPage2 = (finFlags & FINISH_FLAGS.HAS_MEMO_PAGE2) !== 0;
    const imtWit1Len = readU16Le(d, 2);
    const imtWit2Len = readU16Le(d, 4);
    if (is2In !== imtWit2Len > 0) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x14 carries a second witness exactly when the spend has two inputs.");
    }
    if (hasMemoPage2 && !(hasSb55 && hasBobCh55)) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x14 names a second memo page without two compact memos to write.");
    }
    const finishLength =
      6 + imtWit1Len + imtWit2Len + (hasSb55 ? 58 : 0) + (hasBobCh55 ? 58 : 0) + (hasBobXwing ? STEALTH_XWING_MAIL_LEN : 0);
    if (d.length !== finishLength) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `Invalid 0x14 FinishResumableSpend length (its fields take ${finishLength} B, got ${d.length} B).`,
      );
    }
    // Verify 0x14 memo/mail payloads match the SHA-256 hashes committed in 0x13 before uploading a single chunk!
    let finPos = 6 + imtWit1Len + imtWit2Len;
    if (hasSb55) {
      const vt = d.subarray(finPos, finPos + 3);
      const sb = d.subarray(finPos + 3, finPos + 58);
      finPos += 58;
      if (!bytesEqual(sha256Slices(vt, sb), sbHash!)) {
        throw new GatewayHttpError(
          400,
          "INVALID_SETTLEMENT_IX",
          "0x14 FinishResumableSpend sb55 memo hash does not match 0x13 StartResumableSpend sbHash.",
        );
      }
    }
    if (hasBobCh55) {
      const vt = d.subarray(finPos, finPos + 3);
      const ch = d.subarray(finPos + 3, finPos + 58);
      finPos += 58;
      if (!bytesEqual(sha256Slices(UTF8.encode("CH|"), vt, ch), bobMailHash!)) {
        throw new GatewayHttpError(
          400,
          "INVALID_SETTLEMENT_IX",
          "0x14 FinishResumableSpend compact channel memo hash does not match 0x13 StartResumableSpend bobMailHash.",
        );
      }
    }
    if (hasBobXwing) {
      const mail = d.subarray(finPos, finPos + STEALTH_XWING_MAIL_LEN);
      finPos += STEALTH_XWING_MAIL_LEN;
      if (!bytesEqual(sha256Slices(UTF8.encode("XW|"), mail), bobMailHash!)) {
        throw new GatewayHttpError(
          400,
          "INVALID_SETTLEMENT_IX",
          "0x14 FinishResumableSpend X-Wing mail hash does not match 0x13 StartResumableSpend bobMailHash.",
        );
      }
    }

    // 0x14 FinishResumableSpend account list:
    // [0..7]: payer, pool, root_hist, pool_cfg, proof_state, proof_buf, imt_shard1, system
    // [8?]: imt_shard2 (if nf2 falls in another shard than nf1)
    let cur = 8;
    const sameShard = is2In && nf2 ? imtShardOf(nf2) === imtShardOf(nf1) : false;
    if (is2In && !sameShard) cur += 1;
    let feeMint: string | undefined;
    let feeDest: string | undefined;
    let feeTokenProgram: string | undefined;
    let vaultIdx = -1;
    let vaultIsSpl = false;
    let recipientIdx = -1;
    let feeDestIdx = -1;
    if (pubAmount + relayerFee > 0n && accs.length > cur + 1) {
      const maybeTokProg = accs[cur + 4]?.pubkey;
      const isSpl = isSupportedTokenProgram(maybeTokProg);
      vaultIdx = cur;
      vaultIsSpl = isSpl;
      cur += 2; // asset_vault, vault_auth
      if (isSpl) {
        feeMint = accs[cur + 1].pubkey;
        feeTokenProgram = accs[cur + 2].pubkey;
        cur += 3;
      } else {
        feeMint = SYSTEM_PROGRAM_ID;
        feeTokenProgram = SYSTEM_PROGRAM_ID;
      }
      if (pubAmount > 0n) {
        recipientIdx = cur;
        if (!accs[cur] || !bytesEqual(base58Decode(accs[cur].pubkey), recipBytes!)) {
          throw new GatewayHttpError(
            400,
            "INVALID_SETTLEMENT_IX",
            "0x14 FinishResumableSpend recipient account does not match 0x13 StartResumableSpend recipient.",
          );
        }
        if (isSpl) allowedTargets.add(accs[cur].pubkey);
        cur += 1;
      }
      if (relayerFee > 0n) {
        feeDestIdx = cur;
        feeDest = accs[cur]?.pubkey;
        if (!feeDest || !bytesEqual(base58Decode(feeDest), feeDestBytes!)) {
          throw new GatewayHttpError(
            400,
            "INVALID_SETTLEMENT_IX",
            "0x14 FinishResumableSpend feeDest account does not match 0x13 StartResumableSpend feeDest.",
          );
        }
        if (isSpl) {
          allowedTargets.add(feeDest);
          if (params.feeOwner && feeMint && feeTokenProgram) {
            const derived = deriveAssociatedTokenAddress(params.feeOwner, feeMint, feeTokenProgram);
            if (derived === feeDest) {
              autoAtas.push({ ata: feeDest, owner: params.feeOwner, mint: feeMint, tokenProgram: feeTokenProgram, role: "fee_ata" });
            }
          }
        }
        cur += 1;
      }
    }
    const tailEnd = accs.length;
    let pageSlots = 0;
    if (hasChg || hasBob) pageSlots += 1;
    if (hasSb55 || hasBobCh55) pageSlots += 1 + (hasMemoPage2 ? 1 : 0);
    if (hasBobXwing) pageSlots += 1;
    const minNfIdx = cur + pageSlots;
    const remForNf = Math.max(1, tailEnd - minNfIdx);
    const leaf2Possible = hasChg && hasBob;
    const ambiguousLeaf2OrNf2 = is2In && leaf2Possible && remForNf === 2;
    const hasNfPage2Acc = is2In && (remForNf >= 3 || (remForNf === 2 && !leaf2Possible));
    const nfPage1AccIdx = Math.max(cur, tailEnd - (hasNfPage2Acc ? 2 : 1));
    const isExit = !hasChg && !hasBob && pubAmount > 0n;
    const pubTotal = pubAmount + relayerFee;
    const semanticFlags = flags & ~(SPEND_FLAGS.PROOF_IN_ACC | SPEND_FLAGS.AUTO_CLOSE_PROOF);
    const vaultBytes = pubTotal > 0n && sAccs[7] ? base58Decode(sAccs[7].pubkey) : ZERO32;
    const domainCtxParts: Uint8Array[] = [
      UTF8.encode("AUDR-SPEND-CTX|"),
      base58Decode(pid),
      u32le(epoch),
      new Uint8Array([suiteId & 0xff, semanticFlags & 0xff]),
      u32le(targetSeq),
      u64le(pubAmount),
      u64le(relayerFee),
      recipBytes!,
      feeDestBytes!,
      vaultBytes,
      sbHash!,
      bobMailHash!,
      boundRelayerBytes!,
    ];
    if (validUntilSlot !== undefined) {
      domainCtxParts.push(UTF8.encode("VUS|"), u64le(validUntilSlot));
    }
    const proofVerify: ParsedProofVerifyContext = {
      suiteId: suiteId as 1 | 3,
      targetSeq,
      useCheckpoint,
      domainCtx: sha256Slices(...domainCtxParts),
      nf1,
      nf2,
      cmChg,
      hasChg,
      cmBob,
      hasBob,
      pubTotal,
    };
    const poolWritten = hasChg || hasBob;
    const cfgWritten = hasSb55 || hasBobCh55 || hasBobXwing;
    const finishHead: SettlementAccountLayout["fixed"] = [
      { index: 1, role: "MaspPool", pubkey: maspPoolPda(pid, epoch).address, writable: true },
      { index: 2, role: "RootHistory", pubkey: rootHistPda(pid, epoch).address, writable: poolWritten },
      { index: 3, role: "PoolConfig", pubkey: poolConfigPda(pid, epoch).address, writable: cfgWritten },
      { index: 6, role: "ImtShard", pubkey: imtShardPda(pid, epoch, imtShardOf(nf1)).address, writable: true },
      { index: 7, role: "System Program", pubkey: SYSTEM_PROGRAM_ID, writable: false },
    ];
    if (is2In && nf2 && !sameShard) {
      finishHead.push({ index: 8, role: "second ImtShard", pubkey: imtShardPda(pid, epoch, imtShardOf(nf2)).address, writable: true });
    }
    const memoPagesExpected = hasSb55 || hasBobCh55 ? 1 + (hasMemoPage2 ? 1 : 0) : 0;
    const layout = spendAccountLayout({
      head: finishHead,
      vaultIdx,
      vaultIsSpl,
      pubTotal,
      recipientIdx,
      feeDestIdx,
      pagesStart: cur,
      pagesEnd: accs.length,
      hasChg,
      hasBob,
      memoPages: memoPagesExpected,
      compactMemos: (hasSb55 ? 1 : 0) + (hasBobCh55 ? 1 : 0),
      ctPages: hasBobXwing ? 1 : 0,
      nfPagesMax: is2In ? 2 : 1,
      invalidReason: hasMemoPage2 && memoPagesExpected === 0 ? "a second memo page was flagged without any memo" : undefined,
    });
    const startFixed: SettlementAccountLayout["fixed"] = [
      { index: 1, role: "MaspPool", pubkey: maspPoolPda(pid, epoch).address, writable: false },
      {
        index: 2,
        role: useCheckpoint ? "CheckpointRing" : "RootHistory",
        pubkey: useCheckpoint ? checkpointRingPda(pid, epoch).address : rootHistPda(pid, epoch).address,
        writable: false,
      },
      { index: 3, role: "PoolConfig", pubkey: poolConfigPda(pid, epoch).address, writable: false },
      { index: 6, role: "System Program", pubkey: SYSTEM_PROGRAM_ID, writable: false },
    ];
    if (vaultIdx >= 0) startFixed.push({ index: 7, role: "asset vault", pubkey: accs[vaultIdx].pubkey, writable: false });
    const startLen = 7 + (pubTotal > 0n ? 1 : 0);
    const startLayout: SettlementAccountLayout = {
      fixed: startFixed,
      caller: [],
      pagesStart: startLen,
      pagesEnd: startLen,
      leafPagesMax: 0,
      memoPages: 0,
      ctPages: 0,
      nfPagesMin: 0,
      nfPagesMax: 0,
    };
    return {
      vaults: spendVault(vaultIdx, vaultIsSpl, feeMint, feeTokenProgram),
      layout,
      startLayout,
      ...(vaultIdx >= 0
        ? { vaultFlow: { outflow: pubTotal, srcVault: accs[vaultIdx].pubkey, ...(vaultIsSpl ? { srcVaultToken: accs[vaultIdx + 2].pubkey } : {}) } }
        : {}),
      operation: isExit ? "exit" : "spend",
      discriminant: IX_TAG.FinishResumableSpend,
      suiteId,
      is2In,
      nf1,
      nf2,
      pubAmount,
      recipient: recipientIdx >= 0 && accs[recipientIdx] ? { address: accs[recipientIdx].pubkey, isTokenAccount: vaultIsSpl } : undefined,
      feeAmount: relayerFee,
      feeMint: relayerFee > 0n ? feeMint : undefined,
      feeDest: relayerFee > 0n ? feeDest : undefined,
      feeTokenProgram: relayerFee > 0n ? feeTokenProgram : undefined,
      nOut: (hasChg ? 1 : 0) + (hasBob ? 1 : 0),
      compactMemos: (hasSb55 ? 1 : 0) + (hasBobCh55 ? 1 : 0),
      kemCount: hasBobXwing ? 1 : 0,
      ...(validUntilSlot !== undefined ? { validUntilSlot } : {}),
      ...(boundRelayer !== undefined ? { boundRelayer } : {}),
      proofVerify,
      offsets: {
        flagsOff: 1,
        proofInlineLenOff: 0,
        imtWit1LenOff: 2,
        imtWit2LenOff: 4,
        imtWit1Start: 6,
        imtWit1Len,
        imtWit2Len,
        proofInlineStart: d.length,
        proofInlineLen: 0,
      },
      nfPage1AccIdx,
      ambiguousLeaf2OrNf2,
      hasProofBufAcc: false,
      autoAtas,
      allowedRecipientOrTokenAccounts: allowedTargets,
    };
  }

  if ((params.kind === "spend" || params.kind === "transact" || params.kind === "exit") && d.length >= 40 && d[0] === IX_TAG.SpendMasp) {
    const suiteId = d[1];
    if (suiteId !== SUITE_1IN_UNION) {
      throw new GatewayHttpError(
        400,
        "INVALID_SUITE",
        `Unsupported suiteId ${suiteId} for 0x04 SpendMasp (expected 1 = SUITE_1IN_UNION; use kind="resumable_spend" for SUITE_2IN_UNION).`,
      );
    }
    const is2In = false;
    const flags = d[2];
    const extFlags = d[3];
    if ((extFlags & ~0x3f) !== 0) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `Unsupported 0x04 SpendMasp extension flags 0x${extFlags.toString(16)}.`,
      );
    }
    const proofInAcc = (flags & SPEND_FLAGS.PROOF_IN_ACC) !== 0;
    const hasChg = (flags & SPEND_FLAGS.HAS_CHG) !== 0;
    const hasBob = (flags & SPEND_FLAGS.HAS_BOB) !== 0;
    const hasSb55 = (flags & SPEND_FLAGS.HAS_SB55) !== 0;
    const hasBobCh55 = (flags & SPEND_FLAGS.HAS_BOB_CH55) !== 0;
    const hasBobXwing = (flags & SPEND_FLAGS.HAS_BOB_XWING) !== 0;
    const hasBoundRelayer = (flags & SPEND_FLAGS.BOUND_RELAYER) !== 0;
    const hasPubAmount = (extFlags & SPEND_EXT_FLAGS.HAS_PUB_AMOUNT) !== 0;
    const hasRelayerFee = (extFlags & SPEND_EXT_FLAGS.HAS_RELAYER_FEE) !== 0;
    const hasTargetSeq = (extFlags & SPEND_EXT_FLAGS.HAS_TARGET_SEQ) !== 0;
    const useCheckpoint = (extFlags & SPEND_EXT_FLAGS.USE_CHECKPOINT) !== 0;
    const hasValidUntil = (extFlags & SPEND_EXT_FLAGS.HAS_VALID_UNTIL) !== 0;
    const hasMemoPage2 = (extFlags & SPEND_EXT_FLAGS.HAS_MEMO_PAGE2) !== 0;
    if (
      (hasBobCh55 && hasBobXwing) ||
      (hasSb55 && !hasChg) ||
      ((hasBobCh55 || hasBobXwing) && !hasBob) ||
      (hasMemoPage2 && !(hasSb55 && hasBobCh55)) ||
      (useCheckpoint && !hasTargetSeq)
    ) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Invalid 0x04 SpendMasp flag combination.");
    }

    const proofInlineLen = readU16Le(d, 4);
    const nf1 = d.slice(6, 38);
    if (isAllZeroBytes(nf1)) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x04 SpendMasp nf1 must not be all-zero.");
    }
    const imtWit1Len = readU16Le(d, 38);
    let pos = 40;
    let targetSeq = 0xffff_ffff;
    if (hasTargetSeq) {
      if (d.length < pos + 4) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x04 targetSeq.");
      targetSeq = readU32Le(d, pos);
      pos += 4;
    }
    let validUntilSlot: bigint | undefined;
    if (hasValidUntil) {
      if (d.length < pos + 8) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x04 validUntilSlot.");
      validUntilSlot = readU64Le(d, pos);
      pos += 8;
    }
    let pubAmount = 0n;
    if (hasPubAmount) {
      if (d.length < pos + 8) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x04 pubAmount.");
      pubAmount = readU64Le(d, pos);
      if (pubAmount === 0n) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x04 pubAmount flag set with zero amount.");
      pos += 8;
    }
    let relayerFee = 0n;
    if (hasRelayerFee) {
      if (d.length < pos + 8) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x04 relayerFee.");
      relayerFee = readU64Le(d, pos);
      if (relayerFee === 0n) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x04 relayerFee flag set with zero fee.");
      pos += 8;
    }
    if (pubAmount + relayerFee > U64_MAX) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x04 pubAmount + relayerFee overflows u64.");
    }
    const cmChg = hasChg && d.length >= pos + 32 ? d.slice(pos, pos + 32) : undefined;
    if (hasChg) {
      if (!cmChg) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x04 cmChg.");
      if (isAllZeroBytes(cmChg)) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x04 cmChg must not be all-zero.");
      pos += 32;
    }
    const cmBob = hasBob && d.length >= pos + 32 ? d.slice(pos, pos + 32) : undefined;
    if (hasBob) {
      if (!cmBob) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x04 cmBob.");
      if (isAllZeroBytes(cmBob)) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x04 cmBob must not be all-zero.");
      pos += 32;
    }
    const imtWit1Start = pos;
    pos += imtWit1Len;
    const proofInlineStart = pos;
    pos += proofInlineLen;
    if (d.length < pos) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x04 witness/proof payload.");
    }
    let sb55: { viewTag: Uint8Array; backup55: Uint8Array } | undefined;
    if (hasSb55) {
      if (d.length < pos + 58) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x04 sb55 memo.");
      sb55 = { viewTag: d.slice(pos, pos + 3), backup55: d.slice(pos + 3, pos + 58) };
      pos += 58;
    }
    let bobCh55: { viewTag: Uint8Array; memo55: Uint8Array } | undefined;
    if (hasBobCh55) {
      if (d.length < pos + 58) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x04 bobCh55 memo.");
      bobCh55 = { viewTag: d.slice(pos, pos + 3), memo55: d.slice(pos + 3, pos + 58) };
      pos += 58;
    }
    let bobXwing: Uint8Array | undefined;
    if (hasBobXwing) {
      if (d.length < pos + STEALTH_XWING_MAIL_LEN) {
        throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x04 X-Wing mail.");
      }
      bobXwing = d.slice(pos, pos + STEALTH_XWING_MAIL_LEN);
      pos += STEALTH_XWING_MAIL_LEN;
    }
    let boundRelayer: string | undefined;
    if (hasBoundRelayer) {
      if (d.length < pos + 32) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x04 boundRelayer.");
      const brBytes = d.subarray(pos, pos + 32);
      if (isAllZeroBytes(brBytes)) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x04 boundRelayer must not be all-zero.");
      boundRelayer = base58Encode(brBytes);
      pos += 32;
    }
    if (pos !== d.length) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `Invalid 0x04 SpendMasp length (its fields end at ${pos} B, got ${d.length} B).`,
      );
    }

    // Parse account list layout matching `program/src/spend.rs`
    let cur = 6;
    if (useCheckpoint) cur += 1;
    let feeMint: string | undefined;
    let feeDest: string | undefined;
    let feeTokenProgram: string | undefined;
    let vaultIdx = -1;
    let vaultIsSpl = false;
    let recipientIdx = -1;
    let feeDestIdx = -1;
    let assetVaultAcc: string | undefined;
    let recipientAcc: string | undefined;
    if (pubAmount + relayerFee > 0n && accs.length > cur + 1) {
      assetVaultAcc = accs[cur]?.pubkey;
      const maybeTokProg = accs[cur + 4]?.pubkey;
      const isSpl = isSupportedTokenProgram(maybeTokProg);
      vaultIdx = cur;
      vaultIsSpl = isSpl;
      cur += 2; // asset_vault, vault_auth
      if (isSpl) {
        feeMint = accs[cur + 1].pubkey;
        feeTokenProgram = accs[cur + 2].pubkey;
        cur += 3;
      } else {
        feeMint = SYSTEM_PROGRAM_ID;
        feeTokenProgram = SYSTEM_PROGRAM_ID;
      }
      if (pubAmount > 0n) {
        recipientAcc = accs[cur]?.pubkey;
        recipientIdx = cur;
        if (isSpl && accs[cur]) allowedTargets.add(accs[cur].pubkey);
        cur += 1;
      }
      if (relayerFee > 0n) {
        feeDestIdx = cur;
        feeDest = accs[cur]?.pubkey;
        if (isSpl && feeDest) {
          allowedTargets.add(feeDest);
          if (params.feeOwner && feeMint && feeTokenProgram) {
            const derived = deriveAssociatedTokenAddress(params.feeOwner, feeMint, feeTokenProgram);
            if (derived === feeDest) {
              autoAtas.push({ ata: feeDest, owner: params.feeOwner, mint: feeMint, tokenProgram: feeTokenProgram, role: "fee_ata" });
            }
          }
        }
        cur += 1;
      }
    }
    const tailEnd = accs.length - (proofInAcc ? 1 : 0);
    const nfPage1AccIdx = Math.max(cur, tailEnd - 1);

    const isExit = !hasChg && !hasBob && pubAmount > 0n;
    const pubTotal = pubAmount + relayerFee;
    const proofVerify: ParsedProofVerifyContext = {
      suiteId: SUITE_1IN_UNION,
      targetSeq,
      useCheckpoint,
      domainCtx: computeSpendCtx({
        programId: pid,
        epoch,
        suiteId,
        flags,
        targetSeq,
        pubAmount,
        relayerFee,
        recipient: recipientAcc,
        feeDest,
        assetVault: assetVaultAcc,
        sb55,
        bobCh55,
        bobXwing,
        boundRelayer,
        validUntilSlot,
      }),
      nf1,
      cmChg,
      hasChg,
      cmBob,
      hasBob,
      pubTotal,
    };
    const spendHead: SettlementAccountLayout["fixed"] = [
      { index: 1, role: "MaspPool", pubkey: maspPoolPda(pid, epoch).address, writable: true },
      { index: 2, role: "RootHistory", pubkey: rootHistPda(pid, epoch).address, writable: hasChg || hasBob },
      { index: 3, role: "PoolConfig", pubkey: poolConfigPda(pid, epoch).address, writable: hasSb55 || hasBobCh55 || hasBobXwing },
      { index: 4, role: "ImtShard", pubkey: imtShardPda(pid, epoch, imtShardOf(nf1)).address, writable: true },
      { index: 5, role: "System Program", pubkey: SYSTEM_PROGRAM_ID, writable: false },
    ];
    if (useCheckpoint) {
      spendHead.push({ index: 6, role: "CheckpointRing", pubkey: checkpointRingPda(pid, epoch).address, writable: false });
    }
    const spendMemoPages = hasSb55 || hasBobCh55 ? 1 + (hasMemoPage2 ? 1 : 0) : 0;
    const layout = spendAccountLayout({
      head: spendHead,
      vaultIdx,
      vaultIsSpl,
      pubTotal,
      recipientIdx,
      feeDestIdx,
      pagesStart: cur,
      pagesEnd: tailEnd,
      hasChg,
      hasBob,
      memoPages: spendMemoPages,
      compactMemos: (hasSb55 ? 1 : 0) + (hasBobCh55 ? 1 : 0),
      ctPages: hasBobXwing ? 1 : 0,
      nfPagesMax: 1,
      invalidReason: hasMemoPage2 && spendMemoPages === 0 ? "a second memo page was flagged without any memo" : undefined,
    });
    return {
      vaults: spendVault(vaultIdx, vaultIsSpl, feeMint, feeTokenProgram),
      layout,
      ...(vaultIdx >= 0
        ? { vaultFlow: { outflow: pubTotal, srcVault: accs[vaultIdx].pubkey, ...(vaultIsSpl ? { srcVaultToken: accs[vaultIdx + 2].pubkey } : {}) } }
        : {}),
      operation: isExit ? "exit" : "spend",
      discriminant: IX_TAG.SpendMasp,
      suiteId,
      is2In,
      nf1,
      pubAmount,
      recipient: recipientIdx >= 0 && accs[recipientIdx] ? { address: accs[recipientIdx].pubkey, isTokenAccount: vaultIsSpl } : undefined,
      feeAmount: relayerFee,
      feeMint: relayerFee > 0n ? feeMint : undefined,
      feeDest: relayerFee > 0n ? feeDest : undefined,
      feeTokenProgram: relayerFee > 0n ? feeTokenProgram : undefined,
      nOut: (hasChg ? 1 : 0) + (hasBob ? 1 : 0),
      compactMemos: (hasSb55 ? 1 : 0) + (hasBobCh55 ? 1 : 0),
      kemCount: hasBobXwing ? 1 : 0,
      ...(validUntilSlot !== undefined ? { validUntilSlot } : {}),
      ...(boundRelayer !== undefined ? { boundRelayer } : {}),
      proofVerify,
      offsets: {
        flagsOff: 2,
        proofInlineLenOff: 4,
        imtWit1LenOff: 38,
        imtWit1Start,
        imtWit1Len,
        imtWit2Len: 0,
        proofInlineStart,
        proofInlineLen,
      },
      nfPage1AccIdx,
      hasProofBufAcc: proofInAcc,
      autoAtas,
      allowedRecipientOrTokenAccounts: allowedTargets,
    };
  }

  if (params.kind === "escrow" && d.length >= 104 && d[0] === IX_TAG.ExecViaEscrowMasp && accs.length >= 22) {
    const suiteId = d[1];
    if (suiteId !== SUITE_1IN_UNION) {
      throw new GatewayHttpError(400, "INVALID_SUITE", `Unsupported suiteId ${suiteId} for 0x05 ExecViaEscrowMasp (expected 1 = SUITE_1IN_UNION).`);
    }
    const is2In = false;
    const flags = d[2];
    const extFlags = d[3];
    if ((extFlags & ~0x03) !== 0) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `Unsupported 0x05 ExecViaEscrowMasp extension flags 0x${extFlags.toString(16)}.`,
      );
    }
    const proofInAcc = (flags & EXEC_FLAGS.PROOF_IN_ACC) !== 0;
    const hasChg = (flags & EXEC_FLAGS.HAS_CHG) !== 0;
    const hasSb55 = (flags & EXEC_FLAGS.HAS_SB55) !== 0;
    const hasBoundRelayer = (flags & EXEC_FLAGS.BOUND_RELAYER) !== 0;
    const refundLeftover = (flags & EXEC_FLAGS.REFUND_LEFTOVER) !== 0;
    const useCheckpoint = (extFlags & EXEC_EXT_FLAGS.USE_CHECKPOINT) !== 0;
    const hasValidUntil = (extFlags & EXEC_EXT_FLAGS.HAS_VALID_UNTIL) !== 0;
    if ((flags & EXEC_FLAGS.PRIVATE_OUT) === 0 || (hasSb55 && !hasChg)) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Invalid 0x05 ExecViaEscrowMasp flags.");
    }
    const nRouter = d[5];
    if (nRouter < 1 || nRouter > MAX_ROUTER_ACCOUNTS) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", `0x05 ExecViaEscrowMasp nRouter (${nRouter}) must be in 1..=${MAX_ROUTER_ACCOUNTS}.`);
    }
    const swapInAmount = readU64Le(d, 6);
    const relayerFee = readU64Le(d, 14);
    const minOut = readU64Le(d, 22);
    if (swapInAmount === 0n || minOut === 0n || swapInAmount + relayerFee > U64_MAX) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x05 ExecViaEscrowMasp requires swapInAmount > 0, minOut > 0, and non-overflowing total.");
    }
    const routerIxLen = readU16Le(d, 30);
    const proofInlineLen = readU16Le(d, 32);
    const targetSeq = readU32Le(d, 34);
    if (useCheckpoint && targetSeq === 0xffff_ffff) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x05 ExecViaEscrowMasp USE_CHECKPOINT requires explicit targetSeq.");
    }
    const nf1 = d.slice(38, 70);
    if (isAllZeroBytes(nf1)) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x05 ExecViaEscrowMasp nf1 must not be all-zero.");
    }
    const imtWit1Len = readU16Le(d, 70);
    const escrowSalt = d.slice(72, 104);

    let pos = 104;
    const cmChg = hasChg && d.length >= pos + 32 ? d.slice(pos, pos + 32) : undefined;
    if (hasChg) {
      if (!cmChg) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x05 cmChg.");
      if (isAllZeroBytes(cmChg)) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x05 cmChg must not be all-zero.");
      pos += 32;
    }
    if (d.length < pos + DEFI_REC_LEN + imtWit1Len + routerIxLen + proofInlineLen) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x05 ExecViaEscrowMasp payload.");
    }
    const recBundle = d.slice(pos, pos + DEFI_REC_LEN);
    assertRecoveryBundle("0x05 ExecViaEscrowMasp", recBundle);
    pos += DEFI_REC_LEN;
    const imtWit1Start = pos;
    pos += imtWit1Len;
    const routerIxData = d.slice(pos, pos + routerIxLen);
    pos += routerIxLen;
    const proofInlineStart = pos;
    pos += proofInlineLen;
    let sb55: { viewTag: Uint8Array; backup55: Uint8Array } | undefined;
    if (hasSb55) {
      if (d.length < pos + 58) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x05 sb55 memo.");
      sb55 = { viewTag: d.slice(pos, pos + 3), backup55: d.slice(pos + 3, pos + 58) };
      pos += 58;
    }
    let boundRelayer: string | undefined;
    if (hasBoundRelayer) {
      if (d.length < pos + 32) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x05 boundRelayer.");
      const brBytes = d.subarray(pos, pos + 32);
      if (isAllZeroBytes(brBytes)) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x05 boundRelayer must not be all-zero.");
      boundRelayer = base58Encode(brBytes);
      pos += 32;
    }
    let validUntilSlot: bigint | undefined;
    if (hasValidUntil) {
      if (d.length < pos + 8) {
        throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x05 validUntilSlot tail.");
      }
      validUntilSlot = readU64Le(d, pos);
      pos += 8;
    }
    if (pos !== d.length) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `Invalid 0x05 ExecViaEscrowMasp length (parsed ${pos} B, got ${d.length} B).`,
      );
    }

    const srcMint = accs[9].pubkey;
    const srcTokProg = accs[10].pubkey;
    const escAuth = accs[11].pubkey;
    const escSrcAta = accs[12].pubkey;
    const escDstAta = accs[13].pubkey;
    const dstMint = accs[14].pubkey;
    const dstTokProg = accs[15].pubkey;

    if (isSupportedTokenProgram(srcTokProg)) {
      allowedTargets.add(escSrcAta);
      if (deriveAssociatedTokenAddress(escAuth, srcMint, srcTokProg) === escSrcAta) {
        autoAtas.push({ ata: escSrcAta, owner: escAuth, mint: srcMint, tokenProgram: srcTokProg, role: "esc_src" });
      }
    }
    if (isSupportedTokenProgram(dstTokProg)) {
      allowedTargets.add(escDstAta);
      if (deriveAssociatedTokenAddress(escAuth, dstMint, dstTokProg) === escDstAta) {
        autoAtas.push({ ata: escDstAta, owner: escAuth, mint: dstMint, tokenProgram: dstTokProg, role: "esc_dst" });
      }
    }

    let cur = 17 + nRouter;
    if (useCheckpoint) cur += 1;
    let feeDest: string | undefined;
    if (relayerFee > 0n) {
      feeDest = accs[cur]?.pubkey;
      if (feeDest && isSupportedTokenProgram(srcTokProg)) {
        allowedTargets.add(feeDest);
        if (params.feeOwner && deriveAssociatedTokenAddress(params.feeOwner, srcMint, srcTokProg) === feeDest) {
          autoAtas.push({ ata: feeDest, owner: params.feeOwner, mint: srcMint, tokenProgram: srcTokProg, role: "fee_ata" });
        }
      }
      cur += 1;
    }

    const dstVault = accs[cur]?.pubkey;
    const dstVaultToken = accs[cur + 1]?.pubkey;
    if (!dstVault || !dstVaultToken) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `0x05 ExecViaEscrowMasp misses its destination vault accounts at index ${cur} (got ${accs.length} accounts).`,
      );
    }
    const routerProg = accs[16].pubkey;
    if (routerProg === pid || routerProg === SYSTEM_PROGRAM_ID || escSrcAta === escDstAta) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        "0x05 ExecViaEscrowMasp router program or escrow accounts violate the on-chain escrow firewall.",
      );
    }
    const routerAccs = accs.slice(17, 17 + nRouter);
    const tailEnd = accs.length - (proofInAcc ? 1 : 0);
    const nfPage1AccIdx = Math.max(cur, tailEnd - 1);
    const execFixed: SettlementAccountLayout["fixed"] = [
      { index: 1, role: "MaspPool", pubkey: maspPoolPda(pid, epoch).address, writable: true },
      { index: 2, role: "RootHistory", pubkey: rootHistPda(pid, epoch).address, writable: true },
      { index: 3, role: "PoolConfig", pubkey: poolConfigPda(pid, epoch).address, writable: true },
      { index: 4, role: "ImtShard", pubkey: imtShardPda(pid, epoch, imtShardOf(nf1)).address, writable: true },
      { index: 5, role: "System Program", pubkey: SYSTEM_PROGRAM_ID, writable: false },
      { index: 11, role: "escrow authority", pubkey: escrowAuthPda(pid, epoch, nf1, escrowSalt).address, writable: false },
    ];
    const execCaller: SettlementAccountLayout["caller"] = [
      { index: 6, role: "source asset vault", writable: true },
      { index: 8, role: "source vault token account", writable: true },
      { index: 12, role: "escrow source token account", writable: true },
      { index: 13, role: "escrow destination token account", writable: true },
    ];
    let ckptIdx = 17 + nRouter;
    if (useCheckpoint) {
      execFixed.push({ index: ckptIdx, role: "CheckpointRing", pubkey: checkpointRingPda(pid, epoch).address, writable: false });
      ckptIdx += 1;
    }
    if (relayerFee > 0n) execCaller.push({ index: ckptIdx, role: "fee destination", writable: true });
    execCaller.push({ index: cur, role: "destination asset vault", writable: true });
    execCaller.push({ index: cur + 1, role: "destination vault token account", writable: true });
    const layout: SettlementAccountLayout = {
      fixed: execFixed,
      caller: execCaller,
      pagesStart: cur + 2,
      pagesEnd: tailEnd,
      leafPagesMax: 2,
      notes: 1 + (hasChg ? 1 : 0) + (refundLeftover ? 1 : 0),
      memoPages: 1 + ((flags & EXEC_FLAGS.MEMO_PAGE2) !== 0 ? 1 : 0),
      compactMemos: 1 + (hasSb55 ? 1 : 0) + (refundLeftover ? 1 : 0),
      ctPages: 0,
      nfPagesMin: 1,
      nfPagesMax: 1,
      ...(isSupportedTokenProgram(srcTokProg) && isSupportedTokenProgram(dstTokProg)
        ? {}
        : { invalidReason: "the source and destination token programs must be SPL Token or Token-2022" }),
    };
    const proofVerify: ParsedProofVerifyContext = {
      suiteId: SUITE_1IN_UNION,
      targetSeq,
      useCheckpoint,
      domainCtx: computeDefiCtx({
        programId: pid,
        epoch,
        suiteId,
        flags,
        targetSeq,
        swapInAmount,
        relayerFee,
        minOut,
        srcVault: accs[6].pubkey,
        dstVault,
        escrowSrcAta: escSrcAta,
        escrowDstAta: escDstAta,
        recBundle,
        feeDest,
        routerProg,
        routerIxData,
        routerAccs,
        sb55,
        boundRelayer,
        validUntilSlot,
        escrowSalt,
      }),
      nf1,
      cmChg,
      hasChg,
      hasBob: false,
      pubTotal: swapInAmount + relayerFee,
    };
    return {
      vaults: [
        { side: "source", mint: srcMint, tokenProgram: srcTokProg, vault: 6, authority: 7, token: 8 },
        { side: "destination", mint: dstMint, tokenProgram: dstTokProg, vault: cur, token: cur + 1 },
      ],
      layout,
      vaultFlow: {
        outflow: swapInAmount + relayerFee,
        srcVault: accs[6].pubkey,
        srcVaultToken: accs[8].pubkey,
        swap: {
          srcMint,
          srcTokenProgram: srcTokProg,
          dstVault,
          escrowAuthority: escAuth,
          escrowSrc: escSrcAta,
          escrowDst: escDstAta,
          settles: {
            minOut,
            dstMint,
            dstTokenProgram: dstTokProg,
            dstVaultToken,
            ...(feeDest !== undefined ? { feeDest } : {}),
            routerProgram: routerProg,
            routerAccounts: routerAccs,
          },
        },
      },
      operation: "swap",
      discriminant: IX_TAG.ExecViaEscrowMasp,
      suiteId,
      is2In,
      nf1,
      pubAmount: 0n,
      feeAmount: relayerFee,
      feeMint: relayerFee > 0n ? srcMint : undefined,
      feeDest: relayerFee > 0n ? feeDest : undefined,
      feeTokenProgram: relayerFee > 0n ? srcTokProg : undefined,
      nOut: 1 + (hasChg ? 1 : 0) + (refundLeftover ? 1 : 0),
      compactMemos: 1 + (hasSb55 ? 1 : 0) + (refundLeftover ? 1 : 0),
      kemCount: 0,
      ...(validUntilSlot !== undefined ? { validUntilSlot } : {}),
      ...(boundRelayer !== undefined ? { boundRelayer } : {}),
      ...(proofVerify ? { proofVerify } : {}),
      offsets: {
        flagsOff: 2,
        proofInlineLenOff: 32,
        imtWit1LenOff: 70,
        imtWit1Start,
        imtWit1Len,
        imtWit2Len: 0,
        proofInlineStart,
        proofInlineLen,
      },
      nfPage1AccIdx,
      hasProofBufAcc: proofInAcc,
      autoAtas,
      allowedRecipientOrTokenAccounts: allowedTargets,
    };
  }

  if (params.kind === "heavy_open" && d.length >= OPEN_ESCROW_HDR && d[0] === IX_TAG.OpenDefiEscrow && accs.length >= 17) {
    const suiteId = d[1];
    if (suiteId !== SUITE_1IN_UNION) {
      throw new GatewayHttpError(400, "INVALID_SUITE", `Unsupported suiteId ${suiteId} for 0x0D OpenDefiEscrow (expected 1 = SUITE_1IN_UNION).`);
    }
    const is2In = false;
    const flags = d[2];
    if ((flags & ~0x7f) !== 0) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", `Unsupported 0x0D OpenDefiEscrow flags 0x${flags.toString(16)}.`);
    }
    const proofInAcc = (flags & TKT_FLAGS.PROOF_IN_ACC) !== 0;
    const hasChg = (flags & TKT_FLAGS.HAS_CHG) !== 0;
    const hasSb55 = (flags & TKT_FLAGS.HAS_SB55) !== 0;
    const hasBoundRelayer = (flags & TKT_FLAGS.BOUND_RELAYER) !== 0;
    const useCheckpoint = (flags & TKT_FLAGS.USE_CHECKPOINT) !== 0;
    if (hasSb55 && !hasChg) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Invalid 0x0D OpenDefiEscrow flag combination (HAS_SB55 without HAS_CHG).");
    }
    const nRouter = d[5];
    if (nRouter < 1 || nRouter > MAX_ROUTER_ACCOUNTS) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", `0x0D OpenDefiEscrow nRouter (${nRouter}) must be in 1..=${MAX_ROUTER_ACCOUNTS}.`);
    }
    const targetSeq = readU32Le(d, 6);
    if (useCheckpoint && targetSeq === 0xffff_ffff) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x0D OpenDefiEscrow USE_CHECKPOINT requires explicit targetSeq.");
    }
    const swapInAmount = readU64Le(d, 10);
    const relayerFee = readU64Le(d, 18);
    const minOut = readU64Le(d, 26);
    if (swapInAmount === 0n || minOut === 0n || swapInAmount + relayerFee > U64_MAX) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x0D OpenDefiEscrow requires swapInAmount > 0, minOut > 0, and non-overflowing total.");
    }
    const expirySlot = readU64Le(d, 34);
    const proofInlineLen = readU16Le(d, 42);
    const imtWit1Len = readU16Le(d, 44);
    const nf1 = d.slice(46, 78);
    if (isAllZeroBytes(nf1)) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x0D OpenDefiEscrow nf1 must not be all-zero.");
    }
    const routerProgBytes = d.subarray(78, 110);
    const routerProg = base58Encode(routerProgBytes);
    if (routerProg === pid || routerProg === SYSTEM_PROGRAM_ID || isAllZeroBytes(routerProgBytes)) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        "0x0D OpenDefiEscrow router program violates the on-chain escrow firewall.",
      );
    }
    const routerIxHash = d.slice(110, 142);
    const routerAccsHash = d.slice(142, 174);
    const recBundle = d.slice(174, 174 + DEFI_REC_LEN);
    assertRecoveryBundle("0x0D OpenDefiEscrow", recBundle);

    const escrowSalt = d.slice(174 + DEFI_REC_LEN, OPEN_ESCROW_HDR - 32);
    const cancelHash = d.slice(OPEN_ESCROW_HDR - 32, OPEN_ESCROW_HDR);
    if (isAllZeroBytes(cancelHash)) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        "0x0D OpenDefiEscrow cancel_hash must not be all-zero: without it you could not end the swap before it expires, and the program refuses it. Nothing was sent and your funds are safe. Build the swap again with the hash of a cancel key.",
      );
    }

    let pos = OPEN_ESCROW_HDR;
    const openLength =
      pos + (hasChg ? 32 : 0) + imtWit1Len + proofInlineLen + (hasSb55 ? 58 : 0) + (hasBoundRelayer ? 32 : 0);
    if (d.length !== openLength) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `Invalid 0x0D OpenDefiEscrow length (its fields take ${openLength} B, got ${d.length} B).`,
      );
    }
    const cmChg = hasChg ? d.slice(pos, pos + 32) : undefined;
    if (hasChg) {
      if (isAllZeroBytes(cmChg!)) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x0D cmChg must not be all-zero.");
      pos += 32;
    }
    const imtWit1Start = pos;
    pos += imtWit1Len;
    const proofInlineStart = pos;
    pos += proofInlineLen;
    let sb55: { viewTag: Uint8Array; backup55: Uint8Array } | undefined;
    if (hasSb55) {
      sb55 = { viewTag: d.slice(pos, pos + 3), backup55: d.slice(pos + 3, pos + 58) };
      pos += 58;
    }
    let boundRelayer: string | undefined;
    if (hasBoundRelayer) {
      const brBytes = d.subarray(pos, pos + 32);
      if (isAllZeroBytes(brBytes)) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x0D boundRelayer must not be all-zero.");
      boundRelayer = base58Encode(brBytes);
      pos += 32;
    }

    const srcMint = accs[10].pubkey;
    const srcTokProg = accs[11].pubkey;
    const escAuth = accs[12].pubkey;
    const escSrcAta = accs[13].pubkey;
    const escDstAta = accs[14]?.pubkey;
    if (escDstAta && escSrcAta === escDstAta) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "0x0D OpenDefiEscrow escrow_src_ata and escrow_dst_ata must be distinct.");
    }
    if (isSupportedTokenProgram(srcTokProg)) {
      allowedTargets.add(escSrcAta);
      if (deriveAssociatedTokenAddress(escAuth, srcMint, srcTokProg) === escSrcAta) {
        autoAtas.push({ ata: escSrcAta, owner: escAuth, mint: srcMint, tokenProgram: srcTokProg, role: "esc_src" });
      }
    }
    if (escDstAta) {
      allowedTargets.add(escDstAta);
    }

    let cur = 16;
    if (useCheckpoint) cur += 1;
    let feeDest: string | undefined;
    if (relayerFee > 0n) {
      feeDest = accs[cur]?.pubkey;
      if (feeDest && isSupportedTokenProgram(srcTokProg)) {
        allowedTargets.add(feeDest);
        if (params.feeOwner && deriveAssociatedTokenAddress(params.feeOwner, srcMint, srcTokProg) === feeDest) {
          autoAtas.push({ ata: feeDest, owner: params.feeOwner, mint: srcMint, tokenProgram: srcTokProg, role: "fee_ata" });
        }
      }
      cur += 1;
    }
    const tailEnd = accs.length - (proofInAcc ? 1 : 0);
    const nfPage1AccIdx = Math.max(cur, tailEnd - 1);
    const openFixed: SettlementAccountLayout["fixed"] = [
      { index: 1, role: "MaspPool", pubkey: maspPoolPda(pid, epoch).address, writable: true },
      { index: 2, role: "RootHistory", pubkey: rootHistPda(pid, epoch).address, writable: hasChg },
      { index: 3, role: "PoolConfig", pubkey: poolConfigPda(pid, epoch).address, writable: hasSb55 },
      { index: 4, role: "ImtShard", pubkey: imtShardPda(pid, epoch, imtShardOf(nf1)).address, writable: true },
      { index: 5, role: "System Program", pubkey: SYSTEM_PROGRAM_ID, writable: false },
      { index: 6, role: "DefiTicket", pubkey: defiTicketPda(pid, epoch, nf1).address, writable: true },
      { index: 12, role: "escrow authority", pubkey: escrowAuthPda(pid, epoch, nf1, escrowSalt).address, writable: false },
    ];
    const openCaller: SettlementAccountLayout["caller"] = [
      { index: 7, role: "source asset vault", writable: true },
      { index: 9, role: "source vault token account", writable: true },
      { index: 13, role: "escrow source token account", writable: true },
      { index: 14, role: "escrow destination token account", writable: false },
      { index: 15, role: "destination asset vault", writable: false },
    ];
    let openIdx = 16;
    if (useCheckpoint) {
      openFixed.push({ index: openIdx, role: "CheckpointRing", pubkey: checkpointRingPda(pid, epoch).address, writable: false });
      openIdx += 1;
    }
    if (relayerFee > 0n) openCaller.push({ index: openIdx, role: "fee destination", writable: true });
    const layout: SettlementAccountLayout = {
      fixed: openFixed,
      caller: openCaller,
      pagesStart: cur,
      pagesEnd: tailEnd,
      leafPagesMax: hasChg ? 1 : 0,
      notes: hasChg ? 1 : 0,
      memoPages: hasSb55 ? 1 : 0,
      compactMemos: hasSb55 ? 1 : 0,
      ctPages: 0,
      nfPagesMin: 1,
      nfPagesMax: 1,
      ...(isSupportedTokenProgram(srcTokProg) ? {} : { invalidReason: "the source token program must be SPL Token or Token-2022" }),
    };
    const proofVerify: ParsedProofVerifyContext | undefined =
      accs[7] && accs[15] && escDstAta
        ? {
            suiteId: SUITE_1IN_UNION,
            targetSeq,
            useCheckpoint,
            domainCtx: computeTicketOpenCtx({
              programId: pid,
              epoch,
              suiteId,
              flags,
              nRouter,
              targetSeq,
              swapInAmount,
              relayerFee,
              minOut,
              expirySlot,
              srcVault: accs[7].pubkey,
              dstVault: accs[15].pubkey,
              escrowSrcAta: escSrcAta,
              escrowDstAta: escDstAta,
              recBundle,
              feeDest,
              routerProg,
              routerIxHash,
              routerAccsHash,
              sb55,
              boundRelayer,
              escrowSalt,
              cancelHash,
            }),
            nf1,
            cmChg,
            hasChg,
            hasBob: false,
            pubTotal: swapInAmount + relayerFee,
          }
        : undefined;
    return {
      vaults: [{ side: "source", mint: srcMint, tokenProgram: srcTokProg, vault: 7, authority: 8, token: 9 }],
      layout,
      vaultFlow: {
        outflow: swapInAmount + relayerFee,
        srcVault: accs[7].pubkey,
        srcVaultToken: accs[9].pubkey,
        swap: {
          srcMint,
          srcTokenProgram: srcTokProg,
          dstVault: accs[15].pubkey,
          escrowAuthority: escAuth,
          escrowSrc: escSrcAta,
          escrowDst: escDstAta,
        },
      },
      operation: "heavy_swap",
      discriminant: IX_TAG.OpenDefiEscrow,
      suiteId,
      is2In,
      nf1,
      pubAmount: 0n,
      feeAmount: relayerFee,
      feeMint: relayerFee > 0n ? srcMint : undefined,
      feeDest: relayerFee > 0n ? feeDest : undefined,
      feeTokenProgram: relayerFee > 0n ? srcTokProg : undefined,
      nOut: hasChg ? 1 : 0,
      compactMemos: hasSb55 ? 1 : 0,
      kemCount: 0,
      ticketExpirySlot: expirySlot,
      ticketSwapInAmount: swapInAmount,
      ...(boundRelayer !== undefined ? { boundRelayer } : {}),
      ...(proofVerify ? { proofVerify } : {}),
      offsets: {
        flagsOff: 2,
        proofInlineLenOff: 42,
        imtWit1LenOff: 44,
        imtWit1Start,
        imtWit1Len,
        imtWit2Len: 0,
        proofInlineStart,
        proofInlineLen,
      },
      nfPage1AccIdx,
      hasProofBufAcc: proofInAcc,
      autoAtas,
      allowedRecipientOrTokenAccounts: allowedTargets,
    };
  }

  throw new GatewayHttpError(
    400,
    "INVALID_SETTLEMENT_IX",
    `Settlement instruction does not match expected Audren ${params.kind} wire format or opcode (0x04 SpendMasp, 0x05 ExecViaEscrowMasp, 0x0D OpenDefiEscrow, 0x13/0x14 ResumableSpend).`,
  );
}

/** The leaf, memo and mail pages a settlement names, in the order the program reads them, for one state of the ledger. */
export interface SettlementPages {
  accounts: string[];
  /** Whether a second memo page is among them; the instruction says so in a flag. */
  secondMemoPage: boolean;
}

/**
 * Exactly the pages the program accepts for `plan` when the ledger is at `ledger`. No proof and no
 * `ProofState` commits to them, so they can be worked out again whenever other settlements move the ledger on.
 */
export function settlementPagesAt(
  plan: Pick<ParsedSettlementPlan, "nOut" | "compactMemos" | "kemCount">,
  programId: string,
  epoch: number,
  ledger: Pick<LedgerCursorState, "nextSeq" | "memoPageSeq" | "ctPageSeq" | "pages">,
): SettlementPages {
  const accounts: string[] = [];
  if (plan.nOut > 0) {
    const page = Math.floor(ledger.nextSeq / LEAF_PAGE_CAP);
    accounts.push(leafPagePda(programId, epoch, page).address);
    if ((ledger.nextSeq % LEAF_PAGE_CAP) + plan.nOut > LEAF_PAGE_CAP) accounts.push(leafPagePda(programId, epoch, page + 1).address);
  }
  const secondMemoPage = plan.compactMemos > 1 && ledger.pages.activeMemoCount + plan.compactMemos > COMPACT_MEMO_CAP;
  if (plan.compactMemos > 0) {
    accounts.push(memoPagePda(programId, epoch, ledger.memoPageSeq).address);
    if (secondMemoPage) accounts.push(memoPagePda(programId, epoch, ledger.memoPageSeq + 1).address);
  }
  if (plan.kemCount > 0) accounts.push(ctPagePda(programId, epoch, ledger.ctPageSeq).address);
  return { accounts, secondMemoPage };
}

/** The accounts of a settlement up to its first `NullifierPage`: with `pages` in place of the ledger pages it came with, if given. */
function accountsBeforeNullifierPages(params: {
  plan: ParsedSettlementPlan;
  programId: string;
  epoch: number;
  baseAccounts: RelayAccountMeta[];
  operator: string;
  freshNfCount: number;
  pages?: SettlementPages;
}): RelayAccountMeta[] {
  const { plan, baseAccounts, pages } = params;
  let head: RelayAccountMeta[];
  if (pages) {
    head = [
      ...baseAccounts.slice(0, plan.layout.pagesStart).map((a) => ({ ...a })),
      ...pages.accounts.map((pubkey) => ({ pubkey, isSigner: false, isWritable: true })),
    ];
  } else {
    // Resolve the rare 2-in + `leaf_page2`-possible + `rem === 2` case cryptographically via `nfPagePda`!
    const nfp1 = params.freshNfCount >>> 8;
    let nfStartIdx = plan.nfPage1AccIdx;
    const tailEnd = baseAccounts.length - (plan.hasProofBufAcc ? 1 : 0);
    if (plan.ambiguousLeaf2OrNf2 && nfStartIdx >= 1 && tailEnd >= 2) {
      const cand1 = baseAccounts[tailEnd - 2]?.pubkey;
      const cand2 = baseAccounts[tailEnd - 1]?.pubkey;
      for (let p = Math.max(0, nfp1 - 8); p <= nfp1 + 8; p++) {
        if (
          cand1 === nfPagePda(params.programId, params.epoch, p).address &&
          cand2 === nfPagePda(params.programId, params.epoch, p + 1).address
        ) {
          nfStartIdx = tailEnd - 2;
          break;
        }
      }
    }
    head = baseAccounts.slice(0, nfStartIdx).map((a) => ({ ...a }));
  }
  head[0] = { pubkey: params.operator, isSigner: true, isWritable: true };
  return head;
}

/**
 * Surgically splices fresh IMT witness(es) AND `proofInline` tail bytes into a settlement
 * instruction (`0x04` / `0x05` / `0x0D`), updating `flags`, `proofInlineLen`, `imtWit1Len`, `imtWit2Len`,
 * `nf_page` PDAs, and optional `proof_buf` account in one pure, zero-reprove operation! With `pages`,
 * the leaf, memo and mail pages (and the flag that announces a second memo page) are replaced as well.
 */
export function spliceFreshSettlementIx(params: {
  plan: ParsedSettlementPlan;
  programId: string;
  epoch: number;
  baseIxBytes: Uint8Array;
  baseAccounts: RelayAccountMeta[];
  operator: string;
  /** One for each nullifier of the settlement. */
  freshWitnesses: readonly Uint8Array[];
  freshNfCount: number;
  proofInlineTail: Uint8Array;
  proofBuf?: { address: string; autoClose: boolean };
  pages?: SettlementPages;
}): { data: Uint8Array; accounts: RelayAccountMeta[] } {
  const { plan, baseIxBytes } = params;
  const o = plan.offsets;
  const [w1, w2 = new Uint8Array(0)] = params.freshWitnesses;
  const middleGap = baseIxBytes.subarray(o.imtWit1Start + o.imtWit1Len + o.imtWit2Len, o.proofInlineStart);
  const trailing = baseIxBytes.subarray(o.proofInlineStart + o.proofInlineLen);
  const prefix = baseIxBytes.slice(0, o.imtWit1Start);

  // Update flags (`PROOF_IN_ACC` and `AUTO_CLOSE_PROOF`) using each opcode's exact flag bits:
  // `0x04 SpendMasp` uses bit 6 (`0x40`), whereas `0x05 ExecViaEscrowMasp` and `0x0D OpenDefiEscrow` use bit 4 (`0x10`).
  const proofInAccBit =
    plan.discriminant === IX_TAG.SpendMasp
      ? SPEND_FLAGS.PROOF_IN_ACC
      : plan.discriminant === IX_TAG.ExecViaEscrowMasp
        ? EXEC_FLAGS.PROOF_IN_ACC
        : TKT_FLAGS.PROOF_IN_ACC;
  const autoCloseBit =
    plan.discriminant === IX_TAG.SpendMasp
      ? SPEND_FLAGS.AUTO_CLOSE_PROOF
      : plan.discriminant === IX_TAG.ExecViaEscrowMasp
        ? EXEC_FLAGS.AUTO_CLOSE_PROOF
        : TKT_FLAGS.AUTO_CLOSE_PROOF;
  if (params.proofBuf) {
    prefix[o.flagsOff] |= proofInAccBit;
    if (params.proofBuf.autoClose) prefix[o.flagsOff] |= autoCloseBit;
    else prefix[o.flagsOff] &= ~autoCloseBit;
  } else {
    prefix[o.flagsOff] &= ~(proofInAccBit | autoCloseBit);
  }
  // `0x0D OpenDefiEscrow` writes one memo at most, which never needs a second page, and has no such flag.
  if (params.pages && plan.discriminant !== IX_TAG.OpenDefiEscrow) {
    const [at, bit] =
      plan.discriminant === IX_TAG.SpendMasp ? [3, SPEND_EXT_FLAGS.HAS_MEMO_PAGE2] : [2, EXEC_FLAGS.MEMO_PAGE2];
    prefix[at] = params.pages.secondMemoPage ? prefix[at] | bit : prefix[at] & ~bit;
  }
  const pdv = new DataView(prefix.buffer, prefix.byteOffset, prefix.byteLength);
  pdv.setUint16(o.proofInlineLenOff, params.proofInlineTail.length, true);
  pdv.setUint16(o.imtWit1LenOff, w1.length, true);
  if (o.imtWit2LenOff !== undefined) {
    pdv.setUint16(o.imtWit2LenOff, w2.length, true);
  }

  const data = concat(prefix, w1, w2, middleGap, params.proofInlineTail, trailing);

  // Update accounts: payer=[0], fresh `nf_page1` (+ optional `nf_page2`), and optional `proof_buf` at the tail!
  const nfp1 = params.freshNfCount >>> 8;
  const beforeNf = accountsBeforeNullifierPages(params);
  const accounts: RelayAccountMeta[] = [
    ...beforeNf,
    { pubkey: nfPagePda(params.programId, params.epoch, nfp1).address, isSigner: false, isWritable: true },
  ];
  if (plan.is2In && (params.freshNfCount & 255) === 255) {
    accounts.push({ pubkey: nfPagePda(params.programId, params.epoch, nfp1 + 1).address, isSigner: false, isWritable: true });
  }
  if (params.proofBuf) {
    accounts.push({ pubkey: params.proofBuf.address, isSigner: false, isWritable: params.proofBuf.autoClose });
  }
  return { data, accounts };
}

/**
 * Surgically splices fresh IMT witness(es), operator `ProofState` & `ProofBuf`, and fresh
 * `NullifierPage` PDA(s) into `0x14 FinishResumableSpend` right after TX A (`0x13`) confirms! With `pages`,
 * the leaf, memo and mail pages it came with are replaced as well.
 */
export function spliceFreshFinishResumableIx(params: {
  plan: ParsedSettlementPlan;
  programId: string;
  epoch: number;
  baseIxBytes: Uint8Array;
  baseAccounts: RelayAccountMeta[];
  operator: string;
  proofStateAddress: string;
  proofBufAddress: string;
  /** One for each nullifier of the settlement. */
  freshWitnesses: readonly Uint8Array[];
  freshNfCount: number;
  pages?: SettlementPages;
}): { data: Uint8Array; accounts: RelayAccountMeta[] } {
  const { plan, baseIxBytes } = params;
  const o = plan.offsets;
  const [w1, w2 = new Uint8Array(0)] = params.freshWitnesses;
  const trailingMemos = baseIxBytes.subarray(o.imtWit1Start + o.imtWit1Len + o.imtWit2Len);
  let finFlags = (baseIxBytes[1] ?? 0) | FINISH_FLAGS.AUTO_CLOSE_PROOF;
  if (params.pages) {
    finFlags = params.pages.secondMemoPage ? finFlags | FINISH_FLAGS.HAS_MEMO_PAGE2 : finFlags & ~FINISH_FLAGS.HAS_MEMO_PAGE2;
  }
  const data = concat(
    new Uint8Array([IX_TAG.FinishResumableSpend, finFlags]),
    u16le(w1.length),
    u16le(w2.length),
    w1,
    w2,
    trailingMemos,
  );

  const nfp1 = params.freshNfCount >>> 8;
  const beforeNf = accountsBeforeNullifierPages(params);
  beforeNf[FINISH_PROOF_STATE_ACCOUNT_INDEX] = { pubkey: params.proofStateAddress, isSigner: false, isWritable: true };
  beforeNf[FINISH_PROOF_BUF_ACCOUNT_INDEX] = { pubkey: params.proofBufAddress, isSigner: false, isWritable: true };
  const accounts: RelayAccountMeta[] = [
    ...beforeNf,
    { pubkey: nfPagePda(params.programId, params.epoch, nfp1).address, isSigner: false, isWritable: true },
  ];
  if (plan.is2In && (params.freshNfCount & 255) === 255) {
    accounts.push({ pubkey: nfPagePda(params.programId, params.epoch, nfp1 + 1).address, isSigner: false, isWritable: true });
  }
  return { data, accounts };
}

/** One non-membership witness for each nullifier, and the shards the nullifiers fall in, as the ledger is now. */
interface LiveWitness {
  witnesses: readonly Uint8Array[];
  nfCount: number;
  shards: ReadonlyMap<number, Pick<NullifierShard, "claimed" | "pending" | "foldWitnesses">>;
}

/** With `minContextSlot` the ledger it answers from must be no older than that slot. */
export type LiveWitnessRefresher = (nullifiers: readonly Uint8Array[], minContextSlot?: number) => Promise<LiveWitness>;

/** What a settlement is built against. */
interface SettlementLedger extends LiveWitness {
  /** `undefined` when Solana shows no pool to read them from: the settlement then keeps the pages it came with, which were checked when the relay was accepted. */
  pages?: SettlementPages;
  /** Pages it is the first to need, opened in the settlement's own transaction. */
  opens: readonly LedgerPageRef[];
}

/** `RelayVaultParams`, with what lets the executor do more about a ledger that moves on during a relay. */
export type VaultRelayParams = RelayVaultParams & {
  /** Transactions the relay's budget hold covers. Without it a settlement may cost `SETTLE_PAID_SENDS` fees. */
  maxTxs?: number;
  /**
   * Counts one more ledger page in the relay's budget hold, or throws when the budget or the operator's wallet has
   * no room for it, which ends the relay with that error. Without it a page nobody counted is left to the
   * gateway's upkeep, and the relay ends.
   */
  reserveLedgerAccount?: (account: LedgerAccount) => Promise<void>;
};

/** What Solana knows about a transaction. `not_found` proves nothing until its blockhash has expired. */
export type SignatureOutcome = {
  status: "confirmed" | "failed" | "submitted" | "not_found";
  slot?: number;
  programErrorCode?: number;
  /** Of one that is `not_found`: whether it can no longer land. Absent when that is not known. */
  expired?: boolean;
  /** The transaction failed only because another settlement changed the ledger first, as in `LedgerContentionError`; its log proves that the Audren program said so. */
  ledgerMoved?: true;
};

/** Whether an RPC answer holds a slot or a block height here. */
const isCount = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;

/** A swap ticket that expired before its swap settled. */
export interface ExpiredSwapTicket {
  address: string;
  expirySlot: bigint;
}

/** Pause between two looks at a signature: this long at first, then a sixth of the time waited so far, up to the maximum. */
const CONFIRM_POLL_MS = 700;
const CONFIRM_POLL_MAX_MS = 4_000;
/** How long a gateway waits for a transaction that its client signed; `GET /v1/operations/:operationId` reports it after that. */
const PASSTHROUGH_CONFIRM_MS = 10_000;

export interface ProofAccountSweepResult {
  /** Signatures of the close transactions that confirmed. */
  closed: string[];
  /** Operator-owned proof accounts that were found but are still in use or too recent to close. */
  kept: number;
}

/** Whether `v` has the shape Solana gives the error of a failed transaction: a name, or an object with one. */
const isTransactionError = (v: unknown): boolean =>
  typeof v === "string" ? v !== "" : typeof v === "object" && v !== null && !Array.isArray(v) && Object.keys(v).length === 1;

/** Tries, and the pause between them, for a node that has not reached the `minContextSlot` of a transaction yet. */
const NODE_BEHIND_RETRIES = 10;
const NODE_BEHIND_PAUSE_MS = 800;

/**
 * RPC error codes that say a transaction was not sent: JSON-RPC's own for a request it cannot act on, and those a
 * Solana node gives for a transaction it does not take (failed preflight, bad signature, unhealthy or lagging node).
 */
const NOT_SENT_RPC_CODES: ReadonlySet<number | undefined> = new Set([
  -32_700, -32_600, -32_601, -32_602, -32_002, -32_003, -32_005, -32_006, -32_013, -32_015, NODE_BEHIND_CODE,
]);

/**
 * Whether a failed `sendTransaction` certainly sent nothing. A timeout, a dropped connection, a 5xx, an unreadable
 * answer and any other RPC error leave that open.
 */
function sendRefused(err: unknown): boolean {
  if (!(err instanceof UpstreamError)) return true;
  if (err.kind === "http") return err.httpStatus !== undefined && err.httpStatus >= 400 && err.httpStatus < 500 && err.httpStatus !== 408;
  return err.kind === "rpc" && NOT_SENT_RPC_CODES.has(err.rpcCode);
}

export class SolanaRpcRelayExecutor implements RelayExecutor {
  /**
   * The newest slot that what this executor sends rests on: that of the last blockhash it was given and of the
   * last transaction it saw confirmed. An endpoint is many nodes, and one that has not reached this slot would
   * fail the preflight of a good transaction, because it does not know the blockhash or an account just created.
   */
  private restsOnSlot = 0;
  private readonly rpc: JsonRpcClient;
  private readonly programId?: string;
  private readonly epoch: number;
  private readonly signer?: OperatorSigner;
  private readonly feeOwner?: string;
  private readonly confirmOnChain: boolean;
  private readonly confirmTimeoutMs: number;
  private readonly priorityFeeLamports: bigint;
  private readonly refreshWitness?: LiveWitnessRefresher;
  private readonly autoCreateAtas: boolean;
  private readonly maxTxSize: number;
  private readonly maxAccountLocks: number;
  private readonly txVersion: 1 | 2;
  private readonly signerScheme: OperatorSignerScheme;
  /** `ProofBuf` / `ProofState` addresses of relays running in this instance; the sweep never closes them. */
  private readonly activeProofAccounts = new Set<string>();

  constructor(opts: {
    rpcUrl: string;
    programId?: string;
    epoch?: number;
    operatorSigner?: OperatorSigner;
    feeOwner?: string;
    fetch?: typeof fetch;
    rpcBudget?: UpstreamBudget;
    confirmOnChain?: boolean;
    confirmTimeoutMs?: number;
    priorityFeeLamports?: bigint;
    refreshWitness?: LiveWitnessRefresher;
    autoCreateAtas?: boolean;
    maxTxSize?: number;
    maxAccountLocks?: number;
    txVersion?: 1 | 2;
  }) {
    this.rpc = new JsonRpcClient({ url: opts.rpcUrl, fetch: opts.fetch, budget: opts.rpcBudget });
    this.programId = opts.programId;
    this.epoch = opts.epoch ?? 0;
    this.signer = opts.operatorSigner;
    this.feeOwner = opts.feeOwner ?? opts.operatorSigner?.publicKey;
    this.confirmOnChain = opts.confirmOnChain ?? true;
    this.confirmTimeoutMs = opts.confirmTimeoutMs ?? 45_000;
    this.priorityFeeLamports = opts.priorityFeeLamports ?? 1_000n;
    this.refreshWitness = opts.refreshWitness;
    this.autoCreateAtas = opts.autoCreateAtas ?? true;
    this.signerScheme = opts.operatorSigner?.scheme ?? "ed25519";
    this.maxTxSize = opts.maxTxSize ?? SOLANA_TX_V1_MAX_SIZE;
    this.maxAccountLocks =
      opts.maxAccountLocks ??
      (this.maxTxSize > SOLANA_TX_V1_MAX_SIZE ? SOLANA_TX_MAX_ACCOUNTS_SIMD_0743 : SOLANA_TX_V1_MAX_ACCOUNTS);
    this.txVersion = opts.txVersion ?? (this.signerScheme === "ml-dsa-44" ? 2 : 1);
    if (this.signerScheme === "ml-dsa-44" && this.maxTxSize < SOLANA_TX_SIZE_SIMD_0742) {
      throw new Error(
        `ML-DSA-44 operator signer (${ML_DSA_44_TYPED_SIG_LEN} B) requires maxTxSize >= ${SOLANA_TX_SIZE_SIMD_0742} B (got ${this.maxTxSize} B)`,
      );
    }
  }

  get isOperatorSigned(): boolean {
    return Boolean(this.signer && this.programId);
  }

  get operatorPublicKey(): string | undefined {
    return this.signer?.publicKey;
  }

  async getLatestBlockhash(): Promise<string> {
    return (await this.readLatestBlockhash()).blockhash;
  }

  /** The newest blockhash, the last block height at which a transaction with it can be in a block, and the slot of the answer. */
  private async readLatestBlockhash(): Promise<{ blockhash: string; lastValidBlockHeight?: number; slot?: number }> {
    const r = await this.rpc.call<{ context?: { slot?: unknown }; value?: { blockhash?: unknown; lastValidBlockHeight?: unknown } }>(
      "getLatestBlockhash",
      [{ commitment: "confirmed" }],
      { priority: "relay" },
    );
    const bh = r?.value?.blockhash;
    if (typeof bh !== "string") throw new UpstreamError({ upstream: "rpc", method: "getLatestBlockhash", kind: "malformed" });
    const slot = r.context?.slot;
    this.restsOn(slot);
    const lastValidBlockHeight = r.value?.lastValidBlockHeight;
    return {
      blockhash: bh,
      ...(isCount(lastValidBlockHeight) ? { lastValidBlockHeight } : {}),
      ...(isCount(slot) ? { slot } : {}),
    };
  }

  /** The blockhash a proof is uploaded with. Refuses when the node that gives it out is at a slot too late for the proof, whatever another one said before. */
  private async blockhashForUpload(plan: ParsedSettlementPlan): Promise<string> {
    const { blockhash, slot } = await this.readLatestBlockhash();
    if (slot !== undefined) this.refuseTooLate(plan, BigInt(slot));
    return blockhash;
  }

  async getSlot(priority: "public" | "relay" = "public"): Promise<bigint> {
    const slot = await this.rpc.call<unknown>("getSlot", [{ commitment: "confirmed" }], { priority });
    if (typeof slot !== "number" || !Number.isFinite(slot) || slot < 0) {
      throw new UpstreamError({ upstream: "rpc", method: "getSlot", kind: "malformed" });
    }
    return BigInt(Math.floor(slot));
  }

  async getOperatorBalanceLamports(priority: "public" | "relay" = "public"): Promise<bigint | undefined> {
    if (!this.signer) return undefined;
    const r = await this.rpc.call<{ value?: unknown }>(
      "getBalance",
      [this.signer.publicKey, { commitment: "confirmed" }],
      { priority },
    );
    if (typeof r?.value !== "number" || !Number.isFinite(r.value) || r.value < 0) {
      throw new UpstreamError({ upstream: "rpc", method: "getBalance", kind: "malformed" });
    }
    return BigInt(Math.trunc(r.value));
  }

  /** Reads at most `maxDataBytes` leading bytes of one account (`null` when it does not exist). */
  async getAccountInfo(address: string, opts?: { maxDataBytes?: number; priority?: "public" | "relay" }): Promise<RpcAccountHead | null> {
    const [head] = await readAccountHeads(this.rpc, [address], opts?.maxDataBytes ?? 0, { priority: opts?.priority ?? "public" });
    return head;
  }

  /** Existence probe (zero data bytes requested) for up to a few hundred addresses. */
  async findMissingAccounts(addresses: string[], priority: "public" | "relay" = "public"): Promise<string[]> {
    const missing: string[] = [];
    for (let off = 0; off < addresses.length; off += 100) {
      const batch = addresses.slice(off, off + 100);
      const infos = await readAccountHeads(this.rpc, batch, 0, { priority });
      for (let i = 0; i < batch.length; i++) {
        if (infos[i] === null) missing.push(batch[i]);
      }
    }
    return missing;
  }

  /**
   * Broadcasts a signed transaction with RPC preflight simulation. The signature string the RPC
   * returns is not used: callers track the transaction by the signature in the bytes they signed.
   */
  private restsOn(slot: unknown): void {
    if (typeof slot === "number" && Number.isSafeInteger(slot) && slot > this.restsOnSlot) this.restsOnSlot = slot;
  }

  /** A node that is behind `restsOnSlot` sends nothing and is waited for, a few seconds at most. */
  async sendRawTransaction(txBytes: Uint8Array): Promise<void> {
    const config = {
      encoding: "base64", skipPreflight: false, preflightCommitment: "confirmed", maxRetries: 5,
      ...(this.restsOnSlot > 0 ? { minContextSlot: this.restsOnSlot } : {}),
    };
    for (let attempt = 0; ; attempt++) {
      try {
        await this.rpc.call<unknown>("sendTransaction", [toB64(txBytes), config], { priority: "relay", timeoutMs: 20_000 });
        return;
      } catch (err) {
        if (!(err instanceof UpstreamError) || err.rpcCode !== NODE_BEHIND_CODE || attempt >= NODE_BEHIND_RETRIES) throw err;
        await pauseFor(NODE_BEHIND_PAUSE_MS);
      }
    }
  }

  private async readSignatureStatus(
    signature: string,
    priority: "public" | "relay",
    timeoutMs = 5_000,
  ): Promise<{ asOfSlot: unknown; seen: { slot: number; err: unknown; confirmed: boolean } | null }> {
    const r = await this.rpc.call<{ context?: { slot?: unknown }; value?: unknown }>(
      "getSignatureStatuses",
      [[signature], { searchTransactionHistory: true }],
      { priority, timeoutMs },
    );
    // Only an explicit `null` says that Solana does not know the signature, and only an explicit `err` how it ended.
    const st = Array.isArray(r?.value) && r.value.length === 1 ? (r.value[0] as { slot?: unknown; err?: unknown; confirmationStatus?: unknown } | null) : undefined;
    const asOfSlot = r?.context?.slot;
    if (st === null) return { asOfSlot, seen: null };
    if (typeof st !== "object" || !Number.isSafeInteger(st.slot) || (st.slot as number) < 0 || !(st.err === null || isTransactionError(st.err))) {
      throw new UpstreamError({ upstream: "rpc", method: "getSignatureStatuses", kind: "malformed" });
    }
    return {
      asOfSlot,
      seen: {
        slot: st.slot as number,
        err: st.err,
        confirmed: st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized",
      },
    };
  }

  /** How far the chain is that can no longer change: its block height, and the slot of that block. */
  private async readFinalizedHeight(): Promise<{ blockHeight: number; slot: number }> {
    const r = await this.rpc.call<{ blockHeight?: unknown; absoluteSlot?: unknown }>("getEpochInfo", [{ commitment: "finalized" }], { priority: "public" });
    if (!isCount(r?.blockHeight) || !isCount(r.absoluteSlot)) throw new UpstreamError({ upstream: "rpc", method: "getEpochInfo", kind: "malformed" });
    return { blockHeight: r.blockHeight, slot: r.absoluteSlot };
  }

  /**
   * Polls until `signature` is confirmed and returns its slot. Returns `undefined` only when on-chain
   * confirmation is disabled. Throws `OnChainFailureError` when the transaction landed and failed,
   * and `ConfirmationTimeoutError` when no confirmation was observed in time. It asks often at first,
   * when most transactions confirm, and then less and less. With `priority` `"public"` it stops as soon
   * as the gateway's RPC ceiling has no room for another look, and does not wait for an answer, or take one,
   * after `timeoutMs`.
   */
  async confirmSignature(
    signature: string,
    timeoutMs = this.confirmTimeoutMs,
    priority: "public" | "relay" = "relay",
  ): Promise<number | undefined> {
    if (!this.confirmOnChain) return undefined;
    const startedAt = Date.now();
    const deadline = startedAt + timeoutMs;
    let unanswered = true;
    while (Date.now() < deadline) {
      let st: Awaited<ReturnType<SolanaRpcRelayExecutor["readSignatureStatus"]>>["seen"] = null;
      try {
        ({ seen: st } = await this.readSignatureStatus(signature, priority, priority === "public" ? Math.max(1, Math.min(5_000, deadline - Date.now())) : undefined));
        unanswered = false;
      } catch (err) {
        if (priority === "public" && err instanceof GatewayHttpError) break;
        // Any other lookup that failed says nothing about the transaction.
      }
      if (priority === "public" && Date.now() > deadline) break;
      // Only a confirmed outcome counts, good or bad: a block that is merely processed can still be dropped.
      if (st?.confirmed) {
        this.restsOn(st.slot);
        if (st.err !== null) throw new OnChainFailureError(signature, extractProgramErrorCode(st.err));
        return st.slot;
      }
      const now = Date.now();
      const pause = Math.min(CONFIRM_POLL_MAX_MS, Math.max(CONFIRM_POLL_MS, (now - startedAt) / 6));
      await new Promise((res) => setTimeout(res, Math.max(0, Math.min(pause, deadline - now))));
    }
    throw new ConfirmationTimeoutError(signature, unanswered);
  }

  /**
   * The program that a transaction in a block failed in, as its log tells: see `programThatFailed`. `undefined` when
   * the log does not, or when Solana RPC keeps none; throws while it cannot be asked.
   */
  private async readFailedProgram(signature: string, priority: "public" | "relay"): Promise<string | undefined> {
    for (let look = 0; ; look++) {
      try {
        const tx = await this.rpc.call<{ meta?: { logMessages?: unknown } | null } | null>(
          "getTransaction",
          [signature, { encoding: "base64", commitment: "confirmed", maxSupportedTransactionVersion: this.txVersion }],
          { priority, maxBytes: TRANSACTION_READ_MAX_BYTES },
        );
        if (tx) return programThatFailed(tx.meta?.logMessages);
        // The status of a transaction is known a moment before the transaction itself.
        if (look >= LEDGER_LAG_WAITS) return undefined;
      } catch (err) {
        // The node keeps no transactions, or this one is too much to read: it will be the next time, too.
        if (err instanceof UpstreamError && (err.kind === "too_large" || (err.kind === "rpc" && err.rpcCode !== NODE_BEHIND_CODE))) return undefined;
        if (!isRpcOutage(err) || look >= LEDGER_LAG_WAITS) throw err;
      }
      await pauseFor(LEDGER_LAG_PAUSE_MS * 2 ** look);
    }
  }

  /**
   * The failure of a transaction that ran a program the client chose, with the program that raised the error. That
   * program can return any code, so none is taken for the Audren program's own unless `raisedByOf` says so.
   */
  private async attributed(failure: unknown): Promise<unknown> {
    if (!(failure instanceof OnChainFailureError) || !isAudrenProgramErrorCode(failure.programErrorCode)) return failure;
    const raisedBy = await this.readFailedProgram(failure.signature, "relay").catch(() => undefined);
    return new OnChainFailureError(failure.signature, failure.programErrorCode, raisedBy);
  }

  /**
   * What Solana says about a transaction. Of one it does not know, `expired` tells whether it can still land,
   * when its `lastValidBlockHeight` is given: it cannot once the chain has finalized a later block. Slots do
   * not tell, because not every slot has a block. Of one that failed with a code that a ledger which moved on explains,
   * the log has to tell that the Audren program raised it; when that cannot be asked, this throws, and nothing is decided.
   */
  async checkSignatureStatus(signature: string, lastValidBlockHeight?: number): Promise<SignatureOutcome> {
    let { seen: st } = await this.readSignatureStatus(signature, "public");
    if (!st) {
      if (lastValidBlockHeight === undefined) return { status: "not_found" };
      const finalized = await this.readFinalizedHeight();
      if (finalized.blockHeight <= lastValidBlockHeight) return { status: "not_found", expired: false };
      // It may have landed since the first look, but not after that block. A node that has yet to see the block cannot tell.
      const last = await this.readSignatureStatus(signature, "public");
      if (!last.seen) return { status: "not_found", expired: isCount(last.asOfSlot) && last.asOfSlot >= finalized.slot };
      st = last.seen;
    }
    if (st.confirmed && st.err !== null) {
      const programErrorCode = extractProgramErrorCode(st.err);
      const failed = { status: "failed", slot: st.slot } as const;
      if (!LEDGER_RACE_ERRORS.has(programErrorCode ?? 0)) return { ...failed, programErrorCode };
      const raisedBy = await this.readFailedProgram(signature, "public");
      if (raisedBy === undefined) return { ...failed, programErrorCode };
      // Solana's preflight had accepted it, with a witness and pages read from the ledger just before.
      return raisedBy === (this.programId ?? DEFAULT_PROGRAM_ID) ? { ...failed, programErrorCode, ledgerMoved: true } : failed;
    }
    if (st.confirmed) return { status: "confirmed", slot: st.slot };
    return { status: "submitted", slot: st.slot };
  }

  /** Sends a signed transaction, and tells `onSent` about it unless Solana certainly never got it. */
  private async broadcast(txBytes: Uint8Array, signature: string, onSent?: (signature: string) => void): Promise<void> {
    try {
      await this.sendRawTransaction(txBytes);
    } catch (err) {
      if (sendRefused(err)) throw err;
    }
    onSent?.(signature);
  }

  /** `onSigned` is waited for before the first byte is sent; when it throws, nothing is. */
  private async sendAndConfirm(
    instructions: CompiledIx[],
    computeUnitLimit: number,
    blockhash?: string,
    heapSize?: number,
    onSent?: (signature: string) => void,
    onSigned?: (signature: string, lastValidBlockHeight?: number) => Promise<void>,
  ): Promise<{ signature: string; slot?: number }> {
    if (!this.signer) throw new Error("Operator signer not configured");
    const { blockhash: bh, lastValidBlockHeight } = blockhash !== undefined ? { blockhash, lastValidBlockHeight: undefined } : await this.readLatestBlockhash();
    const { wire, signature } = compileAndSignV1Tx({
      signer: this.signer,
      recentBlockhash: bh,
      instructions,
      computeUnitLimit,
      priorityFeeLamports: this.priorityFeeLamports,
      heapSize,
      maxTxSize: this.maxTxSize,
      maxAccountLocks: this.maxAccountLocks,
      txVersion: this.txVersion,
    });
    await onSigned?.(signature, lastValidBlockHeight);
    await this.broadcast(wire, signature, onSent);
    return { signature, slot: await this.confirmSignature(signature) };
  }

  /**
   * Throws `422 TX_TOO_LARGE` unless the instructions fit one transaction. The account limit counts
   * the distinct keys of the compiled transaction; an instruction may reference a key more than once.
   */
  private assertFits(label: string, instructions: CompiledIx[], heapSize?: number): void {
    const fit = this.measure(instructions, heapSize);
    if (!fit.fits) {
      throw new GatewayHttpError(
        422,
        "TX_TOO_LARGE",
        `The ${label} transaction needs ${fit.wireLength} B / ${fit.accountCount} distinct accounts, above this gateway's ${this.maxTxSize} B / ${this.maxAccountLocks} account limit.`,
        { wireBytes: fit.wireLength, uniqueAccounts: fit.accountCount, maxTxSize: this.maxTxSize },
      );
    }
  }

  private measure(instructions: CompiledIx[], heapSize?: number): ReturnType<typeof measureV1TxSize> {
    return measureV1TxSize({
      feePayer: this.signer!.publicKey,
      instructions,
      priorityFeeLamports: this.priorityFeeLamports,
      heapSize,
      maxTxSize: this.maxTxSize,
      maxAccountLocks: this.maxAccountLocks,
      txVersion: this.txVersion,
      signerScheme: this.signerScheme,
    });
  }

  /**
   * Opens the ledger pages the router counted for this settlement. Like token accounts they travel
   * inside the settlement transaction, so their rent is never spent on a settlement that then fails.
   */
  private openPageIxs(pages: readonly LedgerPageRef[] | undefined): CompiledIx[] {
    if (!pages || !this.signer || !this.programId) return [];
    const { programId, epoch } = this;
    const payer = this.signer.publicKey;
    return pages.map((page) => openPageInstruction({ programId, epoch, payer, page }));
  }

  /**
   * Create instructions for exactly the token accounts the router found missing and priced for this
   * relay. The executor looks nothing up and adds nothing of its own: an account that was not priced
   * is never created here, so if one has gone missing since the router's check the settlement is
   * refused by Solana's preflight simulation instead of being paid for by the operator. Every create
   * instruction travels inside the settlement transaction that collects the fee; an account that
   * already exists by then makes its (idempotent) instruction a no-op.
   */
  private pricedAtaIxs(plan: ParsedSettlementPlan, createAtas: EnsureAtaSpec[] | undefined): CompiledIx[] {
    const specs = createAtas ?? [];
    if (specs.length === 0 || !this.signer) return [];
    if (!this.autoCreateAtas) {
      throw new GatewayHttpError(422, "ATA_REQUIRES_PRECREATION", "This gateway does not create token accounts (AUTO_CREATE_ATAS=false).");
    }
    if (specs.length > 4) throw new GatewayHttpError(400, "INVALID_REQUEST", "A relay creates at most 4 token accounts.");
    const settlementAccounts = new Set<string>([...plan.allowedRecipientOrTokenAccounts, ...plan.autoAtas.map((a) => a.ata)]);
    const ixs = new Map<string, CompiledIx>();
    for (const spec of specs) {
      const tokenProgram = spec.tokenProgram ?? SPL_TOKEN_PROGRAM_ID;
      // Token accounts are only created under SPL Token or Token-2022: any other "token program"
      // would receive the rent the operator pays for the new account.
      if (!isSupportedTokenProgram(tokenProgram)) {
        throw new GatewayHttpError(400, "INVALID_REQUEST", "A token account can only be created under SPL Token or Token-2022.");
      }
      const ata = deriveAssociatedTokenAddress(spec.owner, spec.mint, tokenProgram);
      if (!settlementAccounts.has(ata)) {
        throw new GatewayHttpError(400, "INVALID_REQUEST", "A token account to create is not an account of the settlement instruction.");
      }
      ixs.set(ata, buildCreateAtaIdempotentIx({ payer: this.signer.publicKey, ata, owner: spec.owner, mint: spec.mint, tokenProgram }));
    }
    return [...ixs.values()];
  }

  /** The leading `size` bytes of accounts of the Audren program; `null` for one that does not exist or is not the program's. */
  private async readProgramAccounts(addresses: string[], size: number, minContextSlot?: number): Promise<(Uint8Array | null)[]> {
    const heads = await readAccountHeads(this.rpc, addresses, size, { priority: "relay", minContextSlot });
    return heads.map((a) => (a && a.owner === this.programId ? a.data : null));
  }

  /** Where the ledger's next notes, memos and mails go, or `null` when Solana shows no pool there. Throws while Solana RPC cannot be asked. */
  private async readLedgerCursor(minContextSlot?: number): Promise<LedgerCursorState | null> {
    const programId = this.programId!;
    const { epoch } = this;
    try {
      const [poolData, configData] = await this.readProgramAccounts(
        [maspPoolPda(programId, epoch).address, poolConfigPda(programId, epoch).address],
        Math.max(MASP_POOL_SIZE, POOL_CONFIG_SIZE),
        minContextSlot,
      );
      if (!poolData || !configData) return null;
      const { nextSeq, nfCount, leafPageCount: leafPages } = parseMaspPool(poolData);
      const { activeMemoPage: memoPageSeq, activeCtPage: ctPageSeq } = parsePoolConfig(configData);
      const [nextLeaf, memo, nextMemo, ct, nextCt] = await this.readProgramAccounts(
        [
          ledgerPageRef(programId, epoch, "leaf", leafPages).address,
          ledgerPageRef(programId, epoch, "memo", memoPageSeq).address,
          ledgerPageRef(programId, epoch, "memo", memoPageSeq + 1).address,
          ledgerPageRef(programId, epoch, "ct", ctPageSeq).address,
          ledgerPageRef(programId, epoch, "ct", ctPageSeq + 1).address,
        ],
        MEMO_PAGE_COUNT_OFFSET + 2,
        minContextSlot,
      );
      return {
        nextSeq,
        nfCount,
        memoPageSeq,
        ctPageSeq,
        pages: {
          leafPages,
          nextLeafPageExists: nextLeaf !== null,
          activeMemoPageExists: memo !== null,
          nextMemoPageExists: nextMemo !== null,
          activeMemoCount: memo ? readU16Le(memo, MEMO_PAGE_COUNT_OFFSET) : 0,
          activeCtPageExists: ct !== null,
          nextCtPageExists: nextCt !== null,
        },
      };
    } catch (err) {
      if (isRpcOutage(err)) throw err;
      return null;
    }
  }

  /**
   * The ledger as it is now, as far as the settlement `plan` depends on it, and no older than `minContextSlot`.
   * `planned` are the pages the router counted for it.
   */
  private async readSettlementLedger(
    plan: ParsedSettlementPlan,
    settlementIxBytes: Uint8Array,
    planned: readonly LedgerPageRef[],
    minContextSlot?: number,
  ): Promise<SettlementLedger> {
    if (!this.refreshWitness) {
      const { imtWit1Start, imtWit1Len, imtWit2Len } = plan.offsets;
      const wit2Start = imtWit1Start + imtWit1Len;
      return {
        witnesses: [
          settlementIxBytes.subarray(imtWit1Start, wit2Start),
          ...(plan.is2In ? [settlementIxBytes.subarray(wit2Start, wit2Start + imtWit2Len)] : []),
        ],
        nfCount: 0,
        shards: new Map(),
        opens: planned,
      };
    }
    const appends = { nullifiers: 0, notes: plan.nOut, compactMemos: plan.compactMemos, mails: plan.kemCount, newShards: [] };
    const [witness, cursor] = await Promise.all([
      this.refreshWitness(nullifiersOf(plan), minContextSlot),
      plan.nOut + plan.compactMemos + plan.kemCount > 0 ? this.readLedgerCursor(minContextSlot) : null,
    ]);
    if (!cursor) return { ...witness, opens: planned };
    return {
      ...witness,
      pages: settlementPagesAt(plan, this.programId!, this.epoch, cursor),
      opens: ledgerOpensFor(this.programId!, this.epoch, appends, cursor).pages,
    };
  }

  /**
   * Has every ledger account that a settlement built against `ledger` is the first to need counted in the
   * relay's hold. What the callbacks throw, when the budget or the wallet has no room for one, is the answer
   * to the client. `counted` holds the addresses of the pages that are.
   */
  private async reserveOpens(params: VaultRelayParams, ledger: SettlementLedger, counted: Set<string>, cause?: unknown): Promise<void> {
    for (const page of ledger.opens) {
      if (counted.has(page.address)) continue;
      if (!params.reserveLedgerAccount) throw new LedgerContentionError(cause);
      await params.reserveLedgerAccount(ledgerPageAccount(page));
      counted.add(page.address);
    }
    if (this.refreshWitness) await params.onSettlementBuilt?.(ledger.nfCount);
  }

  /** The ledger accounts that a settlement built against `ledger` opens, or `undefined` when it was not read. */
  private accountsOpened(plan: ParsedSettlementPlan, ledger: SettlementLedger): string[] | undefined {
    if (!this.refreshWitness) return undefined;
    const nfPage = nullifierPageOpened(this.programId!, this.epoch, ledger.nfCount, plan.nf2 ? 2 : 1)?.address;
    return [
      ...ledger.opens.map((page) => page.address),
      ...(nfPage ? [nfPage] : []),
      ...[...ledger.shards].filter(([, shard]) => shard.claimed() === 0).map(([id]) => imtShardPda(this.programId!, this.epoch, id).address),
    ];
  }

  /**
   * The instructions that move what waits in the queues of `shards` into their trees, oldest first, as much as one
   * transaction holds, the longest queue first; nothing for one shorter than `from`. Spends that raced each other
   * leave nullifiers there, and a full queue takes no more.
   */
  private foldIxs(shards: SettlementLedger["shards"], from: number): { ixs: CompiledIx[]; computeUnits: number } {
    const ixs: CompiledIx[] = [];
    let folds = 0;
    for (const [shard, state] of [...shards].sort(([, a], [, b]) => b.pending.length - a.pending.length)) {
      if (state.pending.length < from) break;
      const witnesses = state.foldWitnesses(FOLDS_PER_TX - folds);
      const fold = (n: number): CompiledIx =>
        ixFoldNullifiers({ programId: this.programId!, epoch: this.epoch, shard, witnesses: witnesses.slice(0, n) });
      let n = witnesses.length;
      while (n > 0 && !this.measure([...ixs, fold(n)]).fits) n -= 1;
      if (n === 0) continue;
      ixs.push(fold(n));
      folds += n;
    }
    return { ixs, computeUnits: folds * CU_LIMITS.FOLD_NULLIFIERS };
  }

  /** Refuses a relay whose proof or swap ticket has expired at `slot`, or will have before the relay can finish. */
  private refuseTooLate(plan: ParsedSettlementPlan, slot: bigint): void {
    refuseExpiredProof(plan.validUntilSlot, slot);
    if (plan.ticketExpirySlot !== undefined && plan.ticketExpirySlot < slot + MIN_TICKET_LIFE_SLOTS) {
      throw new GatewayHttpError(
        422,
        "TICKET_EXPIRES_TOO_SOON",
        `This swap ticket expires at slot ${plan.ticketExpirySlot}, less than ${MIN_TICKET_LIFE_SLOTS} slots from now (${slot}), which is too short to upload its proof, open it and settle the swap. Nothing was sent and your funds are safe. Prepare the swap again with a later expiry.`,
        { currentSlot: slot.toString(), minExpirySlot: (slot + MIN_TICKET_LIFE_SLOTS).toString() },
      );
    }
  }

  /**
   * Refuses a settlement that is certain to fail for a reason its proof does not show: the limits and
   * the state of the vaults it goes through, the accounts of a swap, a proof or a swap ticket about to
   * expire, a fee account of this gateway that cannot be paid. Called before the first transaction, because
   * everything after that is paid for by the operator.
   */
  private async verifyCanSettle(
    label: string,
    plan: ParsedSettlementPlan,
    settlement: CompiledIx,
    createAtas: EnsureAtaSpec[] | undefined,
  ): Promise<void> {
    const flow = plan.vaultFlow;
    const { feeDest, feeMint, feeTokenProgram = SPL_TOKEN_PROGRAM_ID } = plan;
    const feeAccount = feeDest && feeMint && feeMint !== SYSTEM_PROGRAM_ID ? feeDest : undefined;
    const created = new Map(
      (createAtas ?? []).map(({ owner, mint, tokenProgram = SPL_TOKEN_PROGRAM_ID }) => [
        deriveAssociatedTokenAddress(owner, mint, tokenProgram),
        { owner, mint, tokenProgram },
      ]),
    );
    const addresses = [...new Set([...(flow ? vaultFlowAccounts(flow) : []), ...(feeAccount ? [feeAccount] : [])])];
    if (addresses.length === 0 && plan.validUntilSlot === undefined) return;
    const [slot, heads] = await Promise.all([
      this.getSlot("relay"),
      addresses.length > 0 ? readAccountHeads(this.rpc, addresses, Math.max(VAULT_FLOW_READ_BYTES, TOKEN_ACCOUNT_READ_BYTES), { priority: "relay" }) : [],
    ]);
    const accounts = new Map(addresses.map((address, i) => [address, heads[i]]));
    this.refuseTooLate(plan, slot);
    if (feeAccount) {
      const account = accounts.get(feeAccount);
      // One that the settlement was to create may be there by now, and then it is as it is.
      const absent = created.has(feeAccount) ? undefined : "does not exist";
      const why = account ? tokenAccountRefusal(account, { mint: feeMint!, tokenProgram: feeTokenProgram }) : absent;
      if (why !== undefined) throw feeAccountUnusable({ mint: feeMint!, feeAccount, why });
    }
    if (!flow) return;
    verifyVaultFlow({
      label,
      flow,
      programId: this.programId!,
      epoch: this.epoch,
      operator: this.signer!.publicKey,
      slot,
      accounts,
      named: settlement.keys.map((k) => k.pubkey),
      created,
    });
  }

  /**
   * Whether the ledger has gone on to other pages than the leaf and memo page a `0x0E SettleDefiEscrow` names, looked
   * at `looks` times at most; `undefined` when it cannot be read.
   */
  private async settlePagesMoved(accounts: readonly RelayAccountMeta[], looks: number): Promise<boolean | undefined> {
    for (let look = 1; ; look++) {
      const cursor = await this.readLedgerCursor(this.restsOnSlot).catch(() => null);
      const now = cursor && settlementPagesAt({ nOut: 1, compactMemos: 1, kemCount: 0 }, this.programId!, this.epoch, cursor).accounts;
      const moved = now?.some((page, i) => accounts[SETTLE_LEAF_PAGE_ACCOUNT_INDEX + i]?.pubkey !== page);
      if (moved || look >= looks) return moved;
      await pauseFor(LEDGER_LAG_PAUSE_MS * 2 ** (look - 1));
    }
  }

  /**
   * Sends the settlement of a relay whose proof is on Solana, and sends it again, built anew from the
   * ledger, while other settlements get there first: one that fills a leaf, memo, mail or nullifier page moves
   * its outputs to the next page, and many at once in the same `ImtShard` fill the shard's queue. When
   * `FOLD_FROM` or more wait there they are folded into the tree first, in a transaction of its own; the witnesses
   * stay valid through that.
   * It gives up when the program would no longer accept it, after `SETTLE_SENDS` sends or
   * `SETTLE_RETRY_MS`, or when one more that lands and fails would cost more than the relay's budget holds.
   *
   * The upload is paid for by now, so a read or a send that fails because of Solana RPC is repeated for as long.
   * What is read is never from before the transactions this gateway saw confirmed.
   */
  private async settle(p: {
    plan: ParsedSettlementPlan;
    params: VaultRelayParams;
    /** What the settlement is built against at first; read now when it is not given. */
    ledger?: SettlementLedger;
    /** Addresses of the ledger pages whose rent the relay's hold counts. */
    counted: Set<string>;
    build: (ledger: SettlementLedger) => CompiledIx;
    createAtaIxs: readonly CompiledIx[];
    computeUnits: (openPages: number) => number;
    /** Last slot at which the program accepts it, if there is one. */
    validUntil?: bigint;
    /** Transactions the relay sends to close its proof accounts when it fails. */
    closes: number;
    /** The transactions of the relay so far. */
    signatures: readonly string[];
    sent: (settles: boolean) => (signature: string) => void;
  }): Promise<{ signature: string; slot?: number }> {
    const { plan, params } = p;
    const planned = params.openPages ?? [];
    /** The router program of a swap runs inside `0x05`, and can end it with any error code. */
    const runsClientProgram = plan.discriminant === IX_TAG.ExecViaEscrowMasp;
    const paidBefore = p.signatures.length;
    /** Transactions sent here so far. One that Solana refuses in its preflight is none. */
    const paid = (): number => p.signatures.length - paidBefore;
    const paidLimit = Math.max(SETTLE_PAID_SENDS, (params.maxTxs ?? 0) - paidBefore - p.closes);
    const startedAt = Date.now();
    let ledger = p.ledger;
    /**
     * The last send that was refused in a way that a change of the ledger explains. `proven` tells that the
     * Audren program itself refused it.
     */
    let refused: { error: unknown; code: number; proven: boolean; witnesses: readonly Uint8Array[]; accounts: string; waited: boolean } | undefined;
    let sends = 0;
    let lags = 0;
    let outages = 0;
    /** Whether the shards' queues were already emptied for the next send. */
    let folded = false;
    /** Set once a fold, a ledger that moved or a failing Solana RPC has held up the settlement: a deadline that passes then is not the client's doing. */
    let delayed = false;
    const outOfTime = async (): Promise<boolean> =>
      Date.now() - startedAt > SETTLE_RETRY_MS ||
      (p.validUntil !== undefined && (await this.getSlot("relay").catch(() => 0n)) + LANDING_SLOTS > p.validUntil);
    const sitOut = async (outage: unknown): Promise<void> => {
      if (await outOfTime()) throw outage;
      delayed = true;
      await pauseFor(Math.min(RPC_OUTAGE_PAUSE_MAX_MS, LEDGER_LAG_PAUSE_MS * 2 ** outages));
      outages += 1;
    };

    for (;;) {
      if (!ledger) {
        try {
          ledger = await this.readSettlementLedger(plan, params.settlementIxBytes, planned, this.restsOnSlot);
        } catch (error) {
          // That the note is spent is an answer. Anything else says that there was none.
          if (!isRpcOutage(error) && !(error instanceof GatewayHttpError && error.status >= 500)) throw error;
          await sitOut(error);
          continue;
        }
      }
      const ix = p.build(ledger);
      const accounts = ix.keys.map((k) => k.pubkey).join();
      const folds = this.foldIxs(ledger.shards, refused?.code === ERR_NULLIFIER_QUEUE_FULL ? 1 : FOLD_FROM);
      // One paid transaction always stays for the settlement itself.
      const canFold = !folded && folds.ixs.length > 0 && paid() + 1 < paidLimit;
      if (refused && !refused.waited) {
        const { error, code, proven, witnesses } = refused;
        const shardRace = SHARD_RACE_ERRORS.has(code);
        const queueFull = code === ERR_NULLIFIER_QUEUE_FULL && (folded || folds.ixs.length > 0);
        const differs = shardRace
          ? (queueFull && (canFold || folded)) || ledger.witnesses.some((witness, i) => !bytesEqual(witness, witnesses[i]))
          : accounts !== refused.accounts;
        // Only a settlement that comes out different now is known to have been refused because the ledger moved,
        // or one that Solana's preflight had accepted before it landed. Where a client's program runs, both the
        // log and the ledger have to say so.
        const moved = runsClientProgram
          ? proven && (differs || queueFull)
          : shardRace || differs || (LEDGER_RACE_ERRORS.has(code) && signatureOf(error) !== undefined);
        delayed ||= moved;
        const ended = moved ? new LedgerContentionError(error) : error;
        if (!differs && (!proven || !LEDGER_RACE_ERRORS.has(code) || lags >= LEDGER_LAG_WAITS)) throw ended;
        if (sends >= SETTLE_SENDS || paid() >= paidLimit || (await outOfTime())) throw ended;
        if (!differs) {
          // The node that answered does not show the change yet.
          await pauseFor(LEDGER_LAG_PAUSE_MS * 2 ** lags);
          lags += 1;
          refused.waited = true;
          ledger = undefined;
          continue;
        }
        lags = 0;
      }

      // One that became necessary while the operator was already paying for the relay has to fit too, or nothing more is sent.
      await this.reserveOpens(params, ledger, p.counted, refused?.error);
      // Pages and token accounts are created in the settlement itself or not at all: their rent is never
      // spent on a settlement that then fails, and never in a transaction of its own.
      const ixs = [...this.openPageIxs(ledger.opens), ...p.createAtaIxs, ix];
      // It fitted before the upload, with witnesses as long as they were expected to get.
      if (!this.measure(ixs, SOLANA_TX_V1_ZK_HEAP_SIZE).fits) throw new LedgerContentionError(refused?.error);

      if (canFold) {
        folded = true;
        const done = await this.sendAndConfirm(folds.ixs, folds.computeUnits, undefined, undefined, p.sent(false)).then(() => true, () => false);
        // A witness lasts for `IMT_RING` claims, and those that waited when it was made count among them: one made now
        // lasts longer. When the fold fails, the settlement is sent all the same, as only a full queue keeps it out.
        if (done) {
          delayed = true;
          ledger = undefined;
          continue;
        }
      }
      const opens = this.accountsOpened(plan, ledger);
      try {
        return await this.sendAndConfirm(ixs, p.computeUnits(ledger.opens.length), undefined, SOLANA_TX_V1_ZK_HEAP_SIZE, p.sent(true), async (signature, lastValidBlockHeight) =>
          params.onSettlementSigned?.({ signature, lastValidBlockHeight, opens }),
        );
      } catch (failure) {
        if (signatureOf(failure) === undefined && isRpcOutage(failure)) {
          await sitOut(failure);
          ledger = undefined;
          continue;
        }
        sends += 1;
        const error = runsClientProgram ? await this.attributed(failure) : failure;
        const code = programErrorCodeOf(error);
        const raisedBy = raisedByOf(error);
        const proven = !runsClientProgram || raisedBy === this.programId;
        if (proven && delayed && code === ERR_EXPIRED) {
          throw new LedgerContentionError(error, plan.validUntilSlot ?? plan.ticketExpirySlot ? DEADLINE_PASSED : undefined);
        }
        const swapFailed = !proven && raisedBy !== undefined;
        if (!this.refreshWitness || code === undefined || !POSSIBLE_LEDGER_RACE_ERRORS.has(code) || swapFailed) throw error;
        refused = { error, code, proven, witnesses: ledger.witnesses, accounts, waited: false };
        ledger = undefined;
        folded = false;
      }
    }
  }

  async relayVault(params: VaultRelayParams): Promise<RelayResult> {
    if (!this.signer || !this.programId) {
      throw new GatewayHttpError(
        503,
        "RELAY_UNAVAILABLE",
        "This gateway holds no operator key and cannot relay Vault proofs. Submit directly on Solana (Direct Self-Pay) or use an operator-signed gateway.",
      );
    }
    if (!params.settlementAccounts || params.settlementAccounts.length === 0) {
      throw new GatewayHttpError(400, "INVALID_REQUEST", "settlementAccounts is required.");
    }

    // Special 1-TX path: `0x0E SettleDefiEscrow` (ZERO ZK proof, TX 2 of Heavy-DeFi Ticket!)
    if (
      params.kind === "heavy_settle" &&
      this.signer &&
      this.programId &&
      params.settlementAccounts &&
      params.settlementAccounts.length > 0 &&
      params.settlementIxBytes[0] === IX_TAG.SettleDefiEscrow
    ) {
      const op = this.signer.publicKey;
      const accs = params.settlementAccounts.map((a) => ({ ...a }));
      accs[0] = { pubkey: op, isSigner: true, isWritable: true };
      const settleIx: CompiledIx = { programId: this.programId, keys: accs, data: params.settlementIxBytes };
      const settleIxs = [...this.openPageIxs(params.openPages), settleIx];
      this.assertFits("0x0E SettleDefiEscrow", settleIxs);
      try {
        const res = await this.sendAndConfirm(
          settleIxs,
          resolveComputeUnitLimit(params.computeUnitLimit, MAX_COMPUTE_UNIT_LIMIT),
          undefined,
          undefined,
          (signature) => params.onBroadcast?.(signature, true),
          async (signature, lastValidBlockHeight) =>
            params.onSettlementSigned?.({ signature, lastValidBlockHeight, opens: (params.openPages ?? []).map((page) => page.address) }),
        );
        return {
          status: res.slot !== undefined ? "confirmed" : "submitted",
          signatures: [res.signature],
          finalSignature: res.signature,
          slot: res.slot,
          uploadTxCount: 0,
        };
      } catch (err) {
        if (err instanceof ConfirmationTimeoutError) {
          return {
            status: "submitted",
            signatures: [err.signature],
            finalSignature: err.signature,
            uploadTxCount: 0,
          };
        }
        // In mode 0 the router program of the swap runs inside.
        const error = settleIx.data[1] === 0 ? await this.attributed(err) : err;
        const code = settleIx.data[1] !== 0 || raisedByOf(error) === this.programId ? programErrorCodeOf(error) : undefined;
        if (code === ERR_ATTESTER_REQUIRED) {
          throw new GatewayHttpError(
            422,
            "DEPOSIT_ATTESTER_REQUIRED",
            "This swap cannot be settled through a gateway: every deposit of the token it pays out needs the signature of that vault's deposit attester. Your funds are safe in the swap's escrow. Send the settlement yourself with the attester's signature, or wait until the ticket expires, when the amount returns to your Vault.",
          );
        }
        const race = LEDGER_RACE_ERRORS.has(code ?? 0);
        if (
          POSSIBLE_LEDGER_RACE_ERRORS.has(code ?? 0) &&
          // Of one that Solana's preflight had accepted, nothing else explains it when the pages cannot be read.
          ((await this.settlePagesMoved(accs, race ? 1 + LEDGER_LAG_WAITS : 1)) ?? (race && signatureOf(error) !== undefined))
        ) {
          throw new LedgerContentionError(
            error,
            "Other payments moved the ledger on to a new page before this swap settled, so it was not completed. Your funds are safe in the swap's escrow. Refresh pool state (GET /v1/info), rebuild the settlement with the current pages and send it again; there is no need to wait.",
          );
        }
        throw error;
      }
    }

    // Operator-Signed 2-Stage Zero-Conjecture Resumable Spend (`0x09` full upload -> `0x13` TX A -> live IMT refresh -> `0x14` TX B w/ 100% rent refund!)
    if (
      params.kind === "resumable_spend" &&
      this.signer &&
      this.programId &&
      params.startIxBytes &&
      params.startAccounts &&
      params.startAccounts.length >= 7 &&
      params.settlementAccounts &&
      params.settlementAccounts.length >= 9
    ) {
      const pid = this.programId;
      const op = this.signer.publicKey;
      if (params.proofBytes.length === 0 || params.proofBytes.length > PROOF_ASM_CAP) {
        throw new GatewayHttpError(
          400,
          "FIELD_TOO_LARGE",
          `Proof length ${params.proofBytes.length} B must be within 1..${PROOF_ASM_CAP} B.`,
        );
      }
      const plan = parseSettlementPlan({
        kind: "resumable_spend",
        startIxBytes: params.startIxBytes,
        startAccounts: params.startAccounts,
        settlementIxBytes: params.settlementIxBytes,
        settlementAccounts: params.settlementAccounts,
        feeOwner: this.feeOwner,
        programId: pid,
        epoch: this.epoch,
      });
      const missingAtaIxs = this.pricedAtaIxs(plan, params.createAtas);
      const finishCu = resolveComputeUnitLimit(params.computeUnitLimit, CU_LIMIT_FINISH_RESUMABLE);
      const chunkBase = this.measure([
        {
          programId: pid,
          keys: [
            { pubkey: op, isSigner: true, isWritable: true },
            { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
            { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
          ],
          data: new Uint8Array(14),
        },
      ]);
      const maxChunk = Math.max(512, Math.min(MAX_PROOF_CHUNK_BYTES, this.maxTxSize - chunkBase.wireLength - 24));
      const { chunks } = planProofChunks(params.proofBytes, maxChunk, 0);
      const bufTotalLen = params.proofBytes.length;

      // The nonce of the `ProofBuf`, which is as random: so a sweep can tell which relay this account belongs to.
      const pstate = proofStatePda(pid, op, params.bufNonce);

      // TX A and TX B are sized before chunk 0 against the ledger as it is now: each witness at its
      // shard's current depth plus the one level it can gain before settlement, and a second
      // `NullifierPage` only when the active page is within this settlement's own appends of its
      // boundary. TX B is sized with every page and token account it creates, because those are only
      // ever sent inside TX B. A settlement that cannot fit is refused while refusing is still free.
      const sizing = await this.readSettlementLedger(plan, params.settlementIxBytes, params.openPages ?? []);
      const openPageIxs = this.openPageIxs(sizing.opens);
      const setupIxs = [...openPageIxs, ...missingAtaIxs];
      const startData = params.startIxBytes.slice();
      new DataView(startData.buffer, startData.byteOffset, startData.byteLength).setBigUint64(4, params.bufNonce, true);
      startData[12] = pstate.bump;
      // How long the `ProofState` lives is not part of the proof. The client's figure would let it expire
      // before the settlement, with the whole upload paid for; the user's own deadline is `validUntilSlot`.
      const clientTtl = readU64Le(startData, START_TTL_OFFSET);
      const ttlSlots = clientTtl > MIN_PROOF_STATE_TTL_SLOTS ? clientTtl : MIN_PROOF_STATE_TTL_SLOTS;
      new DataView(startData.buffer, startData.byteOffset, startData.byteLength).setBigUint64(START_TTL_OFFSET, ttlSlots, true);
      const startKeys = params.startAccounts.map((a) => ({ ...a }));
      startKeys[0] = { pubkey: op, isSigner: true, isWritable: true };
      startKeys[START_PROOF_BUF_ACCOUNT_INDEX] = { pubkey: params.bufferAddress, isSigner: false, isWritable: false };
      startKeys[START_PROOF_STATE_ACCOUNT_INDEX] = { pubkey: pstate.address, isSigner: false, isWritable: true };
      const buildFinish = (ledger: SettlementLedger): CompiledIx => {
        const { accounts, data } = spliceFreshFinishResumableIx({
          plan,
          programId: pid,
          epoch: this.epoch,
          baseIxBytes: params.settlementIxBytes,
          baseAccounts: params.settlementAccounts!,
          operator: op,
          proofStateAddress: pstate.address,
          proofBufAddress: params.bufferAddress,
          freshWitnesses: ledger.witnesses,
          freshNfCount: ledger.nfCount,
          pages: ledger.pages,
        });
        return { programId: pid, keys: accounts, data };
      };
      const worstFinishIx = buildFinish({
        ...sizing,
        witnesses: grownWitnesses(sizing, plan),
        nfCount: nfCountForSizing(sizing.nfCount, plan.is2In ? 2 : 1),
      });
      const startFit = this.measure([{ programId: pid, keys: startKeys, data: startData }], SOLANA_TX_V1_ZK_HEAP_SIZE);
      const finishAloneFit = this.measure([worstFinishIx], SOLANA_TX_V1_ZK_HEAP_SIZE);
      const finishFit = this.measure([...setupIxs, worstFinishIx], SOLANA_TX_V1_ZK_HEAP_SIZE);
      if (!startFit.fits || !finishAloneFit.fits) {
        const worst = !startFit.fits ? startFit : finishAloneFit;
        throw new GatewayHttpError(
          422,
          "TX_TOO_LARGE",
          `The ${!startFit.fits ? "0x13 StartResumableSpend" : "0x14 FinishResumableSpend"} transaction needs up to ${worst.wireLength} B / ${worst.accountCount} accounts, above this gateway's ${this.maxTxSize} B / ${this.maxAccountLocks} account limit.`,
          { wireBytes: worst.wireLength, uniqueAccounts: worst.accountCount, maxTxSize: this.maxTxSize },
        );
      }
      if (!finishFit.fits) throw this.setupDoesNotFit(finishFit, openPageIxs.length, missingAtaIxs.length);
      await this.verifyCanSettle("0x14 FinishResumableSpend", plan, worstFinishIx, params.createAtas);
      const counted = new Set((params.openPages ?? []).map((page) => page.address));
      await this.reserveOpens(params, sizing, counted);

      const signatures: string[] = [];
      const sent = (settles: boolean) => (signature: string) => {
        signatures.push(signature);
        params.onBroadcast?.(signature, settles);
      };
      let settlementSubmitted = false;
      this.activeProofAccounts.add(params.bufferAddress);
      this.activeProofAccounts.add(pstate.address);

      try {
        // Upload 100% of proof bytes to transient operator `ProofBuf` PDA
        const bhUpload = await this.blockhashForUpload(plan);
        for (let idx = 0; idx < chunks.length; idx++) {
          const ch = chunks[idx];
          const data09 = concat(
            new Uint8Array([IX_TAG.WriteProofChunk]),
            u64le(params.bufNonce),
            new Uint8Array([params.bufferBump]),
            u16le(ch.offset),
            u16le(bufTotalLen),
            ch.data,
          );
          await this.sendAndConfirm(
            [
              {
                programId: pid,
                keys: [
                  { pubkey: op, isSigner: true, isWritable: true },
                  { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
                  { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
                ],
                data: data09,
              },
            ],
            idx === 0 ? 60_000 : 30_000,
            bhUpload,
            undefined,
            sent(false),
          );
          if (idx === Math.min(chunks.length - 1, lastProofBufGrowth(bufTotalLen))) await params.onRentLocked?.("proof_buf");
        }

        // TX A: `0x13 StartResumableSpend` (verifies proof stage 1/2 up to checkpoint & writes `ProofState` PDA)
        const start = await this.sendAndConfirm(
          [{ programId: pid, keys: startKeys, data: startData }],
          CU_LIMIT_START_RESUMABLE,
          undefined,
          SOLANA_TX_V1_ZK_HEAP_SIZE,
          sent(false),
        );
        await params.onRentLocked?.("proof_state");

        // TX B: `0x14 FinishResumableSpend` (completes verification, inserts IMTs + NullifierPages, settles outputs, closes PDAs!),
        // built from the ledger as it is now that TX A has confirmed.
        const deadlines = [
          ...(start.slot !== undefined ? [BigInt(start.slot) + ttlSlots] : []),
          ...(plan.validUntilSlot !== undefined ? [plan.validUntilSlot] : []),
        ];
        settlementSubmitted = true;
        const finRes = await this.settle({
          plan,
          params,
          counted,
          build: buildFinish,
          createAtaIxs: missingAtaIxs,
          computeUnits: (openPages) =>
            Math.min(MAX_COMPUTE_UNIT_LIMIT, finishCu + missingAtaIxs.length * ATA_CREATE_COMPUTE_UNITS + openPages * OPEN_PAGE_COMPUTE_UNITS),
          validUntil: deadlines.length > 0 ? deadlines.reduce((a, b) => (a < b ? a : b)) : undefined,
          closes: 2,
          signatures,
          sent,
        });
        return {
          status: finRes.slot !== undefined ? "confirmed" : "submitted",
          signatures,
          finalSignature: finRes.signature,
          slot: finRes.slot,
          uploadTxCount: chunks.length,
        };
      } catch (err) {
        if (err instanceof ConfirmationTimeoutError && settlementSubmitted) {
          return {
            status: "submitted",
            signatures,
            finalSignature: err.signature,
            uploadTxCount: chunks.length,
          };
        }
        // Rent reclamation on failure or intermediate timeout; whatever this cannot close is left for
        // `sweepStaleProofAccounts`.
        // A first upload that Solana refused left nothing to close and cost nothing.
        if (signatures.length > chunks.length) await this.closeProofAccount(pid, pstate.address, IX_TAG.CloseProofState);
        if (signatures.length > 0) await this.closeProofAccount(pid, params.bufferAddress, IX_TAG.CloseProofBuf);
        throw err;
      } finally {
        this.activeProofAccounts.delete(params.bufferAddress);
        this.activeProofAccounts.delete(pstate.address);
      }
    }

    // Operator-signed adaptive `0x09 WriteProofChunk` upload, then one settlement transaction that
    // verifies the proof, pays the fee, and closes the `ProofBuf` with a full rent refund.
    if (params.kind === "heavy_settle" || params.kind === "resumable_spend") {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `kind="${params.kind}" does not match the supplied settlement instruction and accounts.`,
      );
    }
    const pid = this.programId;
    const op = this.signer.publicKey;
    const settleCu = resolveComputeUnitLimit(params.computeUnitLimit, MAX_COMPUTE_UNIT_LIMIT);
    if (params.proofBytes.length === 0 || params.proofBytes.length > PROOF_ASM_CAP) {
      throw new GatewayHttpError(
        400,
        "FIELD_TOO_LARGE",
        `Proof length ${params.proofBytes.length} B must be within 1..${PROOF_ASM_CAP} B.`,
      );
    }

    const plan = parseSettlementPlan({
      kind: params.kind,
      settlementIxBytes: params.settlementIxBytes,
      settlementAccounts: params.settlementAccounts,
      feeOwner: this.feeOwner,
      programId: pid,
      epoch: this.epoch,
    });

    const missingAtaIxs = this.pricedAtaIxs(plan, params.createAtas);
    const freshLedger = await this.readSettlementLedger(plan, params.settlementIxBytes, params.openPages ?? []);
    const openPageIxs = this.openPageIxs(freshLedger.opens);
    const setupIxs = [...openPageIxs, ...missingAtaIxs];
    const buildSettlement = (ledger: SettlementLedger, proofInlineTail: Uint8Array, viaBuffer: boolean): CompiledIx => {
      const { accounts, data } = spliceFreshSettlementIx({
        plan,
        programId: pid,
        epoch: this.epoch,
        baseIxBytes: params.settlementIxBytes,
        baseAccounts: params.settlementAccounts!,
        operator: op,
        freshWitnesses: ledger.witnesses,
        freshNfCount: ledger.nfCount,
        proofInlineTail,
        proofBuf: viaBuffer ? { address: params.bufferAddress, autoClose: true } : undefined,
        pages: ledger.pages,
      });
      return { programId: pid, keys: accounts, data };
    };

    // The settlement envelope (no inline proof bytes) is sized before chunk 0 is uploaded, with the
    // witness as long as it can get, so the inline proof tail planned here still fits after a fold and
    // if the shard grows while the chunks are being uploaded.
    const previewIx = buildSettlement({ ...freshLedger, witnesses: grownWitnesses(freshLedger, plan) }, new Uint8Array(0), true);
    const combinedBase = this.measure([...setupIxs, previewIx], SOLANA_TX_V1_ZK_HEAP_SIZE);
    const settleOnlyBase = this.measure([previewIx], SOLANA_TX_V1_ZK_HEAP_SIZE);
    if (!settleOnlyBase.fits) {
      throw new GatewayHttpError(
        422,
        "TX_TOO_LARGE",
        `The settlement transaction needs ${settleOnlyBase.wireLength} B / ${settleOnlyBase.accountCount} accounts, above this gateway's ${this.maxTxSize} B / ${this.maxAccountLocks} account limit.`,
      );
    }
    if (!combinedBase.fits) throw this.setupDoesNotFit(combinedBase, openPageIxs.length, missingAtaIxs.length);
    await this.verifyCanSettle("settlement", plan, previewIx, params.createAtas);
    // Room for the pages that can fill up in the meantime: the page after, and opening it.
    const rolloverBytes =
      (Number(plan.nOut > 1) + Number(plan.compactMemos > 1)) * PAGE_ACCOUNT_BYTES +
      (Number(plan.nOut > 0) + Number(plan.compactMemos > 0) + Number(plan.kemCount > 0)) * OPEN_PAGE_BYTES;
    const maxInlineTail = Math.max(0, this.maxTxSize - combinedBase.wireLength - 24 - rolloverBytes);

    const chunkBase = this.measure([
      {
        programId: pid,
        keys: [
          { pubkey: op, isSigner: true, isWritable: true },
          { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
          { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
        ],
        data: new Uint8Array(14),
      },
    ]);
    const maxChunk = Math.max(512, Math.min(MAX_PROOF_CHUNK_BYTES, this.maxTxSize - chunkBase.wireLength - 24));
    const { chunks, inlineTail: tail } = planProofChunks(params.proofBytes, maxChunk, maxInlineTail);
    const bufTotalLen = params.proofBytes.length - tail.length;
    const signatures: string[] = [];
    const sent = (settles: boolean) => (signature: string) => {
      signatures.push(signature);
      params.onBroadcast?.(signature, settles);
    };
    const viaBuffer = chunks.length > 0;
    const counted = new Set((params.openPages ?? []).map((page) => page.address));
    if (viaBuffer) await this.reserveOpens(params, freshLedger, counted);
    let settlementSubmitted = false;
    this.activeProofAccounts.add(params.bufferAddress);

    try {
      if (viaBuffer) {
        const bhUpload = await this.blockhashForUpload(plan);
        for (let idx = 0; idx < chunks.length; idx++) {
          const ch = chunks[idx];
          const data09 = concat(
            new Uint8Array([IX_TAG.WriteProofChunk]),
            u64le(params.bufNonce),
            new Uint8Array([params.bufferBump]),
            u16le(ch.offset),
            u16le(bufTotalLen),
            ch.data,
          );
          const ix09: CompiledIx = {
            programId: pid,
            keys: [
              { pubkey: op, isSigner: true, isWritable: true },
              { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
              { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
            ],
            data: data09,
          };
          await this.sendAndConfirm([ix09], idx === 0 ? 60_000 : 30_000, bhUpload, undefined, sent(false));
          if (idx === Math.min(chunks.length - 1, lastProofBufGrowth(bufTotalLen))) await params.onRentLocked?.("proof_buf");
        }
      }

      // Read again when chunks were uploaded: other settlements went on in the meantime.
      settlementSubmitted = true;
      const setRes = await this.settle({
        plan,
        params,
        counted,
        ledger: viaBuffer ? undefined : freshLedger,
        build: (ledger) => buildSettlement(ledger, tail, viaBuffer),
        createAtaIxs: missingAtaIxs,
        computeUnits: () => settleCu,
        validUntil: plan.validUntilSlot ?? plan.ticketExpirySlot,
        closes: viaBuffer ? 1 : 0,
        signatures,
        sent,
      });
      return {
        status: setRes.slot !== undefined ? "confirmed" : "submitted",
        signatures,
        finalSignature: setRes.signature,
        slot: setRes.slot,
        uploadTxCount: chunks.length,
      };
    } catch (err) {
      if (err instanceof ConfirmationTimeoutError && settlementSubmitted) {
        return {
          status: "submitted",
          signatures,
          finalSignature: err.signature,
          uploadTxCount: chunks.length,
        };
      }
      // Rent reclamation when settlement reverted or an upload chunk timed out; whatever this cannot
      // close is left for `sweepStaleProofAccounts`.
      // A first upload that Solana refused left nothing to close and cost nothing.
      if (viaBuffer && signatures.length > 0) await this.closeProofAccount(pid, params.bufferAddress, IX_TAG.CloseProofBuf);
      throw err;
    } finally {
      this.activeProofAccounts.delete(params.bufferAddress);
    }
  }

  /** The accounts a settlement creates are never sent in a transaction of their own, so one that has no room for them is refused. */
  private setupDoesNotFit(fit: ReturnType<typeof measureV1TxSize>, pages: number, atas: number): GatewayHttpError {
    const needs = [
      ...(atas > 0 ? [`${atas} token account${atas > 1 ? "s" : ""}`] : []),
      ...(pages > 0 ? [`${pages} new ledger page${pages > 1 ? "s" : ""}`] : []),
    ].join(" and ");
    return new GatewayHttpError(
      422,
      atas > 0 ? "ATA_REQUIRES_PRECREATION" : "TX_TOO_LARGE",
      `The settlement and the ${needs} it has to create do not fit one transaction (${fit.wireLength} B / ${fit.accountCount} accounts against ${this.maxTxSize} B / ${this.maxAccountLocks}). ${atas > 0 ? "Create the token account first" : "Retry once the ledger page is open"}, or submit directly on Solana (Direct Self-Pay).`,
      { wireBytes: fit.wireLength, uniqueAccounts: fit.accountCount, maxTxSize: this.maxTxSize },
    );
  }

  /** Closes one operator-owned proof account; returns the close signature, or `null` if it did not confirm. */
  private async closeProofAccount(pid: string, address: string, closeTag: number): Promise<string | null> {
    if (!this.signer) return null;
    try {
      const res = await this.sendAndConfirm(
        [
          {
            programId: pid,
            keys: [
              { pubkey: this.signer.publicKey, isSigner: true, isWritable: true },
              { pubkey: address, isSigner: false, isWritable: true },
            ],
            data: new Uint8Array([closeTag]),
          },
        ],
        30_000,
      );
      return res.signature;
    } catch {
      return null;
    }
  }

  private async listOperatorProofAccounts(
    pid: string,
    filters: unknown[],
    dataSlice = { offset: 0, length: 0 },
  ): Promise<{ address: string; data: Uint8Array }[]> {
    const r = await this.rpc.call<unknown>(
      "getProgramAccounts",
      [pid, { encoding: "base64", commitment: "confirmed", dataSlice, filters }],
      { priority: "relay", maxBytes: 512 * 1024, timeoutMs: 20_000 },
    );
    if (!Array.isArray(r)) throw new UpstreamError({ upstream: "rpc", method: "getProgramAccounts", kind: "malformed" });
    return r.flatMap((item: { pubkey?: unknown; account?: { data?: unknown } } | null) => {
      if (typeof item?.pubkey !== "string") return [];
      const data = Array.isArray(item.account?.data) ? item.account.data[0] : undefined;
      return [{ address: item.pubkey, data: typeof data === "string" ? base64ToBytes(data) : new Uint8Array() }];
    });
  }

  /**
   * Closes `ProofBuf` and `ProofState` accounts this operator funded that no relay is using any more,
   * returning their rent to the operator. `seen` remembers when a sweep first met each account; one
   * still there `staleAfterMs` later has outlived any relay and is closed. A relay that keeps the time of
   * its `ProofBuf` there itself has both of its accounts go by that (see `proofMetKey`). Nothing on Solana
   * is asked for its age: anyone can fill an address's history with transactions that mention it.
   */
  async sweepStaleProofAccounts(
    seen: GatewayCounterStore,
    opts?: { staleAfterMs?: number; maxAttempts?: number },
  ): Promise<ProofAccountSweepResult> {
    if (!this.signer || !this.programId) return { closed: [], kept: 0 };
    const pid = this.programId;
    const op = this.signer.publicKey;
    const staleAfterMs = Math.max(0, opts?.staleAfterMs ?? STALE_PROOF_ACCOUNT_MS);
    const maxAttempts = Math.max(1, Math.floor(opts?.maxAttempts ?? 8));
    const magic = (m: string) => base58Encode(UTF8.encode(m));

    const [bufs, states] = await Promise.all([
      this.listOperatorProofAccounts(pid, [
        { memcmp: { offset: 0, bytes: magic(MAGIC.PRF) } },
        { memcmp: { offset: 8, bytes: op } },
      ]),
      this.listOperatorProofAccounts(
        pid,
        [
          { dataSize: PROOF_STATE_SIZE },
          { memcmp: { offset: 0, bytes: magic(MAGIC.PROOF_STATE) } },
          { memcmp: { offset: 40, bytes: op } },
        ],
        { offset: PROOF_STATE_NONCE_OFFSET, length: 8 },
      ),
    ]);
    const candidates = [
      ...states.map(({ address, data }) => ({
        address,
        closeTag: IX_TAG.CloseProofState as number,
        buffer: data.length === 8 ? proofBufPda(pid, op, readU64Le(data, 0)).address : undefined,
      })),
      ...bufs.map(({ address }) => ({ address, closeTag: IX_TAG.CloseProofBuf as number, buffer: undefined })),
    ];

    const closed: string[] = [];
    let kept = 0;
    let attempts = 0;
    for (const c of candidates) {
      const now = Date.now();
      const own = await seen.get(proofMetKey(c.address));
      const ofRelay = own === 0 && c.buffer !== undefined ? await seen.get(proofMetKey(c.buffer)) : 0;
      const firstSeen = own || ofRelay || now;
      // Written again each time, so the memory lasts as long as the account does.
      if (ofRelay === 0) await seen.set(proofMetKey(c.address), firstSeen, PROOF_ACCOUNT_MEMORY_MS);
      const stale = now - firstSeen >= staleAfterMs && !this.activeProofAccounts.has(c.address);
      const tried = stale && attempts < maxAttempts;
      if (tried) attempts += 1;
      const signature = tried ? await this.closeProofAccount(pid, c.address, c.closeTag) : null;
      if (signature) {
        closed.push(signature);
        continue;
      }
      kept += 1;
      // One that did not close waits as long again, so that it cannot cost a fee at every sweep.
      if (tried) await seen.set(proofMetKey(c.address), Date.now(), PROOF_ACCOUNT_MEMORY_MS);
    }
    return { closed, kept };
  }

  /**
   * Relays one Spending Card instruction signed by the operator, or, on a gateway without an operator
   * key, forwards a client-signed transaction that invokes only the Audren program.
   */
  async relayCard(params: {
    serializedTxBytes: Uint8Array;
    accounts?: RelayAccountMeta[];
    computeUnitLimit?: number;
    createAtas?: EnsureAtaSpec[];
    onSettlementSigned?: SettlementRecorder;
    onBroadcast?: BroadcastListener;
  }): Promise<RelayResult> {
    const onSent = (signature: string) => params.onBroadcast?.(signature, true);
    if (!this.signer || !this.programId) {
      if (params.accounts && params.accounts.length > 0) {
        throw new GatewayHttpError(
          503,
          "RELAY_UNAVAILABLE",
          "This gateway holds no operator key; send a complete signed transaction as serializedTxBase64.",
        );
      }
      const tx = assertAudrenOnlyTransaction(params.serializedTxBytes, this.programId ?? DEFAULT_PROGRAM_ID);
      await params.onSettlementSigned?.({ signature: tx.signature });
      await this.broadcast(params.serializedTxBytes, tx.signature, onSent);
      try {
        // Nothing here rests on the outcome: the client signed the transaction and pays for it. So the look is
        // short and on the calls public routes share, and a payment that takes longer is reported as `submitted`.
        const slot = await this.confirmSignature(tx.signature, Math.min(PASSTHROUGH_CONFIRM_MS, this.confirmTimeoutMs), "public");
        return {
          status: slot !== undefined ? "confirmed" : "submitted",
          signatures: [tx.signature],
          finalSignature: tx.signature,
          slot,
        };
      } catch (err) {
        if (err instanceof ConfirmationTimeoutError) {
          return { status: "submitted", signatures: [tx.signature], finalSignature: tx.signature };
        }
        throw err;
      }
    }

    if (!params.accounts || params.accounts.length === 0) {
      throw new GatewayHttpError(
        400,
        "INVALID_REQUEST",
        "An operator-signed gateway relays card instructions (instructionBase64 with accounts), not pre-signed transactions.",
      );
    }
    if (params.serializedTxBytes.length === 0 || !VALID_CARD_RELAY_OPCODES.has(params.serializedTxBytes[0])) {
      throw new GatewayHttpError(
        400,
        "INVALID_CARD_INSTRUCTION",
        "Card relay only signs Audren Spending Card instructions (0x0F CardPay, 0x11 CardReclaim, 0x12 CardSwap).",
      );
    }
    const cu = resolveComputeUnitLimit(params.computeUnitLimit, CU_LIMIT_CARD);
    const op = this.signer.publicKey;
    const accs = params.accounts.map((a) => ({ ...a }));
    accs[0] = { pubkey: op, isSigner: true, isWritable: true };
    // Exactly the token accounts the router priced for this tap are created, inside the tap's own
    // transaction; nothing is looked up or added here.
    const cardAccounts = new Set(accs.map((a) => a.pubkey));
    const ataIxs: CompiledIx[] = [];
    for (const spec of params.createAtas ?? []) {
      const tokenProgram = spec.tokenProgram ?? SPL_TOKEN_PROGRAM_ID;
      const ata = isSupportedTokenProgram(tokenProgram) ? deriveAssociatedTokenAddress(spec.owner, spec.mint, tokenProgram) : null;
      if (!this.autoCreateAtas || (params.createAtas ?? []).length > 2 || !ata || !cardAccounts.has(ata)) {
        throw new GatewayHttpError(400, "INVALID_REQUEST", "A card relay creates at most two token accounts of the card instruction, under SPL Token or Token-2022.");
      }
      ataIxs.push(buildCreateAtaIdempotentIx({ payer: op, ata, owner: spec.owner, mint: spec.mint, tokenProgram }));
    }
    const cardIxs: CompiledIx[] = [...ataIxs, { programId: this.programId, keys: accs, data: params.serializedTxBytes }];
    this.assertFits("card", cardIxs);
    try {
      const res = await this.sendAndConfirm(cardIxs, Math.min(MAX_COMPUTE_UNIT_LIMIT, cu + ataIxs.length * ATA_CREATE_COMPUTE_UNITS), undefined, undefined, onSent, async (signature, lastValidBlockHeight) =>
        params.onSettlementSigned?.({ signature, lastValidBlockHeight }),
      );
      return {
        status: res.slot !== undefined ? "confirmed" : "submitted",
        signatures: [res.signature],
        finalSignature: res.signature,
        slot: res.slot,
      };
    } catch (err) {
      if (err instanceof ConfirmationTimeoutError) {
        return { status: "submitted", signatures: [err.signature], finalSignature: err.signature };
      }
      throw params.serializedTxBytes[0] === IX_TAG.CardSwap ? await this.attributed(err) : err;
    }
  }

  /** Opens one ledger page ahead of need and returns the transaction's signature. */
  async openLedgerPage(page: LedgerPageRef): Promise<string> {
    const { signature } = await this.sendAndConfirm(this.openPageIxs([page]), 2 * OPEN_PAGE_COMPUTE_UNITS);
    return signature;
  }

  /**
   * Swap tickets of the pool that expired unsettled, longest expired first. The answer of
   * `getProgramAccounts` carries each ticket's address and expiry slot only.
   *
   * Anyone can open tickets, so there can be more of them than one answer may hold. The listing is then
   * read in parts, by the first bytes of the nullifier each ticket is for, and a part that is still too
   * large in smaller ones. One call reads a bounded number of parts; when it did not get to the end it
   * returns `next`, the place where a later call with `from: next` goes on. `next` is a positive safe integer.
   * With `error`, the node answered none of the listings; `next` then leads to smaller parts, or past one that
   * has none.
   */
  async listExpiredSwapTickets(opts?: { from?: number }): Promise<{ slot: bigint; tickets: ExpiredSwapTicket[]; next?: number; error?: unknown }> {
    if (!this.programId) return { slot: 0n, tickets: [] };
    const startedAt = Date.now();
    const slot = await this.getSlot("relay");
    const tickets: ExpiredSwapTicket[] = [];
    let next: number[] | null = decodeTicketPart(opts?.from ?? 0);
    let answers = 0;
    let error: unknown;
    /** A part of full depth that was refused just before. */
    let refused: number[] | null = null;
    for (let calls = 0; next && calls < TICKET_LIST_CALLS && tickets.length < TICKET_LIST_MAX && Date.now() - startedAt < TICKET_LIST_MS; calls++) {
      const part: number[] = next;
      try {
        const listed = await this.listTicketsOf(part);
        answers += 1;
        refused = null;
        for (const ticket of listed) if (slot > ticket.expirySlot) tickets.push(ticket);
        next = ticketPartAfter(part);
      } catch (err) {
        error = err;
        if (answerTooLarge(err) && part.length < TICKET_PART_BYTES) {
          next = [...part, 0];
          continue;
        }
        // Nobody can fill a part of full depth, or two next to each other: then it is the node that refuses everything.
        // What was read counts, and the next look asks for the same again. One part alone keeps no look from what comes after it.
        if (refused || part.length < TICKET_PART_BYTES) {
          if (answers === 0) throw err;
          next = refused ?? part;
          break;
        }
        refused = part;
        next = ticketPartAfter(part);
      }
    }
    tickets.sort((a, b) => (a.expirySlot < b.expirySlot ? -1 : a.expirySlot > b.expirySlot ? 1 : 0));
    return { slot, tickets, ...(next ? { next: encodeTicketPart(next) } : {}), ...(answers === 0 ? { error } : {}) };
  }

  /** The tickets whose nullifier starts with `prefix`, expired or not. */
  private async listTicketsOf(prefix: readonly number[]): Promise<ExpiredSwapTicket[]> {
    const listed = await this.rpc.call<unknown>(
      "getProgramAccounts",
      [
        this.programId,
        {
          encoding: "base64",
          commitment: "confirmed",
          dataSlice: { offset: TICKET_EXPIRY_OFFSET, length: 8 },
          filters: [
            { dataSize: DEFI_TICKET_SIZE },
            { memcmp: { offset: 0, bytes: base58Encode(concat(UTF8.encode(MAGIC.TKT), u32le(this.epoch))) } },
            ...(prefix.length > 0 ? [{ memcmp: { offset: TICKET_NULLIFIER_OFFSET, bytes: base58Encode(new Uint8Array(prefix)) } }] : []),
          ],
        },
      ],
      { priority: "relay", maxBytes: 4 * 1024 * 1024, timeoutMs: 20_000 },
    );
    if (!Array.isArray(listed)) throw new UpstreamError({ upstream: "rpc", method: "getProgramAccounts", kind: "malformed" });
    const tickets: ExpiredSwapTicket[] = [];
    for (const item of listed as Array<{ pubkey?: unknown; account?: { data?: unknown } } | null>) {
      const b64 = Array.isArray(item?.account?.data) ? item.account.data[0] : undefined;
      if (typeof item?.pubkey !== "string" || typeof b64 !== "string") continue;
      const data = base64ToBytes(b64);
      if (data.length === 8) tickets.push({ address: item.pubkey, expirySlot: readU64Le(data, 0) });
    }
    return tickets;
  }

  /**
   * Refunds one expired swap (`0x0E` mode 1). The program sends the escrowed amount back to the pool's
   * vault as a note for the key the owner's proof fixed when the swap was opened, whoever signs this:
   * nothing in the transaction names a recipient. `null` when the ticket is no longer there.
   *
   * The note and its memo go to the ledger's current pages. One that is not open yet is opened in the same
   * transaction, so that its rent is spent only on a refund that succeeds. `reserveLedgerAccounts` counts
   * that rent first, or throws. It is called before every try with all that this one opens, which can be nothing
   * when somebody else has opened a page since the last.
   */
  async refundExpiredSwap(
    address: string,
    opts?: { reserveLedgerAccounts?: (accounts: readonly LedgerAccount[]) => Promise<void> },
  ): Promise<string | null> {
    for (let attempt = 1; ; attempt++) {
      try {
        return await this.sendRefund(address, opts?.reserveLedgerAccounts);
      } catch (err) {
        // Another settlement filled the page it names before it was sent: that costs nothing, and is not the ticket's fault.
        const raced = signatureOf(err) === undefined && LEDGER_RACE_ERRORS.has(programErrorCodeOf(err) ?? 0);
        if (!raced || attempt >= REFUND_SENDS) throw err;
      }
    }
  }

  private async sendRefund(
    address: string,
    reserveLedgerAccounts?: (accounts: readonly LedgerAccount[]) => Promise<void>,
  ): Promise<string | null> {
    const programId = this.programId!;
    const [ticketData] = await this.readProgramAccounts([address], DEFI_TICKET_SIZE);
    if (!ticketData) return null;
    const ticket = parseDefiTicket(ticketData);
    const cursor = await this.readLedgerCursor(this.restsOnSlot);
    if (!cursor) throw new UpstreamError({ upstream: "rpc", method: "getMultipleAccounts", kind: "malformed" });
    const [src, dst] = (await this.readProgramAccounts([ticket.srcVault, ticket.dstVault], ASSET_VAULT_SIZE)).map((data) => {
      if (!data) throw new UpstreamError({ upstream: "rpc", method: "getMultipleAccounts", kind: "malformed" });
      return parseAssetVault(data);
    });
    const ix = ixSettleDefiEscrow({
      programId,
      payer: this.signer!.publicKey,
      epoch: this.epoch,
      nf1: ticket.nf1,
      escrowSalt: ticket.escrowSalt,
      srcAssetId: src.assetId,
      srcMint: src.mintKey,
      srcTokProg: src.tokProgKey,
      escrowSrcAta: ticket.escrowSrcAta,
      escrowDstAta: ticket.escrowDstAta,
      dstAssetId: dst.assetId,
      dstMint: dst.mintKey,
      dstTokProg: dst.tokProgKey,
      liveNextSeq: cursor.nextSeq,
      refundLeftover: ticket.refundLeftover,
      memoPage1: cursor.memoPageSeq,
    });
    const opens = ledgerOpensFor(programId, this.epoch, { nullifiers: 0, notes: 1, compactMemos: 1, mails: 0, newShards: [] }, cursor);
    if (opens.pages.length > 0 && !reserveLedgerAccounts) throw new Error("The refund needs a ledger page that is not open yet.");
    await reserveLedgerAccounts?.(opens.accounts);
    const { signature } = await this.sendAndConfirm(
      [...this.openPageIxs(opens.pages), { programId: ix.programId, keys: ix.keys, data: ix.data }],
      REFUND_COMPUTE_UNITS + opens.pages.length * OPEN_PAGE_COMPUTE_UNITS,
    );
    return signature;
  }

  /** Pins the current roots in the `CheckpointRing`; `null` when nothing was sent because the pool's minimum interval has not passed yet. */
  async pinCheckpoint(): Promise<string | null> {
    try {
      const ix = ixPinCheckpoint({ programId: this.programId!, epoch: this.epoch });
      const { signature } = await this.sendAndConfirm([{ programId: ix.programId, keys: ix.keys, data: ix.data }], 30_000);
      return signature;
    } catch (err) {
      if (programErrorCodeOf(err) === ERR_CHECKPOINT_TOO_SOON && signatureOf(err) === undefined) return null;
      throw err;
    }
  }
}
