/**
 * Production Operator-Signed Solana Transaction v1 (`0x81`, `4,096 B`) & v2 (`0x82`, SIMD-0759)
 * Relay Executor, Adaptive `0x09 WriteProofChunk` / `0x0A CloseProofBuf` Pipeline, Live Depth-30
 * IMT Witness + `NullifierPage` Refresher, Atomic Auto-ATA Creator, and Page Pre-Opener.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import {
  computeDefiCtx,
  computeSpendCtx,
  computeTicketOpenCtx,
  DEFAULT_PROGRAM_ID,
  DEFI_REC_LEN,
  deriveAssetId,
  EXEC_EXT_FLAGS,
  EXEC_FLAGS,
  FINISH_FLAGS,
  IX_TAG,
  ixPinCheckpoint,
  nfPagePda,
  planProofChunks,
  PROOF_ASM_CAP,
  proofStatePda,
  sha256Slices,
  SPEND_EXT_FLAGS,
  SPEND_FLAGS,
  STEALTH_XWING_MAIL_LEN,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  TKT_FLAGS,
  type AssetIdKb,
} from "@audren-xyz/sdk";

const CU_LIMIT_START_RESUMABLE = 1_300_000;
const CU_LIMIT_FINISH_RESUMABLE = 950_000;
import type { PagePreopenAction, PreopenSubmitter } from "./gma-sync.js";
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
import { GatewayHttpError } from "./pool-and-policy.js";
import type { EnsureAtaSpec, RelayAccountMeta, RelayExecutor, RelayResult, RelayVaultParams } from "./router.js";

export const SOLANA_TX_V1_PREFIX = 0x81;
export const SOLANA_TX_V2_PREFIX = 0x82; // SIMD-0759 Typed Transaction Signers
export const SOLANA_TX_V1_MAX_SIZE = 4_096;
export const SOLANA_TX_SIZE_SIMD_0742 = 8_192; // Jan 2027 (SIMD-0742)
export const SOLANA_TX_SIZE_12KB = 12_288; // Feb 2027 (Anza PQ expressivity target)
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

function toB64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}

function fromB64(s: string): Uint8Array {
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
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
  readonly publicKeyBytes: Uint8Array;
  readonly scheme?: OperatorSignerScheme;
  readonly bump?: number;
  readonly schemePublicKeyBytes?: Uint8Array;
  readonly typedSignatureLength?: number;
  sign(message: Uint8Array): Uint8Array;
  signTyped?(message: Uint8Array): Uint8Array;
}

export function parseOperatorSecretKey(raw: string, scheme: OperatorSignerScheme = "ed25519"): OperatorSigner {
  const trimmed = raw.trim();
  let bytes: Uint8Array;
  if (trimmed.startsWith("[")) {
    bytes = new Uint8Array(JSON.parse(trimmed) as number[]);
  } else if (/^[0-9a-fA-F]{64,128}$/.test(trimmed)) {
    bytes = new Uint8Array(trimmed.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(trimmed.slice(i * 2, i * 2 + 2), 16);
  } else {
    bytes = base58Decode(trimmed);
  }
  if (bytes.length !== 32 && bytes.length !== 64) {
    throw new Error(`Invalid RELAYER_SECRET_KEY length ${bytes.length} (expected 32 or 64 bytes)`);
  }
  const seed = bytes.slice(0, 32);
  if (scheme === "ml-dsa-44") {
    const xi = sha256(concat(SIMD_0759_ML_DSA_44_DERIVE_PREFIX, seed));
    const { publicKey: pk, secretKey: sk } = ml_dsa44.keygen(xi);
    const pkHash = sha256(pk);
    const pda = findProgramAddress([SIMD_0759_TYPED_SIGNER_SEED, new Uint8Array([0x01]), pkHash], SYSTEM_PROGRAM_ID);
    const addrBytes = base58Decode(pda.address);
    return {
      scheme: "ml-dsa-44",
      publicKey: pda.address,
      publicKeyBytes: addrBytes,
      bump: pda.bump,
      schemePublicKeyBytes: pk,
      typedSignatureLength: ML_DSA_44_TYPED_SIG_LEN,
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
    publicKeyBytes: pub,
    bump: 0,
    schemePublicKeyBytes: pub,
    typedSignatureLength: ED25519_TYPED_SIG_LEN,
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
}): Uint8Array {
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
  return wire;
}

export const compileAndSignGatewayTx = compileAndSignV1Tx;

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
  pubTotal: bigint;
  pubAsset: AssetIdKb;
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
  nOut: number;
  kemCount: number;
  /** Optional user-set on-chain proof expiry slot (`validUntilSlot`) parsed from `0x04`, `0x05`, or `0x13`. */
  validUntilSlot?: bigint;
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
  /** Account indices for `nf_page1`, optional `nf_page2`, and optional `proof_buf`. */
  nfPage1AccIdx: number;
  hasNfPage2Acc: boolean;
  /** True only when `is2In` + `leaf_page2` possible + `rem === 2` (resolved cryptographically via `nfPagePda` in `spliceFreshSettlementIx`). */
  ambiguousLeaf2OrNf2?: boolean;
  hasProofBufAcc: boolean;
  autoAtas: Array<{ ata: string; owner: string; mint: string; tokenProgram: string; role: string }>;
  allowedRecipientOrTokenAccounts: Set<string>;
}

function isSupportedTokenProgram(pk?: string): boolean {
  return pk === SPL_TOKEN_PROGRAM_ID || pk === TOKEN_2022_PROGRAM_ID;
}

/**
 * Exact canonical wire decoder for Audren `0x04 SpendMasp`, `0x05 ExecViaEscrowMasp`,
 * and `0x0D OpenDefiEscrow`. Extracts fee amount/mint/dest, exact IMT/proof byte offsets,
 * `nf_page` account positions, and typed auto-ATAs BEFORE uploading chunk 0!
 */
const ZERO32 = new Uint8Array(32);
const UTF8 = new TextEncoder();
// Solana SystemProgram create_account CPI inside 0x09 WriteProofChunk caps initial allocation at 10,240 B (48 B header + 10,192 B data),
// and each subsequent resize() CPI caps growth at +10,240 B; capping every chunk at 10,192 B guarantees safety across 4 kB, 8 kB, 12 kB, and 32 kB txs!
const MAX_PROOF_CHUNK_BYTES = 10_192;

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
    const extFlags = s[3];
    if ((extFlags & ~0x3f) !== 0) {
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

    const nf1 = s.slice(21, 53);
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
      pos += 8;
    }
    let relayerFee = 0n;
    if (hasRelayerFee) {
      if (s.length < pos + 8) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 relayerFee.");
      relayerFee = readU64Le(s, pos);
      pos += 8;
    }
    if (is2In && s.length < pos + 32) {
      throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 nf2.");
    }
    const nf2 = is2In ? s.slice(pos, pos + 32) : undefined;
    if (is2In) pos += 32;
    const cmChg = hasChg && s.length >= pos + 32 ? s.slice(pos, pos + 32) : undefined;
    if (hasChg) {
      if (s.length < pos + 32) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 cmChg.");
      pos += 32;
    }
    const cmBob = hasBob && s.length >= pos + 32 ? s.slice(pos, pos + 32) : undefined;
    if (hasBob) {
      if (s.length < pos + 32) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 cmBob.");
      pos += 32;
    }
    const recipBytes = pubAmount > 0n ? (s.length >= pos + 32 ? s.slice(pos, pos + 32) : null) : ZERO32;
    if (pubAmount > 0n) {
      if (!recipBytes) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 recipient.");
      pos += 32;
    }
    const feeDestBytes = relayerFee > 0n ? (s.length >= pos + 32 ? s.slice(pos, pos + 32) : null) : ZERO32;
    if (relayerFee > 0n) {
      if (!feeDestBytes) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 feeDest.");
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
    if (hasBoundRelayer) {
      if (!boundRelayerBytes) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x13 boundRelayer.");
      pos += 32;
    }

    const finFlags = d[1];
    const hasMemoPage2 = (finFlags & FINISH_FLAGS.HAS_MEMO_PAGE2) !== 0;
    const imtWit1Len = readU16Le(d, 2);
    const imtWit2Len = readU16Le(d, 4);

    // 0x14 FinishResumableSpend account list:
    // [0..7]: payer, pool, root_hist, pool_cfg, proof_state, proof_buf, imt_shard1, system
    // [8?]: imt_shard2 (if is2In && nf2[0] !== nf1[0])
    let cur = 8;
    const sameShard = is2In && nf2 ? nf2[0] === nf1[0] : false;
    if (is2In && !sameShard) cur += 1;
    let feeMint: string | undefined;
    let feeDest: string | undefined;
    let feeTokenProgram: string | undefined;
    if (pubAmount + relayerFee > 0n && accs.length > cur + 1) {
      const maybeTokProg = accs[cur + 4]?.pubkey;
      const isSpl = isSupportedTokenProgram(maybeTokProg);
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
        if (isSpl && accs[cur]) allowedTargets.add(accs[cur].pubkey);
        cur += 1;
      }
      if (relayerFee > 0n) {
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
      pubAsset: pubTotal > 0n ? deriveAssetId(feeMint ?? SYSTEM_PROGRAM_ID) : [0, 0],
    };
    return {
      operation: isExit ? "exit" : "spend",
      discriminant: IX_TAG.FinishResumableSpend,
      suiteId,
      is2In,
      nf1,
      nf2,
      feeAmount: relayerFee,
      feeMint: relayerFee > 0n ? feeMint : undefined,
      feeDest: relayerFee > 0n ? feeDest : undefined,
      feeTokenProgram: relayerFee > 0n ? feeTokenProgram : undefined,
      nOut: (hasChg ? 1 : 0) + (hasBob ? 1 : 0),
      kemCount: hasBobXwing ? 1 : 0,
      ...(validUntilSlot !== undefined ? { validUntilSlot } : {}),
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
      hasNfPage2Acc,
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

    const proofInlineLen = readU16Le(d, 4);
    const nf1 = d.slice(6, 38);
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
      pos += 8;
    }
    let relayerFee = 0n;
    if (hasRelayerFee) {
      if (d.length < pos + 8) throw new GatewayHttpError(400, "INVALID_SETTLEMENT_IX", "Truncated 0x04 relayerFee.");
      relayerFee = readU64Le(d, pos);
      pos += 8;
    }
    const cmChg = hasChg && d.length >= pos + 32 ? d.slice(pos, pos + 32) : undefined;
    if (hasChg) pos += 32;
    const cmBob = hasBob && d.length >= pos + 32 ? d.slice(pos, pos + 32) : undefined;
    if (hasBob) pos += 32;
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
      boundRelayer = base58Encode(d.subarray(pos, pos + 32));
      pos += 32;
    }

    // Parse account list layout matching `program/src/spend.rs`
    let cur = 6;
    if (useCheckpoint) cur += 1;
    let feeMint: string | undefined;
    let feeDest: string | undefined;
    let feeTokenProgram: string | undefined;
    let assetVaultAcc: string | undefined;
    let recipientAcc: string | undefined;
    if (pubAmount + relayerFee > 0n && accs.length > cur + 1) {
      assetVaultAcc = accs[cur]?.pubkey;
      const maybeTokProg = accs[cur + 4]?.pubkey;
      const isSpl = isSupportedTokenProgram(maybeTokProg);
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
        if (isSpl && accs[cur]) allowedTargets.add(accs[cur].pubkey);
        cur += 1;
      }
      if (relayerFee > 0n) {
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
      pubAsset: pubTotal > 0n ? deriveAssetId(feeMint ?? SYSTEM_PROGRAM_ID) : [0, 0],
    };
    return {
      operation: isExit ? "exit" : "spend",
      discriminant: IX_TAG.SpendMasp,
      suiteId,
      is2In,
      nf1,
      feeAmount: relayerFee,
      feeMint: relayerFee > 0n ? feeMint : undefined,
      feeDest: relayerFee > 0n ? feeDest : undefined,
      feeTokenProgram: relayerFee > 0n ? feeTokenProgram : undefined,
      nOut: (hasChg ? 1 : 0) + (hasBob ? 1 : 0),
      kemCount: hasBobXwing ? 1 : 0,
      ...(validUntilSlot !== undefined ? { validUntilSlot } : {}),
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
      hasNfPage2Acc: false,
      hasProofBufAcc: proofInAcc,
      autoAtas,
      allowedRecipientOrTokenAccounts: allowedTargets,
    };
  }

  if (params.kind === "escrow" && d.length >= 72 && d[0] === IX_TAG.ExecViaEscrowMasp && accs.length >= 22) {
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
    const nRouter = d[5];
    const swapInAmount = readU64Le(d, 6);
    const relayerFee = readU64Le(d, 14);
    const minOut = readU64Le(d, 22);
    const routerIxLen = readU16Le(d, 30);
    const proofInlineLen = readU16Le(d, 32);
    const targetSeq = readU32Le(d, 34);
    const nf1 = d.slice(38, 70);
    const imtWit1Len = readU16Le(d, 70);

    let pos = 72;
    const cmChg = hasChg && d.length >= pos + 32 ? d.slice(pos, pos + 32) : undefined;
    if (hasChg) pos += 32;
    const recBundle = d.slice(pos, pos + DEFI_REC_LEN);
    pos += DEFI_REC_LEN;
    const imtWit1Start = pos;
    pos += imtWit1Len;
    const routerIxData = d.slice(pos, pos + routerIxLen);
    pos += routerIxLen;
    const proofInlineStart = pos;
    pos += proofInlineLen;
    let sb55: { viewTag: Uint8Array; backup55: Uint8Array } | undefined;
    if (hasSb55) {
      sb55 = { viewTag: d.slice(pos, pos + 3), backup55: d.slice(pos + 3, pos + 58) };
      pos += 58;
    }
    let boundRelayer: string | undefined;
    if (hasBoundRelayer) {
      boundRelayer = base58Encode(d.subarray(pos, pos + 32));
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
    if (!dstVault) {
      throw new GatewayHttpError(
        400,
        "INVALID_SETTLEMENT_IX",
        `0x05 ExecViaEscrowMasp missing required dstVault account at index ${cur} (got ${accs.length} accounts).`,
      );
    }
    const routerProg = accs[16].pubkey;
    const routerAccs = accs.slice(17, 17 + nRouter);
    const tailEnd = accs.length - (proofInAcc ? 1 : 0);
    const nfPage1AccIdx = Math.max(cur, tailEnd - 1);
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
        feeAta: feeDest,
        routerProg,
        routerIxData,
        routerAccs,
        sb55,
        boundRelayer,
        validUntilSlot,
      }),
      nf1,
      cmChg,
      hasChg,
      hasBob: false,
      pubTotal: swapInAmount + relayerFee,
      pubAsset: deriveAssetId(srcMint),
    };
    return {
      operation: "swap",
      discriminant: IX_TAG.ExecViaEscrowMasp,
      suiteId,
      is2In,
      nf1,
      feeAmount: relayerFee,
      feeMint: relayerFee > 0n ? srcMint : undefined,
      feeDest: relayerFee > 0n ? feeDest : undefined,
      feeTokenProgram: relayerFee > 0n ? srcTokProg : undefined,
      nOut: 1 + (hasChg ? 1 : 0) + (refundLeftover ? 1 : 0),
      kemCount: 0,
      ...(validUntilSlot !== undefined ? { validUntilSlot } : {}),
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
      hasNfPage2Acc: false,
      hasProofBufAcc: proofInAcc,
      autoAtas,
      allowedRecipientOrTokenAccounts: allowedTargets,
    };
  }

  if (params.kind === "heavy_open" && d.length >= 174 + DEFI_REC_LEN && d[0] === IX_TAG.OpenDefiEscrow && accs.length >= 17) {
    const suiteId = d[1];
    if (suiteId !== SUITE_1IN_UNION) {
      throw new GatewayHttpError(400, "INVALID_SUITE", `Unsupported suiteId ${suiteId} for 0x0D OpenDefiEscrow (expected 1 = SUITE_1IN_UNION).`);
    }
    const is2In = false;
    const flags = d[2];
    const proofInAcc = (flags & TKT_FLAGS.PROOF_IN_ACC) !== 0;
    const hasChg = (flags & TKT_FLAGS.HAS_CHG) !== 0;
    const hasSb55 = (flags & TKT_FLAGS.HAS_SB55) !== 0;
    const hasBoundRelayer = (flags & TKT_FLAGS.BOUND_RELAYER) !== 0;
    const useCheckpoint = (flags & TKT_FLAGS.USE_CHECKPOINT) !== 0;
    const nRouter = d[5];
    const targetSeq = readU32Le(d, 6);
    const swapInAmount = readU64Le(d, 10);
    const relayerFee = readU64Le(d, 18);
    const minOut = readU64Le(d, 26);
    const expirySlot = readU64Le(d, 34);
    const proofInlineLen = readU16Le(d, 42);
    const imtWit1Len = readU16Le(d, 44);
    const nf1 = d.slice(46, 78);
    const routerProg = base58Encode(d.subarray(78, 110));
    const routerIxHash = d.slice(110, 142);
    const routerAccsHash = d.slice(142, 174);
    const recBundle = d.slice(174, 174 + DEFI_REC_LEN);

    let pos = 174 + DEFI_REC_LEN;
    const cmChg = hasChg && d.length >= pos + 32 ? d.slice(pos, pos + 32) : undefined;
    if (hasChg) pos += 32;
    const imtWit1Start = pos;
    pos += imtWit1Len;
    const proofInlineStart = pos;
    pos += proofInlineLen;
    let sb55: { viewTag: Uint8Array; backup55: Uint8Array } | undefined;
    if (hasSb55 && d.length >= pos + 58) {
      sb55 = { viewTag: d.slice(pos, pos + 3), backup55: d.slice(pos + 3, pos + 58) };
      pos += 58;
    }
    let boundRelayer: string | undefined;
    if (hasBoundRelayer && d.length >= pos + 32) {
      boundRelayer = base58Encode(d.subarray(pos, pos + 32));
      pos += 32;
    }

    const srcMint = accs[10].pubkey;
    const srcTokProg = accs[11].pubkey;
    const escAuth = accs[12].pubkey;
    const escSrcAta = accs[13].pubkey;
    const escDstAta = accs[14]?.pubkey;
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
              feeAta: feeDest,
              routerProg,
              routerIxHash,
              routerAccsHash,
              sb55,
              boundRelayer,
            }),
            nf1,
            cmChg,
            hasChg,
            hasBob: false,
            pubTotal: swapInAmount + relayerFee,
            pubAsset: deriveAssetId(srcMint),
          }
        : undefined;
    return {
      operation: "heavy_swap",
      discriminant: IX_TAG.OpenDefiEscrow,
      suiteId,
      is2In,
      nf1,
      feeAmount: relayerFee,
      feeMint: relayerFee > 0n ? srcMint : undefined,
      feeDest: relayerFee > 0n ? feeDest : undefined,
      feeTokenProgram: relayerFee > 0n ? srcTokProg : undefined,
      nOut: hasChg ? 1 : 0,
      kemCount: 0,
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
      hasNfPage2Acc: false,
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

/**
 * Surgically splices fresh Depth-30 IMT witness(es) AND `proofInline` tail bytes into a settlement
 * instruction (`0x04` / `0x05` / `0x0D`), updating `flags`, `proofInlineLen`, `imtWit1Len`, `imtWit2Len`,
 * `nf_page` PDAs, and optional `proof_buf` account in one pure, zero-reprove operation!
 */
export function spliceFreshSettlementIx(params: {
  plan: ParsedSettlementPlan;
  programId: string;
  epoch: number;
  baseIxBytes: Uint8Array;
  baseAccounts: RelayAccountMeta[];
  operator: string;
  freshWit1: Uint8Array;
  freshWit2?: Uint8Array;
  freshNfCount: number;
  proofInlineTail: Uint8Array;
  proofBuf?: { address: string; autoClose: boolean };
}): { data: Uint8Array; accounts: RelayAccountMeta[] } {
  const { plan, baseIxBytes } = params;
  const o = plan.offsets;
  const w1 = params.freshWit1;
  const w2 = plan.is2In ? (params.freshWit2 ?? new Uint8Array(0)) : new Uint8Array(0);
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
  const pdv = new DataView(prefix.buffer, prefix.byteOffset, prefix.byteLength);
  pdv.setUint16(o.proofInlineLenOff, params.proofInlineTail.length, true);
  pdv.setUint16(o.imtWit1LenOff, w1.length, true);
  if (o.imtWit2LenOff !== undefined) {
    pdv.setUint16(o.imtWit2LenOff, w2.length, true);
  }

  const data = concat(prefix, w1, w2, middleGap, params.proofInlineTail, trailing);

  // Update accounts: payer=[0], fresh `nf_page1` (+ optional `nf_page2`), and optional `proof_buf` at the tail!
  // Resolve the rare 2-in + `leaf_page2`-possible + `rem === 2` case cryptographically via `nfPagePda`!
  const nfp1 = params.freshNfCount >>> 8;
  let nfStartIdx = plan.nfPage1AccIdx;
  if (plan.ambiguousLeaf2OrNf2 && nfStartIdx >= 1) {
    const tailEnd = params.baseAccounts.length - (plan.hasProofBufAcc ? 1 : 0);
    if (tailEnd >= 2) {
      const cand1 = params.baseAccounts[tailEnd - 2]?.pubkey;
      const cand2 = params.baseAccounts[tailEnd - 1]?.pubkey;
      const minPage = Math.max(0, nfp1 - 8);
      const maxPage = nfp1 + 8;
      for (let p = minPage; p <= maxPage; p++) {
        if (
          cand1 === nfPagePda(params.programId, params.epoch, p).address &&
          cand2 === nfPagePda(params.programId, params.epoch, p + 1).address
        ) {
          nfStartIdx = tailEnd - 2;
          break;
        }
      }
    }
  }
  const beforeNf = params.baseAccounts.slice(0, nfStartIdx).map((a) => ({ ...a }));
  beforeNf[0] = { pubkey: params.operator, isSigner: true, isWritable: true };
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
 * Surgically splices fresh Depth-30 IMT witness(es), operator `ProofState` & `ProofBuf`, and fresh
 * `NullifierPage` PDA(s) into `0x14 FinishResumableSpend` right after TX A (`0x13`) confirms!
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
  proofStateAccountIndex?: number;
  freshWit1: Uint8Array;
  freshWit2?: Uint8Array;
  freshNfCount: number;
}): { data: Uint8Array; accounts: RelayAccountMeta[] } {
  const { plan, baseIxBytes } = params;
  const o = plan.offsets;
  const w1 = params.freshWit1;
  const w2 = plan.is2In ? (params.freshWit2 ?? new Uint8Array(0)) : new Uint8Array(0);
  const trailingMemos = baseIxBytes.subarray(o.imtWit1Start + o.imtWit1Len + o.imtWit2Len);
  const finFlags = (baseIxBytes[1] ?? 0) | FINISH_FLAGS.AUTO_CLOSE_PROOF;
  const data = concat(
    new Uint8Array([IX_TAG.FinishResumableSpend, finFlags]),
    u16le(w1.length),
    u16le(w2.length),
    w1,
    w2,
    trailingMemos,
  );

  const nfp1 = params.freshNfCount >>> 8;
  let nfStartIdx = plan.nfPage1AccIdx;
  if (plan.ambiguousLeaf2OrNf2 && nfStartIdx >= 1) {
    const tailEnd = params.baseAccounts.length;
    if (tailEnd >= 2) {
      const cand1 = params.baseAccounts[tailEnd - 2]?.pubkey;
      const cand2 = params.baseAccounts[tailEnd - 1]?.pubkey;
      const minPage = Math.max(0, nfp1 - 8);
      const maxPage = nfp1 + 8;
      for (let p = minPage; p <= maxPage; p++) {
        if (
          cand1 === nfPagePda(params.programId, params.epoch, p).address &&
          cand2 === nfPagePda(params.programId, params.epoch, p + 1).address
        ) {
          nfStartIdx = tailEnd - 2;
          break;
        }
      }
    }
  }
  const beforeNf = params.baseAccounts.slice(0, nfStartIdx).map((a) => ({ ...a }));
  beforeNf[0] = { pubkey: params.operator, isSigner: true, isWritable: true };
  const psIdx = params.proofStateAccountIndex ?? 4;
  if (psIdx < beforeNf.length) {
    beforeNf[psIdx] = { pubkey: params.proofStateAddress, isSigner: false, isWritable: true };
  }
  if (5 < beforeNf.length) {
    beforeNf[5] = { pubkey: params.proofBufAddress, isSigner: false, isWritable: true };
  }
  const accounts: RelayAccountMeta[] = [
    ...beforeNf,
    { pubkey: nfPagePda(params.programId, params.epoch, nfp1).address, isSigner: false, isWritable: true },
  ];
  if (plan.is2In && (params.freshNfCount & 255) === 255) {
    accounts.push({ pubkey: nfPagePda(params.programId, params.epoch, nfp1 + 1).address, isSigner: false, isWritable: true });
  }
  return { data, accounts };
}

export type VaultTxCompiler = (params: RelayVaultParams) => Promise<Uint8Array[]>;
export type LiveWitnessRefresher = (
  nf1: Uint8Array,
  nf2?: Uint8Array,
) => Promise<{ wit1: Uint8Array; wit2?: Uint8Array; nfCount: number }>;

export class ConfirmationTimeoutError extends Error {
  readonly signature: string;
  constructor(signature: string, message: string) {
    super(message);
    this.name = "ConfirmationTimeoutError";
    this.signature = signature;
  }
}

export class SolanaRpcRelayExecutor implements RelayExecutor {
  private readonly rpcUrl: string;
  private readonly programId?: string;
  private readonly epoch: number;
  private readonly signer?: OperatorSigner;
  private readonly feeOwner?: string;
  private readonly fetchImpl: typeof fetch;
  private readonly compileVaultTxs?: VaultTxCompiler;
  private readonly confirmOnChain: boolean;
  private readonly confirmTimeoutMs: number;
  private readonly priorityFeeLamports: bigint;
  private readonly refreshWitness?: LiveWitnessRefresher;
  private readonly autoCreateAtas: boolean;
  private readonly maxTxSize: number;
  private readonly maxAccountLocks: number;
  private readonly txVersion: 1 | 2;
  private readonly signerScheme: OperatorSignerScheme;
  private readonly existingAtasCache = new Set<string>();

  constructor(opts: {
    rpcUrl: string;
    programId?: string;
    epoch?: number;
    operatorSigner?: OperatorSigner;
    feeOwner?: string;
    fetch?: typeof fetch;
    compileVaultTxs?: VaultTxCompiler;
    confirmOnChain?: boolean;
    confirmTimeoutMs?: number;
    priorityFeeLamports?: bigint;
    refreshWitness?: LiveWitnessRefresher;
    autoCreateAtas?: boolean;
    maxTxSize?: number;
    maxAccountLocks?: number;
    txVersion?: 1 | 2;
  }) {
    this.rpcUrl = opts.rpcUrl;
    this.programId = opts.programId;
    this.epoch = opts.epoch ?? 0;
    this.signer = opts.operatorSigner;
    this.feeOwner = opts.feeOwner ?? opts.operatorSigner?.publicKey;
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.compileVaultTxs = opts.compileVaultTxs;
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

  private async rpcCall<T>(method: string, params: unknown[]): Promise<T> {
    const resp = await this.fetchImpl(this.rpcUrl, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
    });
    if (!resp.ok) throw new Error(`RPC ${method} HTTP ${resp.status}`);
    const j = (await resp.json()) as { result?: T; error?: { message?: string } };
    if (j.error) throw new Error(j.error.message ?? `RPC ${method} error`);
    return j.result as T;
  }

  async getLatestBlockhash(): Promise<string> {
    const r = await this.rpcCall<{ value: { blockhash: string } }>("getLatestBlockhash", [
      { commitment: "confirmed" },
    ]);
    return r.value.blockhash;
  }

  async getSlot(): Promise<bigint> {
    const slot = await this.rpcCall<number>("getSlot", [{ commitment: "confirmed" }]);
    if (typeof slot !== "number" || !Number.isFinite(slot) || slot < 0) {
      throw new Error("RPC getSlot returned invalid slot");
    }
    return BigInt(Math.floor(slot));
  }

  async getMultipleAccountsRaw(
    addresses: string[],
  ): Promise<Array<{ owner: string; lamports: bigint; data: Uint8Array } | null>> {
    if (addresses.length === 0) return [];
    const r = await this.rpcCall<{
      value: Array<{ owner: string; lamports: number; data: [string, string] } | null>;
    }>("getMultipleAccounts", [addresses, { encoding: "base64", commitment: "confirmed" }]);
    const vals = r?.value ?? [];
    if (vals.length !== addresses.length) {
      throw new Error(`RPC getMultipleAccounts returned ${vals.length} entries for ${addresses.length} keys`);
    }
    return vals.map((v) => (v ? { owner: v.owner, lamports: BigInt(v.lamports), data: fromB64(v.data[0]) } : null));
  }

  async getOperatorBalanceLamports(): Promise<bigint | undefined> {
    if (!this.signer) return undefined;
    const r = await this.rpcCall<{ value: number }>("getBalance", [
      this.signer.publicKey,
      { commitment: "confirmed" },
    ]);
    if (typeof r?.value !== "number" || !Number.isFinite(r.value) || r.value < 0) {
      throw new Error("RPC getBalance returned invalid operator balance");
    }
    return BigInt(r.value);
  }

  async getAccountInfo(address: string): Promise<{ owner: string; lamports: bigint; data: Uint8Array } | null> {
    const res = await this.getMultipleAccountsRaw([address]);
    return res[0] ?? null;
  }

  async findMissingAccounts(addresses: string[]): Promise<string[]> {
    if (addresses.length === 0) return [];
    const missing: string[] = [];
    for (let off = 0; off < addresses.length; off += 100) {
      const batch = addresses.slice(off, off + 100);
      const infos = await this.getMultipleAccountsRaw(batch);
      for (let i = 0; i < batch.length; i++) {
        if (infos[i] === null) {
          this.existingAtasCache.delete(batch[i]);
          missing.push(batch[i]);
        }
      }
    }
    return missing;
  }

  async sendRawTransaction(txBytes: Uint8Array): Promise<string> {
    return this.rpcCall<string>("sendTransaction", [
      toB64(txBytes),
      { encoding: "base64", skipPreflight: false, preflightCommitment: "confirmed", maxRetries: 5 },
    ]);
  }

  async confirmSignature(signature: string, timeoutMs = this.confirmTimeoutMs): Promise<number | undefined> {
    if (!this.confirmOnChain) return undefined;
    const deadline = Date.now() + timeoutMs;
    let lastErr: Error | null = null;
    while (Date.now() < deadline) {
      try {
        const r = await this.rpcCall<{
          value: Array<{ slot: number; err: unknown; confirmationStatus?: string } | null>;
        }>("getSignatureStatuses", [[signature], { searchTransactionHistory: true }]);
        lastErr = null;
        const st = r?.value?.[0];
        if (st) {
          if (st.err) throw new Error(`Transaction ${signature} failed on-chain: ${JSON.stringify(st.err)}`);
          if (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized") return st.slot;
        }
      } catch (err) {
        const e = err instanceof Error ? err : new Error(String(err));
        if (e.message.includes("failed on-chain")) throw e;
        lastErr = e;
      }
      await new Promise((res) => setTimeout(res, 700));
    }
    throw new ConfirmationTimeoutError(
      signature,
      `Transaction ${signature} confirmation timed out${lastErr ? ` (last RPC error: ${lastErr.message})` : ""}`,
    );
  }

  async checkSignatureStatus(
    signature: string,
  ): Promise<{ status: "confirmed" | "failed" | "submitted"; slot?: number; error?: string }> {
    const r = await this.rpcCall<{
      value: Array<{ slot: number; err: unknown; confirmationStatus?: string } | null>;
    }>("getSignatureStatuses", [[signature], { searchTransactionHistory: true }]);
    const st = r?.value?.[0];
    if (!st) return { status: "submitted" };
    if (st.err) {
      return {
        status: "failed",
        slot: st.slot,
        error: `Transaction ${signature} failed on-chain: ${JSON.stringify(st.err)}`,
      };
    }
    if (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized") {
      return { status: "confirmed", slot: st.slot };
    }
    return { status: "submitted", slot: st.slot };
  }

  private async sendAndConfirm(
    instructions: CompiledIx[],
    computeUnitLimit: number,
    blockhash?: string,
    heapSize?: number,
  ): Promise<{ signature: string; slot?: number }> {
    if (!this.signer) throw new Error("Operator signer not configured");
    const bh = blockhash ?? (await this.getLatestBlockhash());
    const wire = compileAndSignV1Tx({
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
    const signature = await this.sendRawTransaction(wire);
    try {
      const slot = await this.confirmSignature(signature);
      return { signature, slot };
    } catch (err) {
      if (err && typeof err === "object") {
        (err as { broadcastCount?: number }).broadcastCount = Math.max(
          1,
          (err as { broadcastCount?: number }).broadcastCount ?? 0,
        );
      }
      throw err;
    }
  }

  private async resolveMissingAtaIxs(params: {
    plan: ParsedSettlementPlan;
    callerEnsureAtas?: EnsureAtaSpec[];
  }): Promise<CompiledIx[]> {
    if (!this.autoCreateAtas || !this.signer) return [];
    const candidates = new Map<string, { ata: string; owner: string; mint: string; tokenProgram: string }>();
    for (const a of params.plan.autoAtas) candidates.set(a.ata, a);
    for (const spec of (params.callerEnsureAtas ?? []).slice(0, 4)) {
      if (!spec?.owner || !spec?.mint) continue;
      const tp = spec.tokenProgram ?? SPL_TOKEN_PROGRAM_ID;
      if (!isSupportedTokenProgram(tp)) continue;
      const derived = deriveAssociatedTokenAddress(spec.owner, spec.mint, tp);
      if (!params.plan.allowedRecipientOrTokenAccounts.has(derived)) continue;
      if (!candidates.has(derived) && candidates.size < 4) {
        candidates.set(derived, { ata: derived, owner: spec.owner, mint: spec.mint, tokenProgram: tp });
      }
    }
    const toCheck = Array.from(candidates.values()).filter((c) => !this.existingAtasCache.has(c.ata));
    if (toCheck.length === 0) return [];
    const infos = await this.getMultipleAccountsRaw(toCheck.map((c) => c.ata));
    const missingIxs: CompiledIx[] = [];
    for (let i = 0; i < toCheck.length; i++) {
      const c = toCheck[i];
      if (infos[i] !== null) this.existingAtasCache.add(c.ata);
      else {
        missingIxs.push(
          buildCreateAtaIdempotentIx({
            payer: this.signer.publicKey,
            ata: c.ata,
            owner: c.owner,
            mint: c.mint,
            tokenProgram: c.tokenProgram,
          }),
        );
      }
    }
    return missingIxs;
  }

  async relayVault(params: RelayVaultParams): Promise<RelayResult> {
    if (this.compileVaultTxs) {
      const txs = await this.compileVaultTxs(params);
      const signatures: string[] = [];
      let lastSlot: number | undefined;
      for (const tx of txs) {
        const sig = await this.sendRawTransaction(tx);
        lastSlot = await this.confirmSignature(sig);
        signatures.push(sig);
      }
      return {
        status: lastSlot !== undefined ? "confirmed" : "submitted",
        signatures,
        finalSignature: signatures[signatures.length - 1],
        slot: lastSlot,
        uploadTxCount: Math.max(0, signatures.length - 1),
      };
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
      try {
        const res = await this.sendAndConfirm(
          [{ programId: this.programId, keys: accs, data: params.settlementIxBytes }],
          params.computeUnitLimit ?? 1_400_000,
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
        throw err;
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
          "PAYLOAD_TOO_LARGE",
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
      const missingAtaIxs = await this.resolveMissingAtaIxs({ plan, callerEnsureAtas: params.ensureAtas });
      const chunkBase = measureV1TxSize({
        feePayer: op,
        instructions: [
          {
            programId: pid,
            keys: [
              { pubkey: op, isSigner: true, isWritable: true },
              { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
              { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
            ],
            data: new Uint8Array(14),
          },
        ],
        priorityFeeLamports: this.priorityFeeLamports,
        maxTxSize: this.maxTxSize,
        maxAccountLocks: this.maxAccountLocks,
        txVersion: this.txVersion,
        signerScheme: this.signerScheme,
      });
      const maxChunk = Math.max(512, Math.min(MAX_PROOF_CHUNK_BYTES, this.maxTxSize - chunkBase.wireLength - 24));
      const { chunks } = planProofChunks(params.proofBytes, maxChunk, 0);
      const bufTotalLen = params.proofBytes.length;

      const pstateNonceArr = new Uint32Array(2);
      crypto.getRandomValues(pstateNonceArr);
      const pstateNonce = (BigInt(pstateNonceArr[0]) << 32n) | BigInt(pstateNonceArr[1] | 1);
      const pstate = proofStatePda(pid, op, pstateNonce);

      if (params.setupInstructions && params.setupInstructions.length > 0) {
        throw new GatewayHttpError(
          400,
          "SETUP_INSTRUCTIONS_NOT_ALLOWED",
          "Arbitrary caller setupInstructions are rejected for operator key safety. Gateways pre-open ledger pages automatically and create allowlisted token accounts via ensureAtas.",
        );
      }
      const signatures: string[] = [];
      let uploadedToBuf = false;
      let createdProofState = false;
      let settlementSubmitted = false;

      try {
        // Upload 100% of proof bytes to transient operator `ProofBuf` PDA
        const bhUpload = await this.getLatestBlockhash();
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
          if (idx === 0) uploadedToBuf = true;
          const res = await this.sendAndConfirm(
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
          );
          signatures.push(res.signature);
        }

        // TX A: `0x13 StartResumableSpend` (verifies proof stage 1/2 up to checkpoint & writes `ProofState` PDA)
        const startData = params.startIxBytes.slice();
        new DataView(startData.buffer, startData.byteOffset, startData.byteLength).setBigUint64(4, pstateNonce, true);
        startData[12] = pstate.bump;
        const startKeys = params.startAccounts.map((a) => ({ ...a }));
        startKeys[0] = { pubkey: op, isSigner: true, isWritable: true };
        const sBufIdx = params.startProofBufAccountIndex ?? 4;
        const sPsIdx = params.startProofStateAccountIndex ?? 5;
        if (sBufIdx < startKeys.length) startKeys[sBufIdx] = { pubkey: params.bufferAddress, isSigner: false, isWritable: false };
        if (sPsIdx < startKeys.length) startKeys[sPsIdx] = { pubkey: pstate.address, isSigner: false, isWritable: true };

        createdProofState = true;
        const startRes = await this.sendAndConfirm(
          [{ programId: pid, keys: startKeys, data: startData }],
          CU_LIMIT_START_RESUMABLE,
          undefined,
          SOLANA_TX_V1_ZK_HEAP_SIZE,
        );
        signatures.push(startRes.signature);

        // Refresh live IMT witnesses & `nfCount` AFTER TX A confirms, with bounded retry on concurrent IMT shard race.
        // (If an output Leaf/Memo/Ciphertext page rolls over mid-upload, caller retries with refreshed page accounts.)
        let ataPreCreated = false;
        let finRes: { signature: string; slot?: number } | undefined;
        for (let attempt = 0; attempt < 2; attempt++) {
          const finalWitness = this.refreshWitness
            ? await this.refreshWitness(plan.nf1, plan.nf2)
            : {
                wit1: params.settlementIxBytes.subarray(plan.offsets.imtWit1Start, plan.offsets.imtWit1Start + plan.offsets.imtWit1Len),
                wit2: plan.is2In
                  ? params.settlementIxBytes.subarray(
                      plan.offsets.imtWit1Start + plan.offsets.imtWit1Len,
                      plan.offsets.imtWit1Start + plan.offsets.imtWit1Len + plan.offsets.imtWit2Len,
                    )
                  : undefined,
                nfCount: 0,
              };

          const finSpliced = spliceFreshFinishResumableIx({
            plan,
            programId: pid,
            epoch: this.epoch,
            baseIxBytes: params.settlementIxBytes,
            baseAccounts: params.settlementAccounts,
            operator: op,
            proofStateAddress: pstate.address,
            proofBufAddress: params.bufferAddress,
            proofStateAccountIndex: params.proofStateAccountIndex,
            freshWit1: finalWitness.wit1,
            freshWit2: finalWitness.wit2,
            freshNfCount: finalWitness.nfCount,
          });
          const finishIx: CompiledIx = { programId: pid, keys: finSpliced.accounts, data: finSpliced.data };
          let finalIxs: CompiledIx[] = [finishIx];
          if (missingAtaIxs.length > 0 && !ataPreCreated) {
            const combCheck = measureV1TxSize({
              feePayer: op,
              instructions: [...missingAtaIxs, finishIx],
              priorityFeeLamports: this.priorityFeeLamports,
              heapSize: SOLANA_TX_V1_ZK_HEAP_SIZE,
              maxTxSize: this.maxTxSize,
              maxAccountLocks: this.maxAccountLocks,
              txVersion: this.txVersion,
              signerScheme: this.signerScheme,
            });
            if (combCheck.fits) {
              finalIxs = [...missingAtaIxs, finishIx];
            } else {
              const setupRes = await this.sendAndConfirm(missingAtaIxs, Math.min(400_000, 60_000 + missingAtaIxs.length * 40_000));
              signatures.push(setupRes.signature);
              for (const ix of missingAtaIxs) this.existingAtasCache.add(ix.keys[1].pubkey);
              ataPreCreated = true;
            }
          }

          // TX B: `0x14 FinishResumableSpend` (completes verification, inserts IMTs + NullifierPages, settles outputs, closes PDAs!)
          settlementSubmitted = true;
          try {
            finRes = await this.sendAndConfirm(
              finalIxs,
              params.computeUnitLimit ?? CU_LIMIT_FINISH_RESUMABLE,
              undefined,
              SOLANA_TX_V1_ZK_HEAP_SIZE,
            );
            break;
          } catch (txBErr) {
            const msg = txBErr instanceof Error ? txBErr.message : String(txBErr);
            const isImtRace =
              !(txBErr instanceof ConfirmationTimeoutError) &&
              attempt === 0 &&
              Boolean(this.refreshWitness) &&
              /(?:custom program error:\s*0x1be5\b|"Custom"\s*:\s*7141\b|BadImtWitness|ImtRootMismatch|\bError Number:\s*7141\b)/i.test(msg);
            if (!isImtRace) throw txBErr;
            settlementSubmitted = false;
          }
        }
        for (const ix of missingAtaIxs) this.existingAtasCache.add(ix.keys[1].pubkey);
        signatures.push(finRes!.signature);
        return {
          status: finRes!.slot !== undefined ? "confirmed" : "submitted",
          signatures,
          finalSignature: finRes!.signature,
          slot: finRes!.slot,
          uploadTxCount: chunks.length,
        };
      } catch (err) {
        if (err instanceof ConfirmationTimeoutError && settlementSubmitted) {
          signatures.push(err.signature);
          return {
            status: "submitted",
            signatures,
            finalSignature: err.signature,
            uploadTxCount: chunks.length,
          };
        }
        // Best-effort 100% rent reclamation (`0x15 CloseProofState` + `0x0A CloseProofBuf`) on failure or intermediate timeout!
        if (createdProofState) {
          try {
            await this.sendAndConfirm(
              [
                {
                  programId: pid,
                  keys: [
                    { pubkey: op, isSigner: true, isWritable: true },
                    { pubkey: pstate.address, isSigner: false, isWritable: true },
                  ],
                  data: new Uint8Array([IX_TAG.CloseProofState]),
                },
              ],
              30_000,
            );
          } catch {
            // Ignore secondary cleanup error
          }
        }
        if (uploadedToBuf) {
          try {
            await this.sendAndConfirm(
              [
                {
                  programId: pid,
                  keys: [
                    { pubkey: op, isSigner: true, isWritable: true },
                    { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
                  ],
                  data: new Uint8Array([IX_TAG.CloseProofBuf]),
                },
              ],
              30_000,
            );
          } catch {
            // Ignore secondary cleanup error
          }
        }
        if (err && typeof err === "object") {
          const prev = (err as { broadcastCount?: number }).broadcastCount ?? 0;
          const sent = Math.max(prev, signatures.length, uploadedToBuf || createdProofState ? 1 : 0);
          if (sent > 0) (err as { broadcastCount?: number }).broadcastCount = sent;
        }
        throw err;
      }
    }

    // Operator-Signed Adaptive `0x09 WriteProofChunk` + Auto-Close `ProofBuf` + Auto-ATA + Live Witness Settlement!
    if (
      this.signer &&
      this.programId &&
      params.settlementAccounts &&
      params.settlementAccounts.length > 0 &&
      params.kind !== "heavy_settle"
    ) {
      const pid = this.programId;
      const op = this.signer.publicKey;
      if (params.proofBytes.length === 0 || params.proofBytes.length > PROOF_ASM_CAP) {
        throw new GatewayHttpError(
          400,
          "PAYLOAD_TOO_LARGE",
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

      const [missingAtaIxs, freshState] = await Promise.all([
        this.resolveMissingAtaIxs({ plan, callerEnsureAtas: params.ensureAtas }),
        this.refreshWitness
          ? this.refreshWitness(plan.nf1, plan.nf2)
          : Promise.resolve({
              wit1: params.settlementIxBytes.subarray(plan.offsets.imtWit1Start, plan.offsets.imtWit1Start + plan.offsets.imtWit1Len),
              wit2: plan.is2In
                ? params.settlementIxBytes.subarray(
                    plan.offsets.imtWit1Start + plan.offsets.imtWit1Len,
                    plan.offsets.imtWit1Start + plan.offsets.imtWit1Len + plan.offsets.imtWit2Len,
                  )
                : undefined,
              nfCount: 0,
            }),
      ]);

      // Compute exact non-throwing base settlement envelope (0 inline proof bytes) BEFORE uploading chunk 0!
      const zeroTailPreview = spliceFreshSettlementIx({
        plan,
        programId: pid,
        epoch: this.epoch,
        baseIxBytes: params.settlementIxBytes,
        baseAccounts: params.settlementAccounts,
        operator: op,
        freshWit1: freshState.wit1,
        freshWit2: freshState.wit2,
        freshNfCount: freshState.nfCount,
        proofInlineTail: new Uint8Array(0),
        proofBuf: { address: params.bufferAddress, autoClose: true },
      });
      const combinedBase = measureV1TxSize({
        feePayer: op,
        instructions: [...missingAtaIxs, { programId: pid, keys: zeroTailPreview.accounts, data: zeroTailPreview.data }],
        priorityFeeLamports: this.priorityFeeLamports,
        heapSize: SOLANA_TX_V1_ZK_HEAP_SIZE,
        maxTxSize: this.maxTxSize,
        maxAccountLocks: this.maxAccountLocks,
        txVersion: this.txVersion,
        signerScheme: this.signerScheme,
      });
      const settleOnlyBase = measureV1TxSize({
        feePayer: op,
        instructions: [{ programId: pid, keys: zeroTailPreview.accounts, data: zeroTailPreview.data }],
        priorityFeeLamports: this.priorityFeeLamports,
        heapSize: SOLANA_TX_V1_ZK_HEAP_SIZE,
        maxTxSize: this.maxTxSize,
        maxAccountLocks: this.maxAccountLocks,
        txVersion: this.txVersion,
        signerScheme: this.signerScheme,
      });
      if (!settleOnlyBase.fits) {
        throw new Error(
          `Settlement transaction requires ${settleOnlyBase.wireLength} B / ${settleOnlyBase.accountCount} accounts (max ${this.maxTxSize} B / ${this.maxAccountLocks}).`,
        );
      }

      const inlineAtaBundle = missingAtaIxs.length > 0 && combinedBase.fits;
      const effectiveBaseLen = inlineAtaBundle ? combinedBase.wireLength : settleOnlyBase.wireLength;
      const maxInlineTail = Math.max(0, this.maxTxSize - effectiveBaseLen - 24);

      const chunkBase = measureV1TxSize({
        feePayer: op,
        instructions: [
          {
            programId: pid,
            keys: [
              { pubkey: op, isSigner: true, isWritable: true },
              { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
              { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
            ],
            data: new Uint8Array(14),
          },
        ],
        priorityFeeLamports: this.priorityFeeLamports,
        maxTxSize: this.maxTxSize,
        maxAccountLocks: this.maxAccountLocks,
        txVersion: this.txVersion,
        signerScheme: this.signerScheme,
      });
      const maxChunk = Math.max(512, Math.min(MAX_PROOF_CHUNK_BYTES, this.maxTxSize - chunkBase.wireLength - 24));

      if (params.setupInstructions && params.setupInstructions.length > 0) {
        throw new GatewayHttpError(
          400,
          "SETUP_INSTRUCTIONS_NOT_ALLOWED",
          "Arbitrary caller setupInstructions are rejected for operator key safety.",
        );
      }
      const { chunks, inlineTail: tail } = planProofChunks(params.proofBytes, maxChunk, maxInlineTail);
      const bufTotalLen = params.proofBytes.length - tail.length;
      const signatures: string[] = [];
      let uploadedToBuf = false;
      let settlementSubmitted = false;

      try {
        if (chunks.length > 0) {
          const bhUpload = await this.getLatestBlockhash();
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
            if (idx === 0) uploadedToBuf = true;
            const res = await this.sendAndConfirm([ix09], idx === 0 ? 60_000 : 30_000, bhUpload);
            signatures.push(res.signature);
          }
        }

        // Refresh IMT witness & `nfCount` right before settlement if chunks were uploaded
        const finalWitness =
          uploadedToBuf && this.refreshWitness ? await this.refreshWitness(plan.nf1, plan.nf2) : freshState;

        const finalSpliced = spliceFreshSettlementIx({
          plan,
          programId: pid,
          epoch: this.epoch,
          baseIxBytes: params.settlementIxBytes,
          baseAccounts: params.settlementAccounts,
          operator: op,
          freshWit1: finalWitness.wit1,
          freshWit2: finalWitness.wit2,
          freshNfCount: finalWitness.nfCount,
          proofInlineTail: tail,
          proofBuf: uploadedToBuf ? { address: params.bufferAddress, autoClose: true } : undefined,
        });

        const settleIx: CompiledIx = { programId: pid, keys: finalSpliced.accounts, data: finalSpliced.data };

        let finalIxs: CompiledIx[] = [settleIx];
        if (missingAtaIxs.length > 0) {
          const combCheck = measureV1TxSize({
            feePayer: op,
            instructions: [...missingAtaIxs, settleIx],
            priorityFeeLamports: this.priorityFeeLamports,
            heapSize: SOLANA_TX_V1_ZK_HEAP_SIZE,
            maxTxSize: this.maxTxSize,
            maxAccountLocks: this.maxAccountLocks,
            txVersion: this.txVersion,
            signerScheme: this.signerScheme,
          });
          if (combCheck.fits) {
            // Bundle ATA creation atomically inside the settlement TX so ATA rent is NEVER lost if proof verification fails!
            finalIxs = [...missingAtaIxs, settleIx];
          } else {
            throw new GatewayHttpError(
              422,
              "ATA_REQUIRES_PRECREATION",
              "Missing token accounts do not fit atomically alongside settlement in this transaction size; create the recipient token account first or submit via Direct Self-Pay.",
            );
          }
        }

        settlementSubmitted = true;
        const setRes = await this.sendAndConfirm(
          finalIxs,
          params.computeUnitLimit ?? 1_400_000,
          undefined,
          SOLANA_TX_V1_ZK_HEAP_SIZE,
        );
        for (const ix of missingAtaIxs) this.existingAtasCache.add(ix.keys[1].pubkey);
        signatures.push(setRes.signature);
        return {
          status: setRes.slot !== undefined ? "confirmed" : "submitted",
          signatures,
          finalSignature: setRes.signature,
          slot: setRes.slot,
          uploadTxCount: chunks.length,
        };
      } catch (err) {
        if (err instanceof ConfirmationTimeoutError && settlementSubmitted) {
          signatures.push(err.signature);
          return {
            status: "submitted",
            signatures,
            finalSignature: err.signature,
            uploadTxCount: chunks.length,
          };
        }
        // Best-effort `0x0A CloseProofBuf` rent reclamation if settlement reverted or an upload chunk timed out!
        if (uploadedToBuf) {
          try {
            await this.sendAndConfirm(
              [
                {
                  programId: pid,
                  keys: [
                    { pubkey: op, isSigner: true, isWritable: true },
                    { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
                  ],
                  data: new Uint8Array([IX_TAG.CloseProofBuf]),
                },
              ],
              30_000,
            );
          } catch {
            // Ignore secondary cleanup error
          }
        }
        if (err && typeof err === "object") {
          const prev = (err as { broadcastCount?: number }).broadcastCount ?? 0;
          const sent = Math.max(prev, signatures.length, uploadedToBuf ? 1 : 0);
          if (sent > 0) (err as { broadcastCount?: number }).broadcastCount = sent;
        }
        throw err;
      }
    }

    // Passthrough pre-signed transaction mode
    const sig = await this.sendRawTransaction(params.settlementIxBytes);
    try {
      const slot = await this.confirmSignature(sig);
      return { status: slot !== undefined ? "confirmed" : "submitted", signatures: [sig], finalSignature: sig, slot };
    } catch (err) {
      if (err instanceof ConfirmationTimeoutError) {
        return { status: "submitted", signatures: [sig], finalSignature: sig };
      }
      if (err && typeof err === "object") {
        (err as { broadcastCount?: number }).broadcastCount = 1;
      }
      throw err;
    }
  }

  async relayCard(params: {
    serializedTxBytes: Uint8Array;
    accounts?: RelayAccountMeta[];
    computeUnitLimit?: number;
    ensureAtas?: EnsureAtaSpec[];
  }): Promise<RelayResult> {
    if (this.signer && this.programId && params.accounts && params.accounts.length > 0) {
      if (params.serializedTxBytes.length === 0 || !VALID_CARD_RELAY_OPCODES.has(params.serializedTxBytes[0])) {
        throw new GatewayHttpError(
          400,
          "INVALID_CARD_INSTRUCTION",
          "Card relay only signs Audren Spending Card instructions (0x0F CardPay, 0x11 CardReclaim, 0x12 CardSwap).",
        );
      }
      const op = this.signer.publicKey;
      const accs = params.accounts.map((a) => ({ ...a }));
      accs[0] = { pubkey: op, isSigner: true, isWritable: true };
      const allowed = new Set(accs.map((a) => a.pubkey));
      const ataIxs: CompiledIx[] = [];
      if (this.autoCreateAtas && params.ensureAtas && params.ensureAtas.length > 0) {
        const specs = params.ensureAtas.slice(0, 2).filter((s) => Boolean(s?.owner && s?.mint));
        const derived = specs
          .map((s) => {
            const tp = s.tokenProgram ?? SPL_TOKEN_PROGRAM_ID;
            return { ...s, tp, ata: deriveAssociatedTokenAddress(s.owner, s.mint, tp) };
          })
          .filter((x) => allowed.has(x.ata) && !this.existingAtasCache.has(x.ata));
        if (derived.length > 0) {
          const infos = await this.getMultipleAccountsRaw(derived.map((d) => d.ata));
          for (let i = 0; i < derived.length; i++) {
            if (infos[i] !== null) this.existingAtasCache.add(derived[i].ata);
            else {
              ataIxs.push(
                buildCreateAtaIdempotentIx({
                  payer: op,
                  ata: derived[i].ata,
                  owner: derived[i].owner,
                  mint: derived[i].mint,
                  tokenProgram: derived[i].tp,
                }),
              );
            }
          }
        }
      }
      try {
        const res = await this.sendAndConfirm(
          [...ataIxs, { programId: this.programId, keys: accs, data: params.serializedTxBytes }],
          Math.min(1_400_000, (params.computeUnitLimit ?? 300_000) + ataIxs.length * 40_000),
        );
        for (const ix of ataIxs) this.existingAtasCache.add(ix.keys[1].pubkey);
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
        throw err;
      }
    }
    const sig = await this.sendRawTransaction(params.serializedTxBytes);
    try {
      const slot = await this.confirmSignature(sig);
      return { status: slot !== undefined ? "confirmed" : "submitted", signatures: [sig], finalSignature: sig, slot };
    } catch (err) {
      if (err instanceof ConfirmationTimeoutError) {
        return { status: "submitted", signatures: [sig], finalSignature: sig };
      }
      if (err && typeof err === "object") {
        (err as { broadcastCount?: number }).broadcastCount = 1;
      }
      throw err;
    }
  }

  /** Build a `PreopenSubmitter` that idempotently pre-opens `LeafPage` (`0x0B`), `CompactMemoPage` (`0x08`), or `CiphertextPage` (`0x07`) at >= 85% fill! */
  createPreopenSubmitter(poolConfigPda: string): PreopenSubmitter | undefined {
    if (!this.signer || !this.programId) return undefined;
    const pid = this.programId;
    const op = this.signer.publicKey;
    return async (action: PagePreopenAction): Promise<string> => {
      const keys: RelayAccountMeta[] =
        action.kind === "leaf"
          ? [
              { pubkey: op, isSigner: true, isWritable: true },
              { pubkey: action.targetPagePda, isSigner: false, isWritable: true },
              { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
            ]
          : [
              { pubkey: op, isSigner: true, isWritable: true },
              { pubkey: poolConfigPda, isSigner: false, isWritable: false },
              { pubkey: action.targetPagePda, isSigner: false, isWritable: true },
              { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
            ];
      const { signature } = await this.sendAndConfirm([{ programId: pid, keys, data: action.ixData }], 60_000);
      return signature;
    };
  }

  /** Build a permissionless `0x16 PinCheckpoint` submitter to keep `CheckpointRing` fresh against deposit-burst DoS! */
  createPinCheckpointSubmitter(): (() => Promise<string | null>) | undefined {
    if (!this.signer || !this.programId) return undefined;
    const pid = this.programId;
    const epoch = this.epoch;
    return async (): Promise<string | null> => {
      try {
        const ix = ixPinCheckpoint({ programId: pid, epoch });
        const { signature } = await this.sendAndConfirm(
          [{ programId: ix.programId, keys: ix.keys, data: ix.data }],
          30_000,
        );
        return signature;
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        // Expected when interval hasn't elapsed (7146 / 0x1bea) or nothing changed yet
        if (/7146|0x1bea|CheckpointTooSoon/i.test(msg)) return null;
        throw err;
      }
    };
  }
}
