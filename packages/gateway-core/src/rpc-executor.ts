/**
 * Production Operator-Signed Solana Transaction v1 (`0x81`, `4,096 B`) Relay Executor,
 * Atomic Seeded ProofBuffer Auto-Provisioner, Atomic Auto-ATA Creator, and `0x03 OpenPage` Pre-Opener
 * for `audren-gateway/v1`.
 *
 * Works identically on Cloudflare Workers AND Node 22+ using `@noble/curves/ed25519` + `fetch`:
 * - Auto-provisions deterministic `CreateAccountWithSeed` `36,048 B` ProofBuffers atomically with `0x04 InitOrResetBuf`
 * - Auto-creates missing fee / escrow / vault / recipient ATAs (`CreateAssociatedTokenAccountIdempotent`, Classic SPL & Token-2022)
 *   strictly AFTER proof verification (or atomically inside fused `0x0B Exit` so invalid proofs never burn ATA rent!)
 * - Refreshes Depth-30 IMT non-membership witnesses right before settlement so concurrent users never collide
 * - Reclaims `VerifyTicket` rent via `0x0D CloseTicket` if a post-verification settlement fails
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { ml_dsa44 } from "@noble/post-quantum/ml-dsa.js";
import type { PagePreopenAction, PreopenSubmitter } from "./gma-sync.js";
import {
  ASSOCIATED_TOKEN_PROGRAM_ID,
  base58Decode,
  base58Encode,
  deriveAssociatedTokenAddress,
  deriveTicketPda,
  findProgramAddress,
  PROOF_BUFFER_SPACE,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID,
  type DeterministicProofBuffer,
} from "./pda.js";
import { GatewayHttpError } from "./pool-and-policy.js";
import type { EnsureAtaSpec, RelayAccountMeta, RelayExecutor, RelayResult, RelayVaultParams } from "./router.js";

export const SOLANA_TX_V1_PREFIX = 0x81;
export const SOLANA_TX_V2_PREFIX = 0x82; // SIMD-0759 Typed Transaction Signers (VersionByte = 130)
export const SOLANA_TX_V1_MAX_SIZE = 4_096;
export const SOLANA_TX_SIZE_SIMD_0742 = 8_192; // Jan 2027 (SIMD-0742)
export const SOLANA_TX_SIZE_12KB = 12_288; // Feb 2027 (Anza PQ expressivity target)
export const SOLANA_TX_V1_MAX_ACCOUNTS = 64;
export const SOLANA_TX_MAX_ACCOUNTS_SIMD_0743 = 128;
export const ED25519_TYPED_SIG_LEN = 65; // 1 B scheme + 64 B sig
export const ML_DSA_44_PK_LEN = 1_312;
export const ML_DSA_44_SIG_LEN = 2_420;
export const ML_DSA_44_TYPED_SIG_LEN = 1 + 1 + ML_DSA_44_PK_LEN + ML_DSA_44_SIG_LEN; // 3,734 B
const SIMD_0759_TYPED_SIGNER_SEED = new TextEncoder().encode("typed-signer");
const SIMD_0759_ML_DSA_44_DERIVE_PREFIX = new TextEncoder().encode("solana-ml-dsa-44-key-derive-v1");
const SOLANA_TX_V1_DEFAULT_LOADED_DATA = 64 * 1024 * 1024;
const CONFIG_MASK_PRIORITY_FEE = 0b11;
const CONFIG_MASK_COMPUTE_UNIT_LIMIT = 0b100;
const CONFIG_MASK_LOADED_DATA = 0b1000;
const FLAG_KEEP_BUFFER_OPEN = 0x80;
const VERIFY_FLAG_HAS_AUX = 0x40;
const TX_FLAG_NEXT_LEDGER = 0x01;
const TX_FLAG_NEXT_KEM = 0x02;
const TX_FLAG_HAS_FEE = 0x04;
const ESCROW_FLAG_IS_PUBLIC_OUT = 0x01;
const ESCROW_FLAG_OUT_KEM_CAPSULE = 0x02;
const ESCROW_FLAG_HAS_FEE = 0x04;
const ESCROW_FLAG_FEE_ON_OUTPUT = 0x08;
const ESCROW_FLAG_ZERO_OUTPUT = 0x20;
const ESCROW_FLAG_NATIVE_SOL_IN = 0x40;
const ESCROW_FLAG_NATIVE_SOL_OUT = 0x80;
const EXIT_FLAG_HAS_FEE = 0x08;
const EXIT_FLAG_NEXT_LEDGER = 0x10;
const EXIT_FLAG_TOKEN_2022 = 0x20;
const EXIT_FLAG_UNWRAP_SOL = 0x40;
const VALID_CARD_RELAY_OPCODES = new Set([0x13, 0x14, 0x15, 0x16]);
const MAX_PROOF_AND_AUX_BYTES = 36_000;
const MAGIC_PROOF_BUF = new Uint8Array([0x41, 0x55, 0x44, 0x52, 0x50, 0x42, 0x55, 0x46]); // "AUDRPBUF"
const TE = new TextEncoder();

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

function readU64Le(bytes: Uint8Array, off: number): bigint {
  return new DataView(bytes.buffer, bytes.byteOffset + off, 8).getBigUint64(0, true);
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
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

/**
 * Parse operator secret key from JSON byte array (`[u8; 64]` or `[u8; 32]`), base58, or hex string.
 * - `scheme = "ed25519"` (default): standard 32/64-byte Solana Ed25519 keypair.
 * - `scheme = "ml-dsa-44"`: SIMD-0759 FIPS 204 ML-DSA-44 typed signer derived from the 32-byte seed via
 *   `xi = sha256("solana-ml-dsa-44-key-derive-v1" || seed32)` with off-curve System Program PDA address.
 */
export function parseOperatorSecretKey(
  raw: string,
  scheme: OperatorSignerScheme = "ed25519",
): OperatorSigner {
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

/** Exact Solana `SystemInstruction::CreateAccountWithSeed` (tag `3`) for deterministic ProofBuffers. */
export function buildCreateAccountWithSeedIx(params: {
  payer: string;
  newAccount: string;
  base: string;
  seed: string;
  lamports: bigint;
  space: number;
  owner: string;
}): CompiledIx {
  const seedBytes = TE.encode(params.seed);
  if (seedBytes.length > 32) throw new Error(`Seed '${params.seed}' exceeds 32 bytes`);
  const data = concat(
    u32le(3), // SystemInstruction::CreateAccountWithSeed
    base58Decode(params.base),
    u64le(BigInt(seedBytes.length)),
    seedBytes,
    u64le(params.lamports),
    u64le(BigInt(params.space)),
    base58Decode(params.owner),
  );
  const keys: RelayAccountMeta[] = [
    { pubkey: params.payer, isSigner: true, isWritable: true },
    { pubkey: params.newAccount, isSigner: false, isWritable: true },
  ];
  if (params.base !== params.payer) {
    keys.push({ pubkey: params.base, isSigner: true, isWritable: false });
  }
  return { programId: SYSTEM_PROGRAM_ID, keys, data };
}

/** Exact Solana `SystemInstruction::AllocateWithSeed` (tag `9`) + `AssignWithSeed` (tag `10`) for prefunded seeded buffers. */
export function buildAllocateAndAssignWithSeedIxs(params: {
  payer: string;
  account: string;
  base: string;
  seed: string;
  space: number;
  owner: string;
}): CompiledIx[] {
  const seedBytes = TE.encode(params.seed);
  const keys: RelayAccountMeta[] = [
    { pubkey: params.account, isSigner: false, isWritable: true },
    { pubkey: params.base, isSigner: true, isWritable: false },
  ];
  const allocData = concat(
    u32le(9), // SystemInstruction::AllocateWithSeed
    base58Decode(params.base),
    u64le(BigInt(seedBytes.length)),
    seedBytes,
    u64le(BigInt(params.space)),
    base58Decode(params.owner),
  );
  return [{ programId: SYSTEM_PROGRAM_ID, keys, data: allocData }];
}

/** Exact SPL Associated Token Account `CreateIdempotent` instruction (`[1]`, works for Classic SPL & Token-2022). */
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

/** Non-throwing Solana Transaction v1 (`0x81`) / v2 (`0x82`, SIMD-0759) envelope sizer for dynamic chunking & ATA packing. */
export function measureV1TxSize(params: {
  feePayer: string;
  instructions: CompiledIx[];
  priorityFeeLamports?: bigint;
  maxTxSize?: number;
  maxAccountLocks?: number;
  txVersion?: 1 | 2;
  signerScheme?: OperatorSignerScheme;
}): { wireLength: number; accountCount: number; fits: boolean; maxTxSize: number; maxAccountLocks: number } {
  const maxTxSize = params.maxTxSize ?? SOLANA_TX_V1_MAX_SIZE;
  const maxAccountLocks =
    params.maxAccountLocks ?? (maxTxSize > SOLANA_TX_V1_MAX_SIZE ? SOLANA_TX_MAX_ACCOUNTS_SIMD_0743 : SOLANA_TX_V1_MAX_ACCOUNTS);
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
  const cfgBytes = (hasPrio ? 8 : 0) + 4 + 4;
  // 4B hdr + 4B mask + 32B blockhash + 2B counts + N*32B keys + cfgBytes + ixBytes + sigBytes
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
  maxTxSize?: number;
  maxAccountLocks?: number;
  txVersion?: 1 | 2;
}): Uint8Array {
  const maxTxSize = params.maxTxSize ?? SOLANA_TX_V1_MAX_SIZE;
  const maxAccountLocks =
    params.maxAccountLocks ?? (maxTxSize > SOLANA_TX_V1_MAX_SIZE ? SOLANA_TX_MAX_ACCOUNTS_SIMD_0743 : SOLANA_TX_V1_MAX_ACCOUNTS);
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

export interface ParsedSettlementPlan {
  operation: "transact" | "swap" | "exit";
  feeAmount: bigint;
  feeMint?: string;
  feeAta?: string;
  feeTokenProgram?: string;
  nOut?: 1 | 2 | 3;
  kemCount: number;
  /** Auto-discovered canonical ATAs whose owners are already explicit in `settlementAccounts`. */
  autoAtas: Array<{ ata: string; owner: string; mint: string; tokenProgram: string; role: string }>;
  /** All token-account addresses in `settlementAccounts` eligible for caller-supplied `ensureAtas` matching. */
  allowedRecipientOrTokenAccounts: Set<string>;
}

function isSupportedTokenProgram(pk?: string): boolean {
  return pk === SPL_TOKEN_PROGRAM_ID || pk === TOKEN_2022_PROGRAM_ID;
}

/**
 * Exact canonical wire decoder for Audren `0x09 Transact`, `0x0A ExecViaEscrow`, and `0x0B Exit`.
 * Extracts real fee amount, fee mint, fee ATA, and typed ATA roles BEFORE uploading a single chunk!
 */
export function parseSettlementPlan(params: {
  kind: "transact" | "escrow" | "exit";
  settlementIxBytes: Uint8Array;
  settlementAccounts?: RelayAccountMeta[];
  pubInputsBytes: Uint8Array;
  feeOwner?: string;
}): ParsedSettlementPlan {
  const accs = params.settlementAccounts ?? [];
  const data = params.settlementIxBytes;
  const piFee = params.pubInputsBytes.length >= 240 ? readU64Le(params.pubInputsBytes, 232) : 0n;
  const autoAtas: ParsedSettlementPlan["autoAtas"] = [];
  const allowedTargets = new Set<string>();

  if (params.kind === "transact" && data.length >= 4 && data[0] === 0x09) {
    const nOut = Math.min(3, Math.max(1, data[1])) as 1 | 2 | 3;
    const nKem = data[2];
    const flags = data[3];
    const hasNextL = (flags & TX_FLAG_NEXT_LEDGER) !== 0;
    const hasNextK = (flags & TX_FLAG_NEXT_KEM) !== 0;
    const hasFee = (flags & TX_FLAG_HAS_FEE) !== 0;
    let cur = 6 + (hasNextL ? 1 : 0);
    if (nKem > 0) cur += 2 + (hasNextK ? 1 : 0);
    let feeMint: string | undefined;
    let feeAta: string | undefined;
    let feeTokenProgram: string | undefined;
    if (hasFee && accs.length >= cur + 6) {
      feeMint = accs[cur + 2].pubkey;
      feeAta = accs[cur + 3].pubkey;
      feeTokenProgram = accs[cur + 4].pubkey;
      allowedTargets.add(feeAta);
      if (piFee > 0n && params.feeOwner && isSupportedTokenProgram(feeTokenProgram)) {
        const derived = deriveAssociatedTokenAddress(params.feeOwner, feeMint, feeTokenProgram);
        if (derived === feeAta) {
          autoAtas.push({ ata: feeAta, owner: params.feeOwner, mint: feeMint, tokenProgram: feeTokenProgram, role: "fee_ata" });
        }
      }
    }
    return {
      operation: "transact",
      feeAmount: hasFee ? piFee : 0n,
      feeMint,
      feeAta,
      feeTokenProgram,
      nOut,
      kemCount: nKem,
      autoAtas,
      allowedRecipientOrTokenAccounts: allowedTargets,
    };
  }

  if (params.kind === "escrow" && data.length >= 23 && data[0] === 0x0a && accs.length >= 20) {
    const flags = data[3];
    const isPub = (flags & ESCROW_FLAG_IS_PUBLIC_OUT) != 0;
    const hasOutKem = (flags & ESCROW_FLAG_OUT_KEM_CAPSULE) != 0;
    const hasFee = (flags & ESCROW_FLAG_HAS_FEE) != 0;
    const feeOnOut = (flags & ESCROW_FLAG_FEE_ON_OUTPUT) != 0;
    const zeroOut = (flags & ESCROW_FLAG_ZERO_OUTPUT) != 0;
    const natIn = (flags & ESCROW_FLAG_NATIVE_SOL_IN) != 0;
    const natOut = (flags & ESCROW_FLAG_NATIVE_SOL_OUT) != 0;
    const outFeeParam = readU64Le(data, 7);

    const vaultAuth = accs[4].pubkey;
    const escrow = accs[5].pubkey;
    const escIn = accs[7].pubkey;
    const mintIn = accs[8].pubkey;
    const tpIn = accs[9].pubkey;
    const vaultOutOrDst = accs[10].pubkey;
    const escOut = accs[11].pubkey;
    const mintOut = accs[12].pubkey;
    const tpOut = accs[13].pubkey;
    const feeAta = accs[14].pubkey;

    const feeMint = feeOnOut ? mintOut : mintIn;
    const feeTokenProgram = feeOnOut ? tpOut : tpIn;
    const feeAmount = hasFee ? (feeOnOut ? outFeeParam : piFee) : 0n;

    if (!natIn && isSupportedTokenProgram(tpIn)) {
      allowedTargets.add(escIn);
      if (deriveAssociatedTokenAddress(escrow, mintIn, tpIn) === escIn) {
        autoAtas.push({ ata: escIn, owner: escrow, mint: mintIn, tokenProgram: tpIn, role: "esc_in" });
      }
    }
    if (!zeroOut && !natOut && isSupportedTokenProgram(tpOut)) {
      allowedTargets.add(escOut);
      if (deriveAssociatedTokenAddress(escrow, mintOut, tpOut) === escOut) {
        autoAtas.push({ ata: escOut, owner: escrow, mint: mintOut, tokenProgram: tpOut, role: "esc_out" });
      }
      allowedTargets.add(vaultOutOrDst);
      if (!isPub && deriveAssociatedTokenAddress(vaultAuth, mintOut, tpOut) === vaultOutOrDst) {
        autoAtas.push({ ata: vaultOutOrDst, owner: vaultAuth, mint: mintOut, tokenProgram: tpOut, role: "vault_out" });
      }
    }
    if (zeroOut) {
      // Allow recipient ATA inside trailing router accounts (e.g. one-way SPL/Token-2022 transfer payout)
      for (let i = 20; i < accs.length; i++) allowedTargets.add(accs[i].pubkey);
    }
    if (hasFee && feeAmount > 0n && isSupportedTokenProgram(feeTokenProgram)) {
      allowedTargets.add(feeAta);
      if (params.feeOwner && deriveAssociatedTokenAddress(params.feeOwner, feeMint, feeTokenProgram) === feeAta) {
        autoAtas.push({ ata: feeAta, owner: params.feeOwner, mint: feeMint, tokenProgram: feeTokenProgram, role: "fee_ata" });
      }
    }

    return {
      operation: "swap",
      feeAmount,
      feeMint: hasFee ? feeMint : undefined,
      feeAta: hasFee ? feeAta : undefined,
      feeTokenProgram: hasFee ? feeTokenProgram : undefined,
      nOut: zeroOut ? 1 : 2,
      kemCount: hasOutKem ? 1 : 0,
      autoAtas,
      allowedRecipientOrTokenAccounts: allowedTargets,
    };
  }

  if (params.kind === "exit" && data.length >= 2 && data[0] === 0x0b && accs.length >= 11) {
    const flags = data[1];
    const hasFee = (flags & EXIT_FLAG_HAS_FEE) !== 0;
    const unwrapSol = (flags & EXIT_FLAG_UNWRAP_SOL) !== 0;
    const hasNextL = (flags & EXIT_FLAG_NEXT_LEDGER) !== 0;
    const isT22 = (flags & EXIT_FLAG_TOKEN_2022) !== 0;
    const mint = accs[5].pubkey;
    const dst = accs[6].pubkey;
    const tp = isT22 ? TOKEN_2022_PROGRAM_ID : accs[7].pubkey;
    const feeIdx = 11 + (unwrapSol ? 2 : 0) + (hasNextL ? 1 : 0);
    const feeAta = hasFee && accs.length > feeIdx ? accs[feeIdx].pubkey : undefined;

    if (!unwrapSol && isSupportedTokenProgram(tp)) {
      allowedTargets.add(dst);
    }
    if (hasFee && feeAta && piFee > 0n && isSupportedTokenProgram(tp)) {
      allowedTargets.add(feeAta);
      if (params.feeOwner && deriveAssociatedTokenAddress(params.feeOwner, mint, tp) === feeAta) {
        autoAtas.push({ ata: feeAta, owner: params.feeOwner, mint, tokenProgram: tp, role: "fee_ata" });
      }
    }
    return {
      operation: "exit",
      feeAmount: hasFee ? piFee : 0n,
      feeMint: hasFee ? mint : undefined,
      feeAta,
      feeTokenProgram: hasFee ? tp : undefined,
      kemCount: 0,
      autoAtas,
      allowedRecipientOrTokenAccounts: allowedTargets,
    };
  }

  throw new GatewayHttpError(
    400,
    "INVALID_SETTLEMENT_IX",
    `Settlement instruction does not match expected Audren ${params.kind} wire format or opcode.`,
  );
}

export type VaultTxCompiler = (params: RelayVaultParams) => Promise<Uint8Array[]>;
export type ImtWitnessRefresher = (nf0: Uint8Array, nf1: Uint8Array) => Promise<[Uint8Array, Uint8Array]>;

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
  private readonly signer?: OperatorSigner;
  private readonly feeOwner?: string;
  private readonly fetchImpl: typeof fetch;
  private readonly compileVaultTxs?: VaultTxCompiler;
  private readonly confirmOnChain: boolean;
  private readonly confirmTimeoutMs: number;
  private readonly priorityFeeLamports: bigint;
  private readonly refreshImtWitnesses?: ImtWitnessRefresher;
  private readonly autoCreateAtas: boolean;
  private readonly autoProvisionBuffers: boolean;
  private readonly maxTxSize: number;
  private readonly maxAccountLocks: number;
  private readonly txVersion: 1 | 2;
  private readonly signerScheme: OperatorSignerScheme;
  private readonly existingAtasCache = new Set<string>();
  private readonly readyBuffersCache = new Set<string>();
  private bufferRentCache?: bigint;

  constructor(opts: {
    rpcUrl: string;
    programId?: string;
    operatorSigner?: OperatorSigner;
    feeOwner?: string;
    fetch?: typeof fetch;
    compileVaultTxs?: VaultTxCompiler;
    confirmOnChain?: boolean;
    confirmTimeoutMs?: number;
    priorityFeeLamports?: bigint;
    refreshImtWitnesses?: ImtWitnessRefresher;
    autoCreateAtas?: boolean;
    autoProvisionBuffers?: boolean;
    maxTxSize?: number;
    maxAccountLocks?: number;
    txVersion?: 1 | 2;
  }) {
    this.rpcUrl = opts.rpcUrl;
    this.programId = opts.programId;
    this.signer = opts.operatorSigner;
    this.feeOwner = opts.feeOwner ?? opts.operatorSigner?.publicKey;
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.compileVaultTxs = opts.compileVaultTxs;
    this.confirmOnChain = opts.confirmOnChain ?? true;
    this.confirmTimeoutMs = opts.confirmTimeoutMs ?? 45_000;
    this.priorityFeeLamports = opts.priorityFeeLamports ?? 1_000n;
    this.refreshImtWitnesses = opts.refreshImtWitnesses;
    this.autoCreateAtas = opts.autoCreateAtas ?? true;
    this.autoProvisionBuffers = opts.autoProvisionBuffers ?? true;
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

  async getAccountInfoRaw(address: string): Promise<{ owner: string; lamports: bigint; data: Uint8Array } | null> {
    const r = await this.rpcCall<{ value: { owner: string; lamports: number; data: [string, string] } | null }>(
      "getAccountInfo",
      [address, { encoding: "base64", commitment: "confirmed" }],
    );
    if (!r?.value) return null;
    return {
      owner: r.value.owner,
      lamports: BigInt(r.value.lamports),
      data: fromB64(r.value.data[0]),
    };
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

  async getBufferRentLamports(): Promise<bigint> {
    if (this.bufferRentCache !== undefined) return this.bufferRentCache;
    const r = await this.rpcCall<number>("getMinimumBalanceForRentExemption", [PROOF_BUFFER_SPACE]);
    this.bufferRentCache = BigInt(r);
    return this.bufferRentCache;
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
    if (st.err) return { status: "failed", slot: st.slot, error: `Transaction ${signature} failed on-chain: ${JSON.stringify(st.err)}` };
    if (st.confirmationStatus === "confirmed" || st.confirmationStatus === "finalized") {
      return { status: "confirmed", slot: st.slot };
    }
    return { status: "submitted", slot: st.slot };
  }

  private async sendAndConfirmV1(
    instructions: CompiledIx[],
    computeUnitLimit: number,
    blockhash?: string,
  ): Promise<{ signature: string; slot?: number }> {
    if (!this.signer) throw new Error("Operator signer not configured");
    const bh = blockhash ?? (await this.getLatestBlockhash());
    const wire = compileAndSignV1Tx({
      signer: this.signer,
      recentBlockhash: bh,
      instructions,
      computeUnitLimit,
      priorityFeeLamports: this.priorityFeeLamports,
      maxTxSize: this.maxTxSize,
      maxAccountLocks: this.maxAccountLocks,
      txVersion: this.txVersion,
    });
    const signature = await this.sendRawTransaction(wire);
    const slot = await this.confirmSignature(signature);
    return { signature, slot };
  }

  /**
   * Resolves ONLY the missing ATAs strictly tied to this settlement's typed accounts (max 4 ATAs).
   * Prevents arbitrary third-party ATA sponsorship abuse while making first-time SPL & Token-2022 flows seamless!
   */
  private async resolveMissingAtaIxs(params: {
    plan: ParsedSettlementPlan;
    callerEnsureAtas?: EnsureAtaSpec[];
  }): Promise<CompiledIx[]> {
    if (!this.autoCreateAtas || !this.signer) return [];
    const candidates = new Map<string, { ata: string; owner: string; mint: string; tokenProgram: string }>();

    for (const a of params.plan.autoAtas) {
      candidates.set(a.ata, a);
    }

    const callerList = (params.callerEnsureAtas ?? []).slice(0, 4);
    for (const spec of callerList) {
      if (!spec?.owner || !spec?.mint) continue;
      const tp = spec.tokenProgram ?? SPL_TOKEN_PROGRAM_ID;
      if (!isSupportedTokenProgram(tp)) continue;
      const derived = deriveAssociatedTokenAddress(spec.owner, spec.mint, tp);
      if (!params.plan.allowedRecipientOrTokenAccounts.has(derived)) {
        // Strict anti-DoS scoping: refuse creating ATAs not referenced by the settlement instruction!
        continue;
      }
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
      if (infos[i] !== null) {
        this.existingAtasCache.add(c.ata);
      } else {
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

  /**
   * Inspects the leased ProofBuffer on-chain and returns optional atomic `CreateAccountWithSeed`
   * setup instructions to prepend directly to `0x04 InitOrResetBuf` (zero separate uninitialized buffer tx!).
   */
  private async resolveBufferSetupIxs(
    bufferAddress: string,
    seedSpec?: DeterministicProofBuffer,
  ): Promise<CompiledIx[]> {
    if (!this.signer || !this.programId) return [];
    if (this.readyBuffersCache.has(bufferAddress)) return [];

    const op = this.signer.publicKey;
    const opBytes = this.signer.publicKeyBytes;
    const acc = await this.getAccountInfoRaw(bufferAddress);

    if (acc === null) {
      if (!this.autoProvisionBuffers || !seedSpec) {
        throw new Error(
          `ProofBuffer ${bufferAddress} does not exist on-chain and autoProvisionBuffers is disabled or no seed spec was provided.`,
        );
      }
      const rent = await this.getBufferRentLamports();
      return [
        buildCreateAccountWithSeedIx({
          payer: op,
          newAccount: bufferAddress,
          base: seedSpec.base,
          seed: seedSpec.seed,
          lamports: rent,
          space: PROOF_BUFFER_SPACE,
          owner: this.programId,
        }),
      ];
    }

    // Handle prefunded system-owned zero-data seeded account cleanly!
    if (acc.owner === SYSTEM_PROGRAM_ID && acc.data.length === 0 && seedSpec && this.autoProvisionBuffers) {
      const rent = await this.getBufferRentLamports();
      const ixs: CompiledIx[] = [];
      if (acc.lamports < rent) {
        const deficit = rent - acc.lamports;
        ixs.push({
          programId: SYSTEM_PROGRAM_ID,
          keys: [
            { pubkey: op, isSigner: true, isWritable: true },
            { pubkey: bufferAddress, isSigner: false, isWritable: true },
          ],
          data: concat(u32le(2), u64le(deficit)), // SystemInstruction::Transfer
        });
      }
      ixs.push(
        ...buildAllocateAndAssignWithSeedIxs({
          payer: op,
          account: bufferAddress,
          base: seedSpec.base,
          seed: seedSpec.seed,
          space: PROOF_BUFFER_SPACE,
          owner: this.programId,
        }),
      );
      return ixs;
    }

    if (acc.owner !== this.programId || acc.data.length < PROOF_BUFFER_SPACE) {
      throw new Error(
        `ProofBuffer ${bufferAddress} has invalid owner (${acc.owner}) or size (${acc.data.length} < ${PROOF_BUFFER_SPACE}).`,
      );
    }
    const magic = acc.data.subarray(0, 8);
    const isZeroMagic = magic.every((b) => b === 0);
    if (!isZeroMagic) {
      if (!bytesEqual(magic, MAGIC_PROOF_BUF)) {
        throw new Error(`ProofBuffer ${bufferAddress} has unrecognized header magic.`);
      }
      if (!bytesEqual(acc.data.subarray(8, 40), opBytes)) {
        throw new Error(`ProofBuffer ${bufferAddress} is owned by a different operator key.`);
      }
    }
    this.readyBuffersCache.add(bufferAddress);
    return [];
  }

  async relayVault(params: RelayVaultParams): Promise<RelayResult> {
    // 1. Custom compiler callback takes priority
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
        uploadTxCount: Math.max(0, signatures.length - 2),
      };
    }

    // 2. Full Operator-Signed Pooled Upload + Auto-Seeded Buffer + Auto-ATA + Fused Verify + Settle Pipeline!
    if (this.signer && this.programId && params.settlementAccounts && params.settlementAccounts.length > 0) {
      const pid = this.programId;
      const op = this.signer.publicKey;
      const payload = params.auxBytes?.length ? concat(params.proofBytes, params.auxBytes) : params.proofBytes;
      const totalLen = payload.length;
      if (totalLen > MAX_PROOF_AND_AUX_BYTES) {
        throw new Error(`Proof + aux payload (${totalLen} B) exceeds ${MAX_PROOF_AND_AUX_BYTES} B buffer capacity.`);
      }

      const plan = parseSettlementPlan({
        kind: params.kind,
        settlementIxBytes: params.settlementIxBytes,
        settlementAccounts: params.settlementAccounts,
        pubInputsBytes: params.pubInputsBytes,
        feeOwner: this.feeOwner,
      });

      // Check buffer setup & missing ATAs up front (note: for 0x09/0x0A, missing ATAs are NEVER created before 0x08 verifies!).
      const [bufferSetupIxs, missingAtaIxs, bhUpload] = await Promise.all([
        this.resolveBufferSetupIxs(params.bufferAddress, params.bufferSeedSpec),
        this.resolveMissingAtaIxs({ plan, callerEnsureAtas: params.ensureAtas }),
        this.getLatestBlockhash(),
      ]);

      // Pre-size final settlement V1 envelope non-throwingly BEFORE uploading chunk 0!
      const preCheckAccs = params.settlementAccounts.map((a) => ({ ...a }));
      preCheckAccs[0] = { pubkey: op, isSigner: true, isWritable: true };
      if (params.kind === "exit") {
        preCheckAccs[params.bufferAccountIndex ?? 2] = { pubkey: params.bufferAddress, isSigner: false, isWritable: true };
      } else {
        const previewTk = deriveTicketPda(pid, op, 1n);
        preCheckAccs[params.ticketAccountIndex ?? 2] = { pubkey: previewTk.address, isSigner: false, isWritable: true };
        preCheckAccs[3] = { pubkey: op, isSigner: false, isWritable: true };
        if (params.bufferAccountIndex !== undefined && params.bufferAccountIndex < preCheckAccs.length) {
          preCheckAccs[params.bufferAccountIndex] = { pubkey: params.bufferAddress, isSigner: false, isWritable: true };
        }
      }

      const exitSettleIxsPreview: CompiledIx[] =
        params.kind === "exit"
          ? [...missingAtaIxs, { programId: pid, keys: preCheckAccs, data: params.settlementIxBytes }]
          : [{ programId: pid, keys: preCheckAccs, data: params.settlementIxBytes }];
      const previewSize = measureV1TxSize({
        feePayer: op,
        instructions: exitSettleIxsPreview,
        priorityFeeLamports: this.priorityFeeLamports,
        maxTxSize: this.maxTxSize,
        maxAccountLocks: this.maxAccountLocks,
        txVersion: this.txVersion,
        signerScheme: this.signerScheme,
      });
      if (!previewSize.fits) {
        throw new Error(
          `Settlement transaction requires ${previewSize.wireLength} B / ${previewSize.accountCount} accounts (max ${this.maxTxSize} B / ${this.maxAccountLocks}).`,
        );
      }

      // Dynamically size tail & chunks for 4,096 B (today), 8,192 B (SIMD-0742 Jan 2027), or 12,288 B (+ SIMD-0759 ML-DSA-44 Feb 2027)!
      const verifyBaseSize = measureV1TxSize({
        feePayer: op,
        instructions: [
          {
            programId: pid,
            keys: [
              { pubkey: op, isSigner: true, isWritable: true },
              { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
              { pubkey: deriveTicketPda(pid, op, 1n).address, isSigner: false, isWritable: true },
              { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
            ],
            data: new Uint8Array(2 + 8 + 1 + 32 + 272 + (params.auxBytes?.length ? 2 : 0)),
          },
        ],
        priorityFeeLamports: this.priorityFeeLamports,
        maxTxSize: this.maxTxSize,
        maxAccountLocks: this.maxAccountLocks,
        txVersion: this.txVersion,
        signerScheme: this.signerScheme,
      });
      const exitTailBudget = Math.max(0, this.maxTxSize - previewSize.wireLength - 16);
      const verifyTailBudget = Math.max(0, this.maxTxSize - verifyBaseSize.wireLength - 16);
      const maxTail =
        this.maxTxSize === SOLANA_TX_V1_MAX_SIZE && this.signerScheme === "ed25519"
          ? params.kind === "exit"
            ? Math.min(850, exitTailBudget)
            : Math.min(3_100, verifyTailBudget)
          : params.kind === "exit"
            ? exitTailBudget
            : verifyTailBudget;

      // Dynamically size chunk0 so atomic `[CreateAccountWithSeed] + 0x04 InitOrResetBuf` ALWAYS fits <= maxTxSize!
      const tx0BaseSize = measureV1TxSize({
        feePayer: op,
        instructions: [
          ...bufferSetupIxs,
          {
            programId: pid,
            keys: [
              { pubkey: op, isSigner: true, isWritable: true },
              { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
            ],
            data: new Uint8Array(10),
          },
        ],
        priorityFeeLamports: this.priorityFeeLamports,
        maxTxSize: this.maxTxSize,
        maxAccountLocks: this.maxAccountLocks,
        txVersion: this.txVersion,
        signerScheme: this.signerScheme,
      });
      const txChunkBaseSize = measureV1TxSize({
        feePayer: op,
        instructions: [
          {
            programId: pid,
            keys: [
              { pubkey: op, isSigner: true, isWritable: true },
              { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
            ],
            data: new Uint8Array(10),
          },
        ],
        priorityFeeLamports: this.priorityFeeLamports,
        maxTxSize: this.maxTxSize,
        maxAccountLocks: this.maxAccountLocks,
        txVersion: this.txVersion,
        signerScheme: this.signerScheme,
      });
      const rawMaxChunk0 = Math.max(0, this.maxTxSize - tx0BaseSize.wireLength - 16);
      const rawMaxChunk = Math.max(512, this.maxTxSize - txChunkBaseSize.wireLength - 16);
      const maxChunk0 =
        this.maxTxSize === SOLANA_TX_V1_MAX_SIZE && this.signerScheme === "ed25519"
          ? Math.min(3_300, rawMaxChunk0)
          : rawMaxChunk0;
      const maxChunk =
        this.maxTxSize === SOLANA_TX_V1_MAX_SIZE && this.signerScheme === "ed25519"
          ? Math.min(3_400, rawMaxChunk)
          : rawMaxChunk;
      const chunk0Len = Math.min(maxChunk0, Math.max(0, totalLen - maxTail));
      const uploadSigs: string[] = [];

      // 2a. Atomic `[CreateAccountWithSeed] + 0x04 InitOrResetBuf` with chunk0
      const d04 = concat(
        new Uint8Array([0x04]),
        u32le(totalLen),
        u32le(params.sessionId),
        new Uint8Array([0]),
        payload.subarray(0, chunk0Len),
      );
      const tx04 = compileAndSignV1Tx({
        signer: this.signer,
        recentBlockhash: bhUpload,
        instructions: [
          ...bufferSetupIxs,
          {
            programId: pid,
            keys: [
              { pubkey: op, isSigner: true, isWritable: true },
              { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
            ],
            data: d04,
          },
        ],
        computeUnitLimit: bufferSetupIxs.length > 0 ? 60_000 : 30_000,
        priorityFeeLamports: this.priorityFeeLamports,
        maxTxSize: this.maxTxSize,
        maxAccountLocks: this.maxAccountLocks,
        txVersion: this.txVersion,
      });
      const sig04 = await this.sendRawTransaction(tx04);
      await this.confirmSignature(sig04);
      if (bufferSetupIxs.length > 0) this.readyBuffersCache.add(params.bufferAddress);
      uploadSigs.push(sig04);

      // 2b. `0x05 WriteChunk` intermediate chunks
      let off = chunk0Len;
      let ci = 1;
      const chunkSigs: string[] = [];
      while (totalLen - off > maxTail) {
        const end = Math.min(off + maxChunk, totalLen - maxTail);
        const d05 = concat(
          new Uint8Array([0x05]),
          u32le(params.sessionId),
          new Uint8Array([ci++]),
          u32le(off),
          payload.subarray(off, end),
        );
        const tx05 = compileAndSignV1Tx({
          signer: this.signer,
          recentBlockhash: bhUpload,
          instructions: [
            {
              programId: pid,
              keys: [
                { pubkey: op, isSigner: true, isWritable: true },
                { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
              ],
              data: d05,
            },
          ],
          computeUnitLimit: 25_000,
          priorityFeeLamports: this.priorityFeeLamports,
          maxTxSize: this.maxTxSize,
          maxAccountLocks: this.maxAccountLocks,
          txVersion: this.txVersion,
        });
        const sig = await this.sendRawTransaction(tx05);
        chunkSigs.push(sig);
        uploadSigs.push(sig);
        off = end;
      }
      for (const cs of chunkSigs) await this.confirmSignature(cs);

      const tailOff = off;
      const tailBytes = payload.subarray(off);
      const signatures = [...uploadSigs];

      const patchFreshImtWitnesses = async (ixBytes: Uint8Array): Promise<Uint8Array> => {
        if (!this.refreshImtWitnesses || params.pubInputsBytes.length < 96) return ixBytes;
        const nf0 = params.pubInputsBytes.subarray(32, 64);
        const nf1 = params.pubInputsBytes.subarray(64, 96);
        const [w0, w1] = await this.refreshImtWitnesses(nf0, nf1);
        const out = ixBytes.slice();
        let wOff = -1;
        if (params.kind === "exit" && out.length >= 274 + 2080) wOff = 274;
        else if (params.kind === "escrow" && out.length >= 190 + 2080) wOff = 190;
        else if (params.kind === "transact" && out.length >= 4) {
          const nOut = out[1];
          const offT = 4 + nOut * 13;
          if (out.length === offT + 2080) wOff = offT;
        }
        if (wOff >= 0) {
          out.set(w0, wOff);
          out.set(w1, wOff + 1040);
        }
        return out;
      };

      if (params.kind === "exit") {
        // 2c-exit. Atomic `[CreateAssociatedTokenAccountIdempotent...] + fused 0x0B Exit`!
        // Invalid proofs revert atomically with ZERO ATA rent burned!
        const accounts = params.settlementAccounts.map((a) => ({ ...a }));
        accounts[0] = { pubkey: op, isSigner: true, isWritable: true };
        accounts[params.bufferAccountIndex ?? 2] = { pubkey: params.bufferAddress, isSigner: false, isWritable: true };
        const freshBase = await patchFreshImtWitnesses(params.settlementIxBytes);
        const exitData = tailBytes.length > 0 ? concat(freshBase, u32le(tailOff), tailBytes) : freshBase;
        const patched = exitData.slice();
        patched[1] |= FLAG_KEEP_BUFFER_OPEN;

        try {
          const { signature, slot } = await this.sendAndConfirmV1(
            [...missingAtaIxs, { programId: pid, keys: accounts, data: patched }],
            params.computeUnitLimit ?? 1_400_000,
          );
          for (const ix of missingAtaIxs) this.existingAtasCache.add(ix.keys[1].pubkey);
          signatures.push(signature);
          return {
            status: slot !== undefined ? "confirmed" : "submitted",
            signatures,
            finalSignature: signature,
            slot,
            uploadTxCount: uploadSigs.length,
          };
        } catch (err) {
          if (err instanceof ConfirmationTimeoutError) {
            signatures.push(err.signature);
            return {
              status: "submitted",
              signatures,
              finalSignature: err.signature,
              uploadTxCount: uploadSigs.length,
            };
          }
          throw err;
        }
      }

      // 2c-transact/escrow. Fused `0x08 VerifyAndMintTicket` FIRST -> confirm -> atomic ATA + `0x09`/`0x0A`!
      const tid = BigInt(Date.now()) * 1000n + BigInt(params.sessionId & 0x3ff);
      const tk = deriveTicketPda(pid, op, tid);
      const hasAux = Boolean(params.auxBytes && params.auxBytes.length > 0);
      const modeFlags = (params.mode & 0x0f) | FLAG_KEEP_BUFFER_OPEN | (hasAux ? VERIFY_FLAG_HAS_AUX : 0);
      const d08Parts: Uint8Array[] = [
        new Uint8Array([0x08, modeFlags]),
        u64le(tid),
        new Uint8Array([tk.bump]),
        base58Decode(op), // auth_exec locked to operator
        params.pubInputsBytes,
      ];
      if (hasAux) d08Parts.push(u16le(params.auxBytes!.length));
      if (tailBytes.length > 0) d08Parts.push(u32le(tailOff), tailBytes);
      const verRes = await this.sendAndConfirmV1(
        [
          {
            programId: pid,
            keys: [
              { pubkey: op, isSigner: true, isWritable: true },
              { pubkey: params.bufferAddress, isSigner: false, isWritable: true },
              { pubkey: tk.address, isSigner: false, isWritable: true },
              { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
            ],
            data: concat(...d08Parts),
          },
        ],
        1_400_000,
      );
      signatures.push(verRes.signature);

      const settleAccs = params.settlementAccounts.map((a) => ({ ...a }));
      settleAccs[0] = { pubkey: op, isSigner: true, isWritable: true };
      settleAccs[params.ticketAccountIndex ?? 2] = { pubkey: tk.address, isSigner: false, isWritable: true };
      settleAccs[3] = { pubkey: op, isSigner: false, isWritable: true };
      if (params.bufferAccountIndex !== undefined && params.bufferAccountIndex < settleAccs.length) {
        settleAccs[params.bufferAccountIndex] = { pubkey: params.bufferAddress, isSigner: false, isWritable: true };
      }
      const settleData = await patchFreshImtWitnesses(params.settlementIxBytes);
      if (params.kind === "transact" && settleData.length > 3) settleData[3] |= FLAG_KEEP_BUFFER_OPEN;
      if (params.kind === "escrow" && settleData.length > 4) settleData[4] |= FLAG_KEEP_BUFFER_OPEN;

      const settleIx: CompiledIx = { programId: pid, keys: settleAccs, data: settleData };
      const combinedIxs = [...missingAtaIxs, settleIx];
      const combinedFit = measureV1TxSize({
        feePayer: op,
        instructions: combinedIxs,
        priorityFeeLamports: this.priorityFeeLamports,
        maxTxSize: this.maxTxSize,
        maxAccountLocks: this.maxAccountLocks,
        txVersion: this.txVersion,
        signerScheme: this.signerScheme,
      });

      const baseCu = params.computeUnitLimit ?? (params.kind === "escrow" ? 800_000 : 350_000);
      const extraAtaCu = missingAtaIxs.length * 40_000;

      try {
        let finalIxs = combinedIxs;
        let finalCu = Math.min(1_400_000, baseCu + extraAtaCu);

        // Prefer atomic single-tx ATA + settlement so failed settlement reverts ATA rent too!
        // Only split into a setup tx if a large DeFi route + missing ATAs exceeds 4,096 B or 64 keys.
        if (missingAtaIxs.length > 0 && !combinedFit.fits) {
          const setupRes = await this.sendAndConfirmV1(missingAtaIxs, Math.min(400_000, 60_000 + extraAtaCu));
          signatures.push(setupRes.signature);
          for (const ix of missingAtaIxs) this.existingAtasCache.add(ix.keys[1].pubkey);
          finalIxs = [settleIx];
          finalCu = baseCu;
        }

        const setRes = await this.sendAndConfirmV1(finalIxs, finalCu);
        if (finalIxs.length > 1) {
          for (const ix of missingAtaIxs) this.existingAtasCache.add(ix.keys[1].pubkey);
        }
        signatures.push(setRes.signature);
        return {
          status: setRes.slot !== undefined ? "confirmed" : "submitted",
          signatures,
          finalSignature: setRes.signature,
          slot: setRes.slot,
          uploadTxCount: uploadSigs.length,
        };
      } catch (err) {
        if (err instanceof ConfirmationTimeoutError) {
          // Settlement transaction was broadcast and may still land on-chain — NEVER close its ticket or report failed!
          signatures.push(err.signature);
          return {
            status: "submitted",
            signatures,
            finalSignature: err.signature,
            uploadTxCount: uploadSigs.length,
          };
        }
        // Best-effort ticket rent reclamation (`0x0D CloseTicket`) so failed settlements never leak operator rent!
        try {
          await this.sendAndConfirmV1(
            [
              {
                programId: pid,
                keys: [
                  { pubkey: op, isSigner: true, isWritable: true },
                  { pubkey: tk.address, isSigner: false, isWritable: true },
                  { pubkey: op, isSigner: false, isWritable: true },
                ],
                data: new Uint8Array([0x0d]),
              },
            ],
            30_000,
          );
        } catch {
          // Ignore secondary cleanup error; ticket also expires cleanly after 300 slots
        }
        throw err;
      }
    }

    // 3. Pre-signed passthrough transaction mode
    const sig = await this.sendRawTransaction(params.settlementIxBytes);
    try {
      const slot = await this.confirmSignature(sig);
      return {
        status: slot !== undefined ? "confirmed" : "submitted",
        signatures: [sig],
        finalSignature: sig,
        slot,
      };
    } catch (err) {
      if (err instanceof ConfirmationTimeoutError) {
        return {
          status: "submitted",
          signatures: [sig],
          finalSignature: sig,
        };
      }
      throw err;
    }
  }

  async findMissingAccounts(addresses: string[]): Promise<string[]> {
    if (addresses.length === 0) return [];
    const missing: string[] = [];
    for (let off = 0; off < addresses.length; off += 100) {
      const batch = addresses.slice(off, off + 100);
      const infos = await this.getMultipleAccountsRaw(batch);
      for (let i = 0; i < batch.length; i++) {
        if (infos[i] === null) missing.push(batch[i]);
      }
    }
    return missing;
  }

  async countMissingBuffers(addresses: string[]): Promise<number | undefined> {
    if (addresses.length === 0) return 0;
    const missing = await this.findMissingAccounts(addresses);
    return missing.length;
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
          "Card relay only signs Audren Spending Card instructions (0x13 CardPay, 0x14 CardSwap, 0x15 CardSweepClose, 0x16 EmergencySweepCard).",
        );
      }
      const op = this.signer.publicKey;
      const accs = params.accounts.map((a) => ({ ...a }));
      accs[0] = { pubkey: op, isSigner: true, isWritable: true };
      const allowed = new Set(accs.map((a) => a.pubkey));
      const ataIxs: CompiledIx[] = [];
      if (this.autoCreateAtas && params.ensureAtas && params.ensureAtas.length > 0) {
        const specs = params.ensureAtas.slice(0, 2).filter((s) => s?.owner && s?.mint);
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
        const res = await this.sendAndConfirmV1(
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
          return {
            status: "submitted",
            signatures: [err.signature],
            finalSignature: err.signature,
          };
        }
        throw err;
      }
    }
    const sig = await this.sendRawTransaction(params.serializedTxBytes);
    try {
      const slot = await this.confirmSignature(sig);
      return {
        status: slot !== undefined ? "confirmed" : "submitted",
        signatures: [sig],
        finalSignature: sig,
        slot,
      };
    } catch (err) {
      if (err instanceof ConfirmationTimeoutError) {
        return {
          status: "submitted",
          signatures: [sig],
          finalSignature: sig,
        };
      }
      throw err;
    }
  }

  /** Build a real `PreopenSubmitter` that signs & confirms `0x03 OpenPage` transactions when a page hits 85%. */
  createPreopenSubmitter(poolPda: string): PreopenSubmitter | undefined {
    if (!this.signer || !this.programId) return undefined;
    const pid = this.programId;
    const op = this.signer.publicKey;
    return async (action: PagePreopenAction): Promise<string> => {
      const { signature } = await this.sendAndConfirmV1(
        [
          {
            programId: pid,
            keys: [
              { pubkey: op, isSigner: true, isWritable: true },
              { pubkey: poolPda, isSigner: false, isWritable: false },
              { pubkey: action.currentPagePda, isSigner: false, isWritable: false },
              { pubkey: action.targetPagePda, isSigner: false, isWritable: true },
              { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
            ],
            data: action.ixData,
          },
        ],
        60_000,
      );
      return signature;
    };
  }
}
