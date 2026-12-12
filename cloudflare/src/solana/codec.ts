import {
  ASSOCIATED_TOKEN_PROGRAM_ID as ASSOCIATED_TOKEN_PROGRAM_ID_STR,
  CLASSIC_TOKEN_PROGRAM_ID as CLASSIC_TOKEN_PROGRAM_ID_STR,
  SOLANA_TX_V1_MAX_SIZE,
  SYSTEM_PROGRAM_ID as SYSTEM_PROGRAM_ID_STR,
  TOKEN_2022_PROGRAM_ID as TOKEN_2022_PROGRAM_ID_STR,
  WSOL_MINT as WSOL_MINT_STR,
  base58Decode as sdkBase58Decode,
  base58Encode,
  buildCreateAtaIdempotentInstruction,
  compileV1Message,
  deriveAssociatedTokenAddressSync,
  serializeV1Transaction,
  type V1TransactionConfig,
} from '@audren-xyz/sdk'
import { ed25519 } from '@noble/curves/ed25519.js'
import { sha256 } from '@noble/hashes/sha2.js'
import type { SolanaInstruction } from '../types'

export {
  ASSOCIATED_TOKEN_PROGRAM_ID_STR,
  CLASSIC_TOKEN_PROGRAM_ID_STR,
  SOLANA_TX_V1_MAX_SIZE,
  SYSTEM_PROGRAM_ID_STR,
  TOKEN_2022_PROGRAM_ID_STR,
  WSOL_MINT_STR,
  base58Encode,
}

export const SYSTEM_PROGRAM_ID = sdkBase58Decode(SYSTEM_PROGRAM_ID_STR)
export const CLASSIC_TOKEN_PROGRAM_ID = sdkBase58Decode(CLASSIC_TOKEN_PROGRAM_ID_STR)
export const TOKEN_2022_PROGRAM_ID = sdkBase58Decode(TOKEN_2022_PROGRAM_ID_STR)
export const WSOL_MINT = sdkBase58Decode(WSOL_MINT_STR)

// Re-exported from `@audren-xyz/sdk` (`4_096 B` live Mainnet Tx v1; `SIMD-0742` targets `8_192 B`
// behind a future feature gate; `SIMD-0759` proposes a separate v2 typed-signer envelope).
export const SOLANA_TX_V1_MAX_ACCOUNTS = 64

const UTF8_ENC = new TextEncoder()

export function utf8(s: string): Uint8Array {
  return UTF8_ENC.encode(s)
}

export function isValidBase58PubkeyLen(s: string): boolean {
  return typeof s === 'string' && s.length >= 32 && s.length <= 44
}

export function base58Decode(s: string, maxLen = 64): Uint8Array {
  if (s.length > maxLen) throw new Error('Base58 string exceeds maximum length')
  return sdkBase58Decode(s)
}

export function isValidPubkey(s: unknown): s is string {
  if (typeof s !== 'string' || !isValidBase58PubkeyLen(s)) return false
  try {
    return sdkBase58Decode(s).byteLength === 32
  } catch {
    return false
  }
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false
  let diff = 0
  for (let i = 0; i < a.byteLength; i++) diff |= a[i]! ^ b[i]!
  return diff === 0
}

export function timingSafeEqualStr(a: string, b: string): boolean {
  // Compare fixed 32-byte SHA-256 digests so string-length differences never create a timing knee.
  const da = sha256(utf8(a))
  const db = sha256(utf8(b))
  let diff = 0
  for (let i = 0; i < 32; i++) {
    diff |= da[i]! ^ db[i]!
  }
  return diff === 0
}

export function toHex(bytes: Uint8Array): string {
  let out = ''
  for (let i = 0; i < bytes.byteLength; i++) {
    out += bytes[i]!.toString(16).padStart(2, '0')
  }
  return out
}

export function fromHex(hex: string): Uint8Array | null {
  const clean = hex.trim().replace(/^0x/i, '')
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return null
  const out = new Uint8Array(clean.length / 2)
  for (let i = 0; i < out.byteLength; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

export function toBase64(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]!)
  return btoa(bin)
}

export function fromBase64(b64: string): Uint8Array {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export function readU16le(buf: Uint8Array, off: number): number {
  return new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint16(off, true)
}

export function readU32le(buf: Uint8Array, off: number): number {
  return new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getUint32(off, true)
}

export function readU64le(buf: Uint8Array, off: number): bigint {
  return new DataView(buf.buffer, buf.byteOffset, buf.byteLength).getBigUint64(off, true)
}

export function readSplTokenAccountAmount(bytes: Uint8Array | null | undefined): bigint {
  if (!bytes || bytes.byteLength < 72) return 0n
  return readU64le(bytes, 64)
}

export function deriveAta(owner: Uint8Array, tokenProgram: Uint8Array, mint: Uint8Array): Uint8Array {
  return deriveAssociatedTokenAddressSync(owner, mint, tokenProgram).addressBytes
}

export function buildCreateAtaIdempotentIx(params: {
  payer: Uint8Array
  ata: Uint8Array
  owner: Uint8Array
  mint: Uint8Array
  tokenProgram: Uint8Array
}): SolanaInstruction {
  const ix = buildCreateAtaIdempotentInstruction({
    payer: base58Encode(params.payer),
    ata: base58Encode(params.ata),
    owner: base58Encode(params.owner),
    mint: base58Encode(params.mint),
    tokenProgram: base58Encode(params.tokenProgram),
  })
  return {
    programId: sdkBase58Decode(ix.programId),
    accounts: ix.accounts.map((a) => ({
      pubkey: sdkBase58Decode(a.pubkey),
      isSigner: a.isSigner,
      isWritable: a.isWritable,
    })),
    data: ix.data,
  }
}

/** Build SPL Token / Token-2022 `CloseAccount` instruction (discriminator `9`). */
export function buildCloseAccountIx(params: {
  account: Uint8Array
  destination: Uint8Array
  authority: Uint8Array
  tokenProgram: Uint8Array
}): SolanaInstruction {
  return {
    programId: params.tokenProgram,
    accounts: [
      { pubkey: params.account, isSigner: false, isWritable: true },
      { pubkey: params.destination, isSigner: false, isWritable: true },
      { pubkey: params.authority, isSigner: true, isWritable: false },
    ],
    data: Uint8Array.of(9),
  }
}

export interface SignedV1Transaction {
  wireBytes: Uint8Array
  signature: string
  messageBytes: Uint8Array
  uniqueAccountCount: number
}

export function estimateV1TxWireLen(
  feePayer: Uint8Array,
  instructions: SolanaInstruction[],
  config?: V1TransactionConfig,
): { wireLen: number; uniqueAccountCount: number } {
  // Compute exact Transaction v1 wire length directly without calling compileV1Message
  // so >64 accounts or >4,096 B return gracefully for proactive OpenPage drop fallback / 400 TX_TOO_LARGE.
  const unique = new Set<string>([base58Encode(feePayer)])
  let ixBytes = 0
  for (const ix of instructions) {
    unique.add(base58Encode(ix.programId))
    for (const acc of ix.accounts) {
      unique.add(base58Encode(acc.pubkey))
    }
    ixBytes += 4 + ix.accounts.length + ix.data.byteLength
  }
  // Exact TransactionConfig byte length: priorityFee(8) + cuLimit(4) + loadedDataSize(4, always encoded) + heapSize(4)
  const configBytes = config
    ? (config.priorityFeeLamports !== undefined ? 8 : 0) +
      (config.computeUnitLimit !== undefined ? 4 : 0) +
      4 +
      (config.heapSize !== undefined ? 4 : 0)
    : 16
  // 42 B fixed header + unique*32 B keys + configBytes + ixBytes + 64 B sole signature
  const wireLen = 42 + unique.size * 32 + configBytes + ixBytes + 64
  return {
    wireLen,
    uniqueAccountCount: unique.size,
  }
}

/**
 * Build an unsigned Solana Transaction v1 wire buffer with an all-zero 64-byte placeholder
 * signature for `simulateTransaction(..., { sigVerify: false })`.
 *
 * Keeps the fee-payer Ed25519 signing key strictly gated behind simulation, SOL cost-ceiling,
 * budget authorization, and `onBeforeBroadcast` screening hooks so the read RPC never receives
 * a valid signed transaction prior to full policy approval.
 */
export function buildUnsignedV1TransactionForSimulation(
  feePayerPubkey: Uint8Array,
  recentBlockhashB58: string,
  instructions: SolanaInstruction[],
  config: V1TransactionConfig,
): { wireBytes: Uint8Array; messageBytes: Uint8Array; uniqueAccountCount: number } {
  if (instructions.length === 0 || instructions.length > 64) {
    throw new Error(`Solana Transaction v1 instruction count must be 1..=64 (got ${instructions.length})`)
  }
  if (feePayerPubkey.byteLength !== 32) {
    throw new Error('Invalid feePayerPubkey length')
  }
  const blockhashBytes = sdkBase58Decode(recentBlockhashB58)
  if (blockhashBytes.byteLength !== 32) {
    throw new Error('Invalid recentBlockhash length')
  }
  const compiled = compileV1Message({
    feePayer: feePayerPubkey,
    recentBlockhash: blockhashBytes,
    instructions,
    config,
  })
  const uniqueAccountCount = compiled.messageBytes[41] ?? 0
  if (uniqueAccountCount > SOLANA_TX_V1_MAX_ACCOUNTS) {
    throw new Error(`Solana Transaction v1 exceeds ${SOLANA_TX_V1_MAX_ACCOUNTS} accounts`)
  }
  const wireBytes = serializeV1Transaction(compiled, [new Uint8Array(64)])
  if (wireBytes.byteLength > SOLANA_TX_V1_MAX_SIZE) {
    throw new Error(
      `Solana Transaction v1 exceeds ${SOLANA_TX_V1_MAX_SIZE} B (${wireBytes.byteLength} B)`,
    )
  }
  return {
    wireBytes,
    messageBytes: compiled.messageBytes,
    uniqueAccountCount,
  }
}

export function buildAndSignV1Transaction(
  secret32: Uint8Array,
  recentBlockhashB58: string,
  instructions: SolanaInstruction[],
  config: V1TransactionConfig,
): SignedV1Transaction {
  if (instructions.length === 0 || instructions.length > 64) {
    throw new Error(`Solana Transaction v1 instruction count must be 1..=64 (got ${instructions.length})`)
  }
  const feePayer = ed25519.getPublicKey(secret32)
  const blockhashBytes = sdkBase58Decode(recentBlockhashB58)
  if (blockhashBytes.byteLength !== 32) {
    throw new Error('Invalid recentBlockhash length')
  }
  const compiled = compileV1Message({
    feePayer,
    recentBlockhash: blockhashBytes,
    instructions,
    config,
  })
  const uniqueAccountCount = compiled.messageBytes[41] ?? 0
  if (uniqueAccountCount > SOLANA_TX_V1_MAX_ACCOUNTS) {
    throw new Error(`Solana Transaction v1 exceeds ${SOLANA_TX_V1_MAX_ACCOUNTS} accounts`)
  }
  const sig = ed25519.sign(compiled.messageBytes, secret32)
  const wireBytes = serializeV1Transaction(compiled, [sig])
  if (wireBytes.byteLength > SOLANA_TX_V1_MAX_SIZE) {
    throw new Error(
      `Solana Transaction v1 exceeds ${SOLANA_TX_V1_MAX_SIZE} B (${wireBytes.byteLength} B)`,
    )
  }
  return {
    wireBytes,
    signature: base58Encode(sig),
    messageBytes: compiled.messageBytes,
    uniqueAccountCount,
  }
}
