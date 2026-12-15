/**
 * Canonical Solana Base58 + PDA Derivation for Zero-Indexer `gMA` Gateways (`audren_*`).
 * Matches `crates/audren-client/src/pda.rs` and `@audren-xyz/sdk` bit-for-bit.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import { ed25519 } from "@noble/curves/ed25519.js";
import type { GmaAddressDeriver } from "./gma-sync.js";

const B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const B58_MAP = new Int8Array(128).fill(-1);
for (let i = 0; i < B58.length; i++) B58_MAP[B58.charCodeAt(i)] = i;

const TE = new TextEncoder();
const PDA_MARKER = TE.encode("ProgramDerivedAddress");
const SEED_POOL = TE.encode("audren_pool");
const SEED_VAULT = TE.encode("audren_vault");
const SEED_LEDGER = TE.encode("audren_ledger");
const SEED_KEM = TE.encode("audren_kem");
const SEED_TICKET = TE.encode("audren_ticket");

export const DEFAULT_PROGRAM_ID = "AUDDNwUhY7YPFQ7iwFev8mM1mByrTyW84oeNqeSxH3De";
export const SYSTEM_PROGRAM_ID = "11111111111111111111111111111111";
export const SPL_TOKEN_PROGRAM_ID = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA";
export const TOKEN_2022_PROGRAM_ID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb";
export const ASSOCIATED_TOKEN_PROGRAM_ID = "ATokenGPvbdGVxr1b2hvZbsiqW5xWH25efTNsLJA8knL";
export const WSOL_MINT = "So11111111111111111111111111111111111111112";
export const USDC_MINT_MAINNET = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v";
export const USDT_MINT_MAINNET = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB";
export const USDS_MINT_MAINNET = "USDSwr9ApdHk5bvJKMjzff41FfuX8bSxdKcR81vTwcA";
export const USDC_MINT_DEVNET = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU";
export const PROOF_BUFFER_SPACE = 36_048;
export const MAX_CREATE_WITH_SEED_LEN = 32;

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

export function base58Encode(bytes: Uint8Array): string {
  let zeros = 0;
  while (zeros < bytes.length && bytes[zeros] === 0) zeros++;
  let num = 0n;
  for (let i = zeros; i < bytes.length; i++) num = (num << 8n) | BigInt(bytes[i]);
  const chars: string[] = [];
  while (num > 0n) {
    chars.push(B58[Number(num % 58n)]);
    num /= 58n;
  }
  return "1".repeat(zeros) + chars.reverse().join("");
}

export function base58Decode(str: string): Uint8Array {
  let zeros = 0;
  while (zeros < str.length && str[zeros] === "1") zeros++;
  let num = 0n;
  for (let i = zeros; i < str.length; i++) {
    const c = str.charCodeAt(i);
    const v = c < 128 ? B58_MAP[c] : -1;
    if (v < 0) throw new Error(`Invalid base58 character '${str[i]}'`);
    num = num * 58n + BigInt(v);
  }
  const bytes: number[] = [];
  while (num > 0n) {
    bytes.push(Number(num & 0xffn));
    num >>= 8n;
  }
  const out = new Uint8Array(zeros + bytes.length);
  for (let i = 0; i < bytes.length; i++) out[zeros + i] = bytes[bytes.length - 1 - i];
  return out;
}

function isOnCurve(bytes: Uint8Array): boolean {
  try {
    ed25519.Point.fromBytes(bytes);
    return true;
  } catch {
    return false;
  }
}

export function findProgramAddress(seeds: Uint8Array[], programId: string): { address: string; bump: number } {
  const pid = base58Decode(programId);
  if (pid.length !== 32) throw new Error(`Invalid Solana programId length: ${pid.length}`);
  for (let bump = 255; bump >= 0; bump--) {
    const candidate = sha256(concat(...seeds, new Uint8Array([bump]), pid, PDA_MARKER));
    if (!isOnCurve(candidate)) return { address: base58Encode(candidate), bump };
  }
  throw new Error("Unable to derive valid PDA");
}

function u32le(v: number): Uint8Array {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, v >>> 0, true);
  return b;
}

function u64le(v: bigint): Uint8Array {
  const b = new Uint8Array(8);
  new DataView(b.buffer).setBigUint64(0, v, true);
  return b;
}

export const derivePoolPda = (programId: string): string => findProgramAddress([SEED_POOL], programId).address;
export const deriveVaultAuthPda = (programId: string): string => findProgramAddress([SEED_VAULT], programId).address;
export const deriveLedgerPagePda = (programId: string, seq: number): string =>
  findProgramAddress([SEED_LEDGER, u32le(seq)], programId).address;
export const deriveKemPagePda = (programId: string, seq: number): string =>
  findProgramAddress([SEED_KEM, u32le(seq)], programId).address;
export const deriveTicketPda = (programId: string, owner: string, nonce: bigint): { address: string; bump: number } =>
  findProgramAddress([SEED_TICKET, base58Decode(owner), u64le(nonce)], programId);
export const deriveAssociatedTokenAddress = (
  owner: string,
  mint: string,
  tokenProgramId = SPL_TOKEN_PROGRAM_ID,
): string =>
  findProgramAddress([base58Decode(owner), base58Decode(tokenProgramId), base58Decode(mint)], ASSOCIATED_TOKEN_PROGRAM_ID)
    .address;

/**
 * Exact Solana `Pubkey::create_with_seed(base, seed, owner)` derivation:
 * `SHA-256(base[32] || utf8(seed) || owner[32])` (no PDA marker or bump).
 */
export function deriveAddressWithSeed(base: string, seed: string, owner: string): string {
  const baseBytes = base58Decode(base);
  const ownerBytes = base58Decode(owner);
  const seedBytes = TE.encode(seed);
  if (baseBytes.length !== 32) throw new Error(`Invalid base pubkey length ${baseBytes.length}`);
  if (ownerBytes.length !== 32) throw new Error(`Invalid owner pubkey length ${ownerBytes.length}`);
  if (seedBytes.length > MAX_CREATE_WITH_SEED_LEN) {
    throw new Error(`Seed '${seed}' exceeds Solana 32-byte limit (${seedBytes.length} bytes)`);
  }
  return base58Encode(sha256(concat(baseBytes, seedBytes, ownerBytes)));
}

export interface DeterministicProofBuffer {
  address: string;
  base: string;
  seed: string;
  owner: string;
}

/**
 * Derives `count` deterministic `36,048 B` pooled ProofBuffer addresses owned by `programId`
 * directly from the operator's `feePayer` key — zero manual `POOLED_BUFFERS` config required!
 */
export function deriveDeterministicProofBuffers(
  feePayer: string,
  programId: string,
  count: number,
  seedPrefix = "audren_buf_",
): DeterministicProofBuffer[] {
  const n = Math.max(0, Math.min(16, Math.floor(count)));
  const out: DeterministicProofBuffer[] = [];
  for (let i = 0; i < n; i++) {
    const seed = `${seedPrefix}${i}`;
    out.push({
      address: deriveAddressWithSeed(feePayer, seed, programId),
      base: feePayer,
      seed,
      owner: programId,
    });
  }
  return out;
}

/** Canonical `GmaAddressDeriver` deriving exact Solana base58 PDAs for any Audren program ID. */
export function createGmaAddressDeriver(programId: string, poolPdaOverride?: string): GmaAddressDeriver {
  const poolPda = poolPdaOverride && poolPdaOverride.length >= 32 ? poolPdaOverride : derivePoolPda(programId);
  return {
    poolPda,
    ledgerPagePda: (seq) => deriveLedgerPagePda(programId, seq),
    kemPagePda: (seq) => deriveKemPagePda(programId, seq),
  };
}
