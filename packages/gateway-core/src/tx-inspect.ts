/**
 * Structural inspection of a client-signed Solana transaction offered to a passthrough gateway.
 *
 * A passthrough gateway holds no key and only forwards transactions that invoke the Audren program.
 * This module parses the four wire formats a client can produce (legacy, v0, Transaction v1 `0x81`
 * and SIMD-0759 Transaction v2 `0x82`), lists every invoked program with its instruction data, and
 * reads the transaction signature from the signed bytes.
 */

import { base58Encode } from "@audren-xyz/sdk";
import { GatewayHttpError } from "./errors.js";
import { ASSOCIATED_TOKEN_PROGRAM_ID } from "./pda.js";

export const COMPUTE_BUDGET_PROGRAM_ID = "ComputeBudget111111111111111111111111111111";

const TX_V1_PREFIX = 0x81;
const TX_V2_PREFIX = 0x82;
const V0_MESSAGE_PREFIX = 0x80;
const ML_DSA_44_PK_LEN = 1_312;
const ML_DSA_44_SIG_LEN = 2_420;

export interface InspectedInstruction {
  programId: string;
  accountCount: number;
  /** Index into the transaction's account keys of each account reference, in instruction order (repeats kept). */
  accountIndexes: number[];
  data: Uint8Array;
}

export interface InspectedTransaction {
  format: "legacy" | "v0" | "v1" | "v2";
  /** Base58 of the fee payer's raw signature bytes: the identifier Solana RPC reports for the transaction. */
  signature: string;
  feePayer: string;
  /** The transaction's static account keys, each listed once. */
  accountKeys: string[];
  /** Compute-unit limit carried in a v1 / v2 transaction's own configuration, when it sets one. */
  computeUnitLimit?: number;
  instructions: InspectedInstruction[];
}

function bad(reason: string): GatewayHttpError {
  return new GatewayHttpError(400, "INVALID_TRANSACTION", `serializedTxBase64 is not a well-formed Solana transaction (${reason}).`);
}

class Cursor {
  pos = 0;
  constructor(readonly bytes: Uint8Array) {}

  take(n: number, what: string): Uint8Array {
    if (n < 0 || this.pos + n > this.bytes.length) throw bad(`truncated ${what}`);
    const out = this.bytes.subarray(this.pos, this.pos + n);
    this.pos += n;
    return out;
  }

  u8(what: string): number {
    return this.take(1, what)[0];
  }

  u16le(what: string): number {
    const b = this.take(2, what);
    return b[0] | (b[1] << 8);
  }

  u32le(what: string): number {
    const b = this.take(4, what);
    return (b[0] | (b[1] << 8) | (b[2] << 16) | (b[3] << 24)) >>> 0;
  }

  /** Solana compact-u16 (`shortvec`) length. */
  shortU16(what: string): number {
    let value = 0;
    for (let i = 0; i < 3; i++) {
      const b = this.u8(what);
      value |= (b & 0x7f) << (7 * i);
      if ((b & 0x80) === 0) {
        if (i > 0 && b === 0) throw bad(`non-canonical ${what}`);
        return value;
      }
    }
    throw bad(`oversized ${what}`);
  }

  get done(): boolean {
    return this.pos === this.bytes.length;
  }
}

function parseLegacyOrV0(wire: Uint8Array): InspectedTransaction {
  const c = new Cursor(wire);
  const sigCount = c.shortU16("signature count");
  if (sigCount < 1 || sigCount > 19) throw bad("signature count out of range");
  const firstSig = c.take(64, "signature");
  c.take(64 * (sigCount - 1), "signatures");
  let format: "legacy" | "v0" = "legacy";
  if (wire[c.pos] !== undefined && (wire[c.pos] & 0x80) !== 0) {
    if (c.u8("message version") !== V0_MESSAGE_PREFIX) throw bad("unsupported message version");
    format = "v0";
  }
  const numRequiredSignatures = c.u8("header");
  c.take(2, "header");
  if (numRequiredSignatures !== sigCount) throw bad("signature count does not match header");
  const keyCount = c.shortU16("account count");
  if (keyCount < 1 || keyCount > 256) throw bad("account count out of range");
  const keys: string[] = [];
  for (let i = 0; i < keyCount; i++) keys.push(base58Encode(c.take(32, "account key")));
  c.take(32, "recent blockhash");
  const ixCount = c.shortU16("instruction count");
  if (ixCount < 1 || ixCount > 64) throw bad("instruction count out of range");
  const instructions: InspectedInstruction[] = [];
  for (let i = 0; i < ixCount; i++) {
    const programIdx = c.u8("program index");
    // A program id is always a static account key, never one loaded through an address lookup table.
    if (programIdx >= keyCount) throw bad("program index out of range");
    const accountCount = c.shortU16("instruction account count");
    const accountIndexes = Array.from(c.take(accountCount, "instruction accounts"));
    const dataLen = c.shortU16("instruction data length");
    instructions.push({ programId: keys[programIdx], accountCount, accountIndexes, data: c.take(dataLen, "instruction data").slice() });
  }
  if (format === "v0") {
    const lookupCount = c.shortU16("address lookup count");
    for (let i = 0; i < lookupCount; i++) {
      c.take(32, "lookup table key");
      c.take(c.shortU16("lookup writable count"), "lookup writable indexes");
      c.take(c.shortU16("lookup readonly count"), "lookup readonly indexes");
    }
  }
  if (!c.done) throw bad("trailing bytes");
  return { format, signature: base58Encode(firstSig), feePayer: keys[0], accountKeys: keys, instructions };
}

function parseV1OrV2(wire: Uint8Array): InspectedTransaction {
  const c = new Cursor(wire);
  const prefix = c.u8("prefix");
  const numRequiredSignatures = c.u8("header");
  c.take(2, "header");
  if (numRequiredSignatures < 1 || numRequiredSignatures > 12) throw bad("signature count out of range");
  const configMask = c.u32le("config mask");
  c.take(32, "recent blockhash");
  const ixCount = c.u8("instruction count");
  const keyCount = c.u8("account count");
  if (ixCount < 1 || ixCount > 64 || keyCount < 1) throw bad("instruction or account count out of range");
  const keys: string[] = [];
  for (let i = 0; i < keyCount; i++) keys.push(base58Encode(c.take(32, "account key")));
  if ((configMask & 0b11) !== 0) c.take(8, "priority fee");
  let computeUnitLimit: number | undefined;
  if ((configMask & 0b100) !== 0) {
    const raw = c.take(4, "compute unit limit");
    computeUnitLimit = (raw[0] | (raw[1] << 8) | (raw[2] << 16) | (raw[3] << 24)) >>> 0;
  }
  if ((configMask & 0b1000) !== 0) c.take(4, "loaded data limit");
  if ((configMask & 0b10000) !== 0) c.take(4, "heap size");
  if ((configMask & ~0b11111) !== 0) throw bad("unknown config bits");
  const headers: Array<{ programIdx: number; accountCount: number; dataLen: number }> = [];
  for (let i = 0; i < ixCount; i++) {
    const programIdx = c.u8("program index");
    const accountCount = c.u8("instruction account count");
    const dataLen = c.u16le("instruction data length");
    if (programIdx >= keyCount) throw bad("program index out of range");
    headers.push({ programIdx, accountCount, dataLen });
  }
  const instructions: InspectedInstruction[] = [];
  for (const h of headers) {
    const accountIndexes = Array.from(c.take(h.accountCount, "instruction accounts"));
    instructions.push({
      programId: keys[h.programIdx],
      accountCount: h.accountCount,
      accountIndexes,
      data: c.take(h.dataLen, "instruction data").slice(),
    });
  }
  let firstRawSig: Uint8Array | undefined;
  for (let i = 0; i < numRequiredSignatures; i++) {
    let raw: Uint8Array;
    if (prefix === TX_V1_PREFIX) {
      raw = c.take(64, "signature");
    } else {
      const scheme = c.u8("signature scheme");
      if (scheme === 0x00) raw = c.take(64, "Ed25519 signature");
      else if (scheme === 0x01) {
        c.take(1 + ML_DSA_44_PK_LEN, "ML-DSA-44 public key");
        raw = c.take(ML_DSA_44_SIG_LEN, "ML-DSA-44 signature");
      } else throw bad("unknown signature scheme");
    }
    if (i === 0) firstRawSig = raw;
  }
  if (!c.done) throw bad("trailing bytes");
  return {
    format: prefix === TX_V1_PREFIX ? "v1" : "v2",
    signature: base58Encode(firstRawSig!),
    feePayer: keys[0],
    accountKeys: keys,
    ...(computeUnitLimit !== undefined ? { computeUnitLimit } : {}),
    instructions,
  };
}

export function inspectSerializedTransaction(wire: Uint8Array): InspectedTransaction {
  if (wire.length < 100) throw bad("too short");
  return wire[0] === TX_V1_PREFIX || wire[0] === TX_V2_PREFIX ? parseV1OrV2(wire) : parseLegacyOrV0(wire);
}

/**
 * Enforces what a passthrough gateway forwards: at least one instruction of `audrenProgramId`, and
 * otherwise only Compute Budget instructions and Associated Token Account `Create` /
 * `CreateIdempotent`. Returns the inspected transaction.
 */
export function assertAudrenOnlyTransaction(wire: Uint8Array, audrenProgramId: string): InspectedTransaction {
  const tx = inspectSerializedTransaction(wire);
  let audrenInstructions = 0;
  for (const ix of tx.instructions) {
    if (ix.programId === audrenProgramId) {
      audrenInstructions += 1;
    } else if (ix.programId === COMPUTE_BUDGET_PROGRAM_ID) {
      continue;
    } else if (ix.programId === ASSOCIATED_TOKEN_PROGRAM_ID) {
      const isCreate = ix.data.length === 0 || (ix.data.length === 1 && (ix.data[0] === 0 || ix.data[0] === 1));
      if (!isCreate) {
        throw new GatewayHttpError(
          422,
          "TRANSACTION_NOT_ALLOWED",
          "This gateway forwards Associated Token Account instructions only when they create a token account.",
        );
      }
    } else {
      throw new GatewayHttpError(
        422,
        "TRANSACTION_NOT_ALLOWED",
        `This gateway only forwards transactions for the Audren program ${audrenProgramId} (with optional Compute Budget and Associated Token Account creation instructions); found an instruction for ${ix.programId}.`,
      );
    }
  }
  if (audrenInstructions === 0) {
    throw new GatewayHttpError(
      422,
      "TRANSACTION_NOT_ALLOWED",
      `This gateway only forwards transactions that invoke the Audren program ${audrenProgramId}.`,
    );
  }
  return tx;
}
