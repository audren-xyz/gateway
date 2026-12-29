/**
 * Quote ids that carry their own terms.
 *
 * A `quoteId` is the priced scope of a relay and the fee for it, authenticated with a key derived
 * from the operator's secret. Any instance of the gateway can check one without having issued it, and
 * nothing is stored per quote.
 */

import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";

export interface QuoteTerms {
  /** Index of the operation in `QUOTE_OPERATIONS`. */
  operation: number;
  suiteId: number;
  kemCount: number;
  nOut: number;
  extraAtaCount: number;
  resumable: boolean;
  /** The fee includes creating the gateway's own fee token account. */
  createsFeeAccount: boolean;
  /** Unix seconds after which the quote is void. */
  expiresAtSec: number;
  totalFeeAtomic: bigint;
  /** What of it reaches the operator at the transfer fee its mint took when the quote was given; by default all of it. */
  netFeeAtomic?: bigint;
  quotedLamportsTotal: bigint;
  /** Amortised page rent inside the fee. */
  amortizedRentLamports: bigint;
  ataCreationRentLamports: bigint;
  escrowTicketRentLamports: bigint;
  /** Rent of the ledger accounts the fee pays the settlement to open. */
  ledgerOpenRentLamports: bigint;
  feeMint: string;
}

const PREFIX = "q2_";
const DOMAIN = new TextEncoder().encode("audren-gateway/quote/v2");
const MINT_TAG_LEN = 12;
/** Random bytes that tell two quotes with the same terms apart: each is used for one payment. */
const NONCE_LEN = 6;
const MAC_LEN = 16;
/** Bytes of each amount, in the order they are written. Six bytes hold more lamports than any rent can take. */
const AMOUNT_BYTES = [8, 8, 8, 6, 6, 6, 6] as const;
const AMOUNTS_AT = 6 + 4;
const MINT_TAG_AT = AMOUNTS_AT + AMOUNT_BYTES.reduce((sum, bytes) => sum + bytes, 0);
const PAYLOAD_LEN = MINT_TAG_AT + MINT_TAG_LEN + NONCE_LEN;
const UTF8 = new TextEncoder();

function toBase64Url(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(s: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(s)) return null;
  try {
    const bin = atob(s.replace(/-/g, "+").replace(/_/g, "/"));
    const out = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    // One quote has one spelling: base64 leaves spare bits in the last character.
    return toBase64Url(out) === s ? out : null;
  } catch {
    return null;
  }
}

function mintTag(mint: string): Uint8Array {
  return sha256(UTF8.encode(mint)).slice(0, MINT_TAG_LEN);
}

function macOf(key: Uint8Array, payload: Uint8Array): Uint8Array {
  const msg = new Uint8Array(DOMAIN.length + payload.length);
  msg.set(DOMAIN, 0);
  msg.set(payload, DOMAIN.length);
  return hmac(sha256, key, msg).slice(0, MAC_LEN);
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function sealQuote(key: Uint8Array, t: QuoteTerms): string {
  const payload = new Uint8Array(PAYLOAD_LEN);
  const view = new DataView(payload.buffer);
  payload.set([t.operation, t.suiteId, t.kemCount, t.nOut, t.extraAtaCount, (t.resumable ? 1 : 0) | (t.createsFeeAccount ? 2 : 0)], 0);
  view.setUint32(6, t.expiresAtSec, true);
  const amounts = [
    t.totalFeeAtomic,
    t.netFeeAtomic ?? t.totalFeeAtomic,
    t.quotedLamportsTotal,
    t.amortizedRentLamports,
    t.ataCreationRentLamports,
    t.escrowTicketRentLamports,
    t.ledgerOpenRentLamports,
  ];
  let at = AMOUNTS_AT;
  AMOUNT_BYTES.forEach((bytes, i) => {
    if (amounts[i] < 0n || amounts[i] >> BigInt(8 * bytes) !== 0n) throw new RangeError("An amount does not fit a quote.");
    for (let b = 0; b < bytes; b++) payload[at++] = Number((amounts[i] >> BigInt(8 * b)) & 0xffn);
  });
  payload.set(mintTag(t.feeMint), MINT_TAG_AT);
  payload.set(crypto.getRandomValues(new Uint8Array(NONCE_LEN)), MINT_TAG_AT + MINT_TAG_LEN);
  const mac = macOf(key, payload);
  const token = new Uint8Array(PAYLOAD_LEN + MAC_LEN);
  token.set(payload, 0);
  token.set(mac, PAYLOAD_LEN);
  return PREFIX + toBase64Url(token);
}

export type OpenedQuote = Omit<QuoteTerms, "feeMint" | "netFeeAtomic"> & {
  netFeeAtomic: bigint;
  /** Whether the quote was priced in `mint`. */
  isForMint(mint: string): boolean;
};

/** The terms of a quote this key sealed, or `null` for anything else. */
export function openQuote(key: Uint8Array, quoteId: string): OpenedQuote | null {
  if (!quoteId.startsWith(PREFIX)) return null;
  const token = fromBase64Url(quoteId.slice(PREFIX.length));
  if (!token || token.length !== PAYLOAD_LEN + MAC_LEN) return null;
  const payload = token.subarray(0, PAYLOAD_LEN);
  if (!equal(macOf(key, payload), token.subarray(PAYLOAD_LEN))) return null;
  const view = new DataView(token.buffer, token.byteOffset, token.byteLength);
  let at = AMOUNTS_AT;
  const amounts = AMOUNT_BYTES.map((bytes) => {
    let amount = 0n;
    for (let b = bytes - 1; b >= 0; b--) amount = (amount << 8n) | BigInt(payload[at + b]);
    at += bytes;
    return amount;
  });
  const tag = payload.slice(MINT_TAG_AT, MINT_TAG_AT + MINT_TAG_LEN);
  return {
    operation: payload[0],
    suiteId: payload[1],
    kemCount: payload[2],
    nOut: payload[3],
    extraAtaCount: payload[4],
    resumable: (payload[5] & 1) !== 0,
    createsFeeAccount: (payload[5] & 2) !== 0,
    expiresAtSec: view.getUint32(6, true),
    totalFeeAtomic: amounts[0],
    netFeeAtomic: amounts[1],
    quotedLamportsTotal: amounts[2],
    amortizedRentLamports: amounts[3],
    ataCreationRentLamports: amounts[4],
    escrowTicketRentLamports: amounts[5],
    ledgerOpenRentLamports: amounts[6],
    isForMint: (mint) => equal(mintTag(mint), tag),
  };
}

/** The quote key of an operator secret. It authenticates quotes only; it is not a signing key. */
export function deriveQuoteKey(operatorSecret: Uint8Array): Uint8Array {
  return hmac(sha256, UTF8.encode("audren-gateway/quote-key/v1"), operatorSecret);
}

/** The key of one gateway: `scope` lists everything its quotes depend on besides their own terms. */
export function gatewayQuoteKey(quoteKey: Uint8Array, scope: readonly string[]): Uint8Array {
  return hmac(sha256, quoteKey, UTF8.encode(JSON.stringify(scope)));
}
