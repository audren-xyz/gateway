/**
 * Input bounds applied at the gateway boundary before any decode, derivation, RPC call or proof
 * verification, plus the bounded containers used for every map keyed by caller-supplied values.
 */

import { sha256 } from "@noble/hashes/sha2.js";
import { base58Decode, bytesToHex } from "@audren-xyz/sdk";
import { GatewayHttpError } from "./errors.js";

/** A base58 Solana address is 32..44 characters; anything else is rejected before it is decoded. */
export const PUBKEY_RE = /^[1-9A-HJ-NP-Za-km-z]{32,44}$/;
const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** True iff `v` is a canonical-length base58 string that decodes to exactly 32 bytes. */
export function isPubkeyString(v: unknown): v is string {
  if (typeof v !== "string" || !PUBKEY_RE.test(v)) return false;
  try {
    return base58Decode(v).length === 32;
  } catch {
    return false;
  }
}

export function requirePubkey(v: unknown, field: string): string {
  if (!isPubkeyString(v)) {
    throw new GatewayHttpError(400, "INVALID_PUBKEY", `${field} must be a base58 Solana address (32 bytes).`);
  }
  return v;
}

/**
 * Strict RFC 4648 base64 decode. The encoded length is checked against `maxBytes` before decoding,
 * and whitespace or non-alphabet characters are rejected rather than skipped.
 */
export function decodeBase64Strict(s: unknown, field: string, maxBytes: number): Uint8Array {
  if (typeof s !== "string") {
    throw new GatewayHttpError(400, "INVALID_BASE64", `${field} must be a base64 string.`);
  }
  const maxChars = Math.ceil(maxBytes / 3) * 4;
  if (s.length > maxChars) {
    throw new GatewayHttpError(400, "FIELD_TOO_LARGE", `${field} exceeds ${maxBytes} bytes.`);
  }
  if (!BASE64_RE.test(s)) {
    throw new GatewayHttpError(400, "INVALID_BASE64", `${field} is not canonical base64.`);
  }
  const padding = s.endsWith("==") ? 2 : s.endsWith("=") ? 1 : 0;
  if ((s.length / 4) * 3 - padding > maxBytes) {
    throw new GatewayHttpError(400, "FIELD_TOO_LARGE", `${field} exceeds ${maxBytes} bytes.`);
  }
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Insertion-ordered map with a fixed capacity; reading or writing a key makes it most recent. */
export class LruMap<K, V> {
  private readonly map = new Map<K, V>();
  readonly capacity: number;

  constructor(capacity: number) {
    if (!Number.isInteger(capacity) || capacity < 1) throw new RangeError("LruMap capacity must be >= 1");
    this.capacity = capacity;
  }

  get size(): number {
    return this.map.size;
  }

  get(key: K): V | undefined {
    const v = this.map.get(key);
    if (v === undefined) return undefined;
    this.map.delete(key);
    this.map.set(key, v);
    return v;
  }

  has(key: K): boolean {
    return this.map.has(key);
  }

  set(key: K, value: V): void {
    this.map.delete(key);
    this.map.set(key, value);
    while (this.map.size > this.capacity) {
      const oldest = this.map.keys().next().value as K;
      this.map.delete(oldest);
    }
  }

  delete(key: K): boolean {
    return this.map.delete(key);
  }

  clear(): void {
    this.map.clear();
  }
}

const IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

function parseIpv6Groups(ip: string): number[] | null {
  let text = ip;
  let tail: number[] = [];
  const lastColon = text.lastIndexOf(":");
  const maybeV4 = text.slice(lastColon + 1);
  if (maybeV4.includes(".")) {
    if (!IPV4_RE.test(maybeV4)) return null;
    const o = maybeV4.split(".").map(Number);
    tail = [(o[0] << 8) | o[1], (o[2] << 8) | o[3]];
    text = text.slice(0, lastColon + 1);
    if (!text.endsWith("::") && text.endsWith(":")) text = text.slice(0, -1);
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const parseSide = (side: string): number[] | null => {
    if (side === "") return [];
    const out: number[] = [];
    for (const g of side.split(":")) {
      if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
      out.push(Number.parseInt(g, 16));
    }
    return out;
  };
  const head = parseSide(halves[0]);
  if (!head) return null;
  if (halves.length === 1) {
    const all = [...head, ...tail];
    return all.length === 8 ? all : null;
  }
  const rest = parseSide(halves[1]);
  if (!rest) return null;
  const right = [...rest, ...tail];
  const fill = 8 - head.length - right.length;
  if (fill < 1) return null;
  return [...head, ...new Array<number>(fill).fill(0), ...right];
}

/**
 * Rate-limit bucket for a client address: an IPv4 address is its own bucket and an IPv6 address
 * shares one bucket with its whole /64, so a delegated prefix cannot mint fresh buckets. A port, as in
 * `203.0.113.9:4711` or `[2001:db8::1]:4711`, is ignored. Anything that is not an IP address lands in a
 * single shared bucket.
 */
export function rateLimitKeyForAddress(raw: string | null | undefined): string {
  if (typeof raw !== "string") return "unknown";
  let ip = raw.trim().toLowerCase();
  if (ip.length === 0 || ip.length > 64) return "unknown";
  if (ip.startsWith("[")) {
    const end = ip.indexOf("]");
    if (end < 0) return "unknown";
    ip = ip.slice(1, end);
  } else {
    // Some proxies append the client's port. After a dotted address a colon can only start one.
    ip = ip.replace(/(\.\d{1,3}):\d{1,5}$/, "$1");
  }
  const zone = ip.indexOf("%");
  if (zone >= 0) ip = ip.slice(0, zone);
  if (IPV4_RE.test(ip)) return `v4:${ip}`;
  if (!ip.includes(":")) return "unknown";
  const g = parseIpv6Groups(ip);
  if (!g) return "unknown";
  if (g[0] === 0 && g[1] === 0 && g[2] === 0 && g[3] === 0 && g[4] === 0 && g[5] === 0xffff) {
    return `v4:${g[6] >> 8}.${g[6] & 0xff}.${g[7] >> 8}.${g[7] & 0xff}`;
  }
  return `v6:${g.slice(0, 4).map((x) => x.toString(16)).join(":")}`;
}

/**
 * The networks a rate-limit bucket belongs to, narrowest first: an IPv4 address on its own, and an IPv6
 * /64 with the /56 and the /48 around it. A provider hands one customer anything from a /64 to a /48, so
 * a limit counted by /64 alone is one the holder of a wider prefix walks past by changing address.
 */
export function clientNetworks(clientKey: string): string[] {
  const v6 = /^v6:([0-9a-f]+:[0-9a-f]+:[0-9a-f]+):([0-9a-f]+)$/.exec(clientKey);
  if (!v6) return [clientKey];
  return [clientKey, `v6/56:${v6[1]}:${(Number.parseInt(v6[2], 16) >> 8).toString(16)}`, `v6/48:${v6[1]}`];
}

export type ClientAddressSource =
  /** The transport peer address (no proxy in front of the gateway). */
  | { kind: "socket" }
  /** `CF-Connecting-IP`, valid only when every request reaches the gateway through Cloudflare. */
  | { kind: "cf-connecting-ip" }
  /** `X-Forwarded-For` behind `trustedHops` reverse proxies that each append the peer they saw. */
  | { kind: "x-forwarded-for"; trustedHops: number };

/**
 * Resolves the client address used for rate limiting. For `x-forwarded-for` this is the right-most
 * entry not appended by a trusted proxy: entries further left are client-supplied and ignored.
 */
export function resolveClientAddress(
  headers: { get(name: string): string | null },
  socketAddress: string | undefined,
  source: ClientAddressSource,
): string | undefined {
  if (source.kind === "cf-connecting-ip") {
    return headers.get("cf-connecting-ip")?.trim() || socketAddress;
  }
  if (source.kind === "x-forwarded-for") {
    const hops = Math.max(1, Math.floor(source.trustedHops));
    const entries = (headers.get("x-forwarded-for") ?? "")
      .split(",")
      .map((s) => s.trim())
      .filter((s) => s.length > 0);
    const idx = entries.length - hops;
    return idx >= 0 ? entries[idx] : socketAddress;
  }
  return socketAddress;
}

function canonicalJson(value: unknown, depth: number): string {
  if (depth > 12) throw new GatewayHttpError(400, "INVALID_JSON", "Request body is nested too deeply.");
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map((v) => canonicalJson(v, depth + 1)).join(",")}]`;
  const rec = value as Record<string, unknown>;
  const keys = Object.keys(rec).sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(rec[k], depth + 1)}`).join(",")}}`;
}

/** SHA-256 over the key-sorted JSON form of a request body; equal bodies hash equally. */
export function requestFingerprint(body: unknown): string {
  return bytesToHex(sha256(new TextEncoder().encode(canonicalJson(body, 0))));
}

/** Integer in `[min, max]`, or `fallback` when the field is absent; any other value is a 400. */
export function optionalIntInRange(v: unknown, field: string, min: number, max: number, fallback: number): number {
  if (v === undefined || v === null) return fallback;
  if (typeof v !== "number" || !Number.isInteger(v) || v < min || v > max) {
    throw new GatewayHttpError(400, "INVALID_REQUEST", `${field} must be an integer between ${min} and ${max}.`);
  }
  return v;
}

/**
 * Solana lets one instruction add 10,240 bytes to an account, so `0x09 WriteProofChunk` creates a
 * `ProofBuf` of at most that size and grows it by as much with each later chunk.
 */
export const PROOF_BUF_GROWTH_BYTES = 10_240;
/** Most proof bytes in one chunk, whatever the transaction size: the first one shares the account with its header. */
export const MAX_PROOF_CHUNK_BYTES = PROOF_BUF_GROWTH_BYTES - 48;
