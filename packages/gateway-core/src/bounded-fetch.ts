/**
 * The one HTTP path every gateway upstream call takes (Solana RPC and the price oracle).
 *
 * Guarantees for each call: a single deadline covering connect, headers and body; a byte cap
 * enforced while the body streams; redirects refused; exactly one `JSON.parse`; and upstream error
 * text kept out of `Error.message` so it cannot reach an HTTP client.
 */

import type { UpstreamBudget } from "./counter-store.js";
import { extractProgramErrorCode, GatewayHttpError, UpstreamError, type UpstreamName } from "./errors.js";

export const DEFAULT_UPSTREAM_TIMEOUT_MS = 10_000;
export const DEFAULT_UPSTREAM_MAX_BYTES = 256 * 1024;
/** One `getMultipleAccounts` batch of 100 ledger pages (`<= 10,240 B` each, base64) fits well inside this. */
export const LEDGER_BATCH_MAX_BYTES = 4 * 1024 * 1024;

export interface BoundedFetchOptions {
  upstream: UpstreamName;
  method?: string;
  timeoutMs?: number;
  maxBytes?: number;
}

async function readBodyCapped(resp: Response, maxBytes: number, fail: (kind: "too_large" | "network") => UpstreamError): Promise<Uint8Array> {
  const declared = Number(resp.headers.get("content-length") ?? "");
  if (Number.isFinite(declared) && declared > maxBytes) throw fail("too_large");
  if (!resp.body) return new Uint8Array(0);
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      throw fail("too_large");
    }
    chunks.push(value);
  }
  const out = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) {
    out.set(c, off);
    off += c.byteLength;
  }
  return out;
}

/** Fetches `url` and returns its JSON body, or throws `UpstreamError`. */
export async function fetchJsonBounded(
  fetchImpl: typeof fetch,
  url: string,
  init: { method?: string; headers?: Record<string, string>; body?: string },
  opts: BoundedFetchOptions,
): Promise<unknown> {
  const timeoutMs = opts.timeoutMs ?? DEFAULT_UPSTREAM_TIMEOUT_MS;
  const maxBytes = opts.maxBytes ?? DEFAULT_UPSTREAM_MAX_BYTES;
  const mk = (kind: UpstreamError["kind"], extra?: { httpStatus?: number; upstreamDetail?: string }) =>
    new UpstreamError({ upstream: opts.upstream, method: opts.method, kind, ...extra });

  const controller = new AbortController();
  let timer: ReturnType<typeof setTimeout> | undefined;
  const deadline = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      controller.abort();
      reject(mk("timeout"));
    }, timeoutMs);
  });

  const work = (async (): Promise<unknown> => {
    let resp: Response;
    try {
      resp = await fetchImpl(url, { ...init, redirect: "manual", signal: controller.signal });
    } catch (err) {
      throw mk("network", { upstreamDetail: err instanceof Error ? `${err.name}: ${err.message}` : String(err) });
    }
    if (resp.status >= 300 && resp.status < 400) {
      await resp.body?.cancel().catch(() => {});
      throw mk("redirect", { httpStatus: resp.status });
    }
    if (!resp.ok) {
      await resp.body?.cancel().catch(() => {});
      throw mk("http", { httpStatus: resp.status });
    }
    let bytes: Uint8Array;
    try {
      bytes = await readBodyCapped(resp, maxBytes, (kind) => mk(kind));
    } catch (err) {
      if (err instanceof UpstreamError) throw err;
      throw mk("network", { upstreamDetail: err instanceof Error ? `${err.name}: ${err.message}` : String(err) });
    }
    try {
      return JSON.parse(new TextDecoder().decode(bytes)) as unknown;
    } catch {
      throw mk("malformed");
    }
  })();
  // A fetch implementation that ignores the abort signal must not keep an unhandled rejection alive.
  work.catch(() => {});

  try {
    return await Promise.race([work, deadline]);
  } finally {
    if (timer !== undefined) clearTimeout(timer);
  }
}

export interface RpcCallOptions {
  timeoutMs?: number;
  maxBytes?: number;
  /**
   * `"public"` calls are made on behalf of a request that has not committed operator funds and are
   * refused once the upstream's per-minute ceiling is reached. `"relay"` calls belong to a relay
   * already in flight (or to scheduled maintenance) and are always sent, but still counted.
   */
  priority?: "public" | "relay";
}

/** Bounded Solana JSON-RPC client shared by the ledger sync, mint inspector and relay executor. */
export class JsonRpcClient {
  private readonly url: string;
  private readonly fetchImpl: typeof fetch;
  private readonly budget?: UpstreamBudget;

  constructor(opts: { url: string; fetch?: typeof fetch; budget?: UpstreamBudget }) {
    this.url = opts.url;
    this.fetchImpl = opts.fetch ?? globalThis.fetch.bind(globalThis);
    this.budget = opts.budget;
  }

  async call<T>(method: string, params: unknown[], opts?: RpcCallOptions): Promise<T> {
    if (this.budget) {
      if (opts?.priority === "relay") {
        await this.budget.record();
      } else if (!(await this.budget.tryConsume())) {
        throw new GatewayHttpError(
          503,
          "UPSTREAM_BUSY",
          "This gateway has reached its Solana RPC request ceiling for the current minute; retry shortly or submit directly on Solana.",
        );
      }
    }
    const raw = await fetchJsonBounded(
      this.fetchImpl,
      this.url,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      },
      { upstream: "rpc", method, timeoutMs: opts?.timeoutMs, maxBytes: opts?.maxBytes },
    );
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new UpstreamError({ upstream: "rpc", method, kind: "malformed" });
    }
    const j = raw as { result?: unknown; error?: { code?: unknown; message?: unknown; data?: unknown } };
    if (j.error !== undefined && j.error !== null) {
      const text = typeof j.error.message === "string" ? j.error.message : undefined;
      const errValue = (j.error.data as { err?: unknown } | undefined)?.err;
      throw new UpstreamError({
        upstream: "rpc",
        method,
        kind: "rpc",
        rpcCode: typeof j.error.code === "number" ? j.error.code : undefined,
        programErrorCode: extractProgramErrorCode(errValue, text),
        upstreamDetail: text,
      });
    }
    if (!("result" in j)) throw new UpstreamError({ upstream: "rpc", method, kind: "malformed" });
    return j.result as T;
  }
}

export function base64ToBytes(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export interface RpcAccountHead {
  owner: string;
  lamports: bigint;
  /** At most the requested number of leading bytes of the account's data. */
  data: Uint8Array;
}

function parseAccountValue(v: unknown, method: string): RpcAccountHead | null {
  if (v === null || v === undefined) return null;
  const acc = v as { owner?: unknown; lamports?: unknown; data?: unknown };
  const b64 = Array.isArray(acc.data) ? acc.data[0] : undefined;
  if (typeof acc.owner !== "string" || typeof acc.lamports !== "number" || typeof b64 !== "string") {
    throw new UpstreamError({ upstream: "rpc", method, kind: "malformed" });
  }
  return { owner: acc.owner, lamports: BigInt(Math.trunc(acc.lamports)), data: base64ToBytes(b64) };
}

/**
 * Reads up to `maxDataBytes` leading bytes of each account with one `getMultipleAccounts` call
 * (`<= 100` addresses). The RPC is asked for a `dataSlice`, so the response size is bounded by the
 * gateway and not by the size of whatever account a caller names. `maxDataBytes = 0` is an
 * existence probe.
 */
export async function readAccountHeads(
  rpc: JsonRpcClient,
  addresses: string[],
  maxDataBytes: number,
  opts?: RpcCallOptions,
): Promise<Array<RpcAccountHead | null>> {
  if (addresses.length === 0) return [];
  if (addresses.length > 100) throw new RangeError("readAccountHeads accepts at most 100 addresses");
  const perAccount = Math.ceil(maxDataBytes / 3) * 4 + 256;
  const r = await rpc.call<{ value?: unknown }>(
    "getMultipleAccounts",
    [addresses, { encoding: "base64", commitment: "confirmed", dataSlice: { offset: 0, length: maxDataBytes } }],
    { ...opts, maxBytes: opts?.maxBytes ?? Math.max(DEFAULT_UPSTREAM_MAX_BYTES, addresses.length * perAccount + 1_024) },
  );
  const vals = r?.value;
  if (!Array.isArray(vals) || vals.length !== addresses.length) {
    throw new UpstreamError({ upstream: "rpc", method: "getMultipleAccounts", kind: "malformed" });
  }
  return vals.map((v) => {
    const head = parseAccountValue(v, "getMultipleAccounts");
    if (head && head.data.length > maxDataBytes) {
      throw new UpstreamError({ upstream: "rpc", method: "getMultipleAccounts", kind: "malformed" });
    }
    return head;
  });
}
