/**
 * Error types shared by every `audren-gateway/v1` module.
 *
 * `GatewayHttpError` is the only error whose `message` is written for clients. Every other error is
 * mapped by the router to a generic body carrying an error id, and its detail stays in server logs.
 */

export class GatewayHttpError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details?: Record<string, unknown>;

  constructor(status: number, code: string, message: string, details?: Record<string, unknown>) {
    super(message);
    this.name = "GatewayHttpError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export type UpstreamName = "rpc" | "price-oracle";
export type UpstreamFailureKind = "timeout" | "too_large" | "http" | "network" | "malformed" | "redirect" | "rpc" | "budget";

/** Lowest and highest custom error codes the Audren program returns (`program/src/helpers.rs`). */
export const AUDREN_PROGRAM_ERROR_MIN = 7_100;
export const AUDREN_PROGRAM_ERROR_MAX = 7_199;

export function isAudrenProgramErrorCode(code: unknown): code is number {
  return (
    typeof code === "number" &&
    Number.isInteger(code) &&
    code >= AUDREN_PROGRAM_ERROR_MIN &&
    code <= AUDREN_PROGRAM_ERROR_MAX
  );
}

function findCustomCode(value: unknown, depth: number): number | undefined {
  if (depth > 6 || value === null || typeof value !== "object") return undefined;
  if (Array.isArray(value)) {
    for (const v of value.slice(0, 8)) {
      const hit = findCustomCode(v, depth + 1);
      if (hit !== undefined) return hit;
    }
    return undefined;
  }
  const rec = value as Record<string, unknown>;
  if (typeof rec.Custom === "number" && Number.isInteger(rec.Custom)) return rec.Custom;
  for (const key of Object.keys(rec).slice(0, 8)) {
    const hit = findCustomCode(rec[key], depth + 1);
    if (hit !== undefined) return hit;
  }
  return undefined;
}

/**
 * Extracts the Solana `Custom` program error number from an RPC `err` object
 * (`{ InstructionError: [n, { Custom: 7141 }] }`) or from RPC error text (`custom program error: 0x1be5`).
 */
export function extractProgramErrorCode(errValue: unknown, text?: string): number | undefined {
  const structured = findCustomCode(errValue, 0);
  if (structured !== undefined) return structured;
  if (typeof text === "string") {
    const hex = /custom program error:\s*0x([0-9a-fA-F]{1,8})/.exec(text.slice(0, 4_096));
    if (hex) return Number.parseInt(hex[1], 16);
  }
  return undefined;
}

/**
 * A failed call to an upstream the gateway depends on. `message` never contains upstream text;
 * `upstreamDetail` does, and is only ever logged server-side.
 */
export class UpstreamError extends Error {
  readonly upstream: UpstreamName;
  readonly kind: UpstreamFailureKind;
  readonly method?: string;
  readonly httpStatus?: number;
  readonly rpcCode?: number;
  readonly programErrorCode?: number;
  readonly upstreamDetail?: string;

  constructor(opts: {
    upstream: UpstreamName;
    kind: UpstreamFailureKind;
    method?: string;
    httpStatus?: number;
    rpcCode?: number;
    programErrorCode?: number;
    upstreamDetail?: string;
  }) {
    const subject = opts.upstream === "rpc" ? `Solana RPC${opts.method ? ` ${opts.method}` : ""}` : "Price oracle";
    super(`${subject} request failed (${opts.kind}${opts.httpStatus ? ` ${opts.httpStatus}` : ""})`);
    this.name = "UpstreamError";
    this.upstream = opts.upstream;
    this.kind = opts.kind;
    this.method = opts.method;
    this.httpStatus = opts.httpStatus;
    this.rpcCode = opts.rpcCode;
    this.programErrorCode = opts.programErrorCode;
    this.upstreamDetail = opts.upstreamDetail?.slice(0, 2_048);
  }
}

/** A transaction the gateway broadcast was included in a block and failed. */
export class OnChainFailureError extends Error {
  readonly signature: string;
  readonly programErrorCode?: number;

  constructor(signature: string, programErrorCode?: number) {
    super(
      `Transaction ${signature} failed on-chain${programErrorCode !== undefined ? ` (program error ${programErrorCode})` : ""}`,
    );
    this.name = "OnChainFailureError";
    this.signature = signature;
    this.programErrorCode = programErrorCode;
  }
}

export class ConfirmationTimeoutError extends Error {
  readonly signature: string;

  constructor(signature: string) {
    super(`Transaction ${signature} confirmation timed out`);
    this.name = "ConfirmationTimeoutError";
    this.signature = signature;
  }
}

/** Program error code carried by an upstream or on-chain failure, if any. */
export function programErrorCodeOf(err: unknown): number | undefined {
  if (err instanceof UpstreamError || err instanceof OnChainFailureError) return err.programErrorCode;
  return undefined;
}

/** Number of transactions the executor had already broadcast when an error was thrown. */
export function broadcastCountOf(err: unknown): number {
  const n = (err as { broadcastCount?: unknown } | null)?.broadcastCount;
  return typeof n === "number" && Number.isInteger(n) && n > 0 ? n : 0;
}

export function markBroadcast(err: unknown, count: number): void {
  if (err && typeof err === "object" && count > 0) {
    (err as { broadcastCount?: number }).broadcastCount = Math.max(count, broadcastCountOf(err));
  }
}
