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
export type UpstreamFailureKind = "timeout" | "too_large" | "http" | "network" | "malformed" | "redirect" | "rpc";

const REBUILD = "Refresh pool state (GET /v1/info), rebuild the instruction and send it again.";
const PROVE_AGAIN = "Sync the ledger, make a new proof and send it again.";
const GOVERNANCE_ONLY = "Only the pool's governance sends this instruction; a gateway does not relay it.";

/** What each error code of the Audren program (`7101..=7151`) means for whoever sent the request, and what to do about it. */
const PROGRAM_ERRORS: Readonly<Record<number, string>> = {
  7101: `The program does not accept the shape of this instruction, or an account it needs is missing. ${REBUILD}`,
  7102: `An account does not belong to the Audren program, or the Card is closed. ${REBUILD}`,
  7103: `An account is not at the address the program derives for it. ${REBUILD}`,
  7104: `An account is not of the kind this instruction needs in that place. ${REBUILD}`,
  7105: "This pool epoch is full and takes no more notes. Use a gateway of the next epoch.",
  7106: `The ledger has moved too far on since the proof was made. ${PROVE_AGAIN}`,
  7109: "This note is spent already. Sync your wallet: an earlier payment with the same note has gone through.",
  7110: `A note in this instruction is not a valid commitment. ${PROVE_AGAIN}`,
  7111: "An amount is zero, below the asset's minimum, or does not add up. Check the amounts and make the payment again.",
  7112: "The recipient cannot be paid: it is not an account the program pays to, or not one of the token's. Use another recipient account.",
  7113: "The pool's vault holds less of this asset than the payment takes. Send a smaller amount.",
  7114: `The proof or its upload does not have the length the instruction states. ${PROVE_AGAIN}`,
  7115: "The program does not know this proof suite. Use suite 1 (one input) or 3 (two inputs).",
  7119: `A token account has another mint, owner or token program than the instruction needs. ${REBUILD}`,
  7120: "This Token-2022 mint has an extension the pool does not accept. Use another token.",
  7121: "Fewer tokens arrived than the instruction expects, for example because the token takes a transfer fee. Allow for the fee and make the payment again.",
  7122: "This amount goes over what the pool lets out of this vault at a time. Send a smaller amount, or try again later.",
  7124: "The swap would have paid out less than the minimum you signed for. Get a new route or allow more slippage.",
  7125: "The swap's route uses an account that is not allowed in a private swap. Choose another route.",
  7126: `The active memo page is full. ${REBUILD} The proof stays valid.`,
  7127: "The route left part of the input unspent, and this swap does not allow that. Choose another route, or allow a refund of what is left over.",
  7130: "The amounts are too large to add up. Send a smaller amount.",
  7131: "The proof names another relayer than this gateway. Make it again with the feePayer of GET /v1/info.",
  7132: "The token's issuer can freeze accounts, which this vault or Card does not allow. Use another token.",
  7133: `The accounts belong to another pool epoch. ${REBUILD}`,
  7134: `A leaf page is not the one the pool writes to now. ${REBUILD} The proof stays valid.`,
  7135: "This Card tap was used already, has expired, or is not signed for exactly these accounts and amounts. Sign a new tap.",
  7136: "The proof or the swap ticket has expired. Make a payment again with a later deadline; an expired swap can be refunded (0x0E mode 1).",
  7137: "The signer may not do this, or the cancel key is not the one of this swap. Check that the key belongs to this swap.",
  7138: "The pool is paused. Whole-note public exits stay open in a soft pause, and so do swap refunds; try anything else again later.",
  7139: `The waiting time of this change is not over yet. ${GOVERNANCE_ONLY}`,
  7140: "This proof suite is switched off. Use suite 1 (one input) or 3 (two inputs).",
  7141: "Many other payments changed this part of the ledger while yours was on its way. Send the same request again; the proof stays valid and there is no need to wait.",
  7142: `A memo page is not the one the pool writes to now. ${REBUILD} The proof stays valid.`,
  7143: "The Card has not been idle long enough to be reclaimed without a signature. Reclaim it with its recovery signature, or wait.",
  7144: `The time to carry out this change is over. ${GOVERNANCE_ONLY}`,
  7145: "The pool holds as much of this asset as it accepts. Use a smaller amount or another token.",
  7146: "A checkpoint was pinned a moment ago. The gateway pins the next one by itself.",
  7147: `The checkpoint the proof was made against is no longer kept. ${PROVE_AGAIN}`,
  7148: "Deposits of this token need the signature of the vault's deposit attester, which a gateway cannot give. Send the transaction yourself with that signature, or choose another token.",
  7149: "The uploaded proof does not belong to this settlement, or its time is over. Send the same request again.",
  7150: "This Solana address already has other receiving keys in the directory, or has switched them off for good, and an entry never changes to other keys. Use another Solana address, or give senders your long address (audpq1...).",
  7151: "Too many payments at once wait in this part of the ledger. Send the same request again in a few seconds: the gateway makes room first, and the proof stays valid.",
};

export function isAudrenProgramErrorCode(code: unknown): code is number {
  return typeof code === "number" && Object.hasOwn(PROGRAM_ERRORS, code);
}

/** What a transaction that failed with `code`, or for a reason outside the Audren program, means for the client. */
export function settlementFailureText(code: number | undefined): string {
  const why =
    code !== undefined
      ? PROGRAM_ERRORS[code]
      : "The failure was not an Audren program error: for example a missing or frozen token account, or a swap program that failed. Check the accounts the settlement names and rebuild the request.";
  return `Nothing was settled by it and your funds are safe. ${why}`;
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

const LOG_FRAME = /^Program ([1-9A-HJ-NP-Za-km-z]{32,44}) (?:invoke \[(\d{1,3})\]|(success)|failed: .+)$/;

/**
 * The program that a transaction failed in, from the transaction's log: of programs that call each other the
 * innermost, whose error the ones around it only pass on. `undefined` when there is no log, when it is cut short,
 * or when it is not what Solana writes.
 *
 * A program can print any text, line breaks included. Solana puts `Program log: ` in front of what it prints, so
 * only whole entries of Solana's own form are looked at, and they have to nest the way calls do.
 */
export function programThatFailed(logs: unknown): string | undefined {
  if (!Array.isArray(logs)) return undefined;
  const calls: string[] = [];
  let failed: string | undefined;
  for (const line of logs as unknown[]) {
    if (typeof line !== "string" || line === "Log truncated") return undefined;
    const [, program, depth, success] = LOG_FRAME.exec(line) ?? [];
    if (program === undefined) continue;
    if (depth !== undefined) {
      // A program is only ever called again by itself.
      const again = calls.includes(program) && calls.at(-1) !== program;
      if (failed !== undefined || again || Number(depth) !== calls.length + 1) return undefined;
      calls.push(program);
      continue;
    }
    if (calls.pop() !== program || (success !== undefined && failed !== undefined)) return undefined;
    if (success === undefined) failed ??= program;
  }
  return calls.length === 0 ? failed : undefined;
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
  /** The program that returned `programErrorCode`, when the transaction's log proves it: see `programThatFailed`. */
  readonly raisedBy?: string;
  readonly upstreamDetail?: string;

  constructor(opts: {
    upstream: UpstreamName;
    kind: UpstreamFailureKind;
    method?: string;
    httpStatus?: number;
    rpcCode?: number;
    programErrorCode?: number;
    raisedBy?: string;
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
    this.raisedBy = opts.raisedBy;
    this.upstreamDetail = opts.upstreamDetail?.slice(0, 2_048);
  }
}

/** A transaction the gateway broadcast was included in a block and failed. */
export class OnChainFailureError extends Error {
  readonly signature: string;
  readonly programErrorCode?: number;
  /** The program that returned `programErrorCode`, when the transaction's log proves it. It is looked up only where a program the client chose runs inside. */
  readonly raisedBy?: string;

  constructor(signature: string, programErrorCode?: number, raisedBy?: string) {
    super(
      `Transaction ${signature} failed on-chain${programErrorCode !== undefined ? ` (program error ${programErrorCode})` : ""}`,
    );
    this.name = "OnChainFailureError";
    this.signature = signature;
    this.programErrorCode = programErrorCode;
    this.raisedBy = raisedBy;
  }
}

/**
 * What Solana RPC returned does not fit together. With `contradicts`, it does not fit what this
 * gateway verified before either; without it, the read was only incomplete and can be repeated.
 */
export class LedgerReadError extends Error {
  readonly contradicts: boolean;

  constructor(message: string, contradicts: boolean) {
    super(message);
    this.name = "LedgerReadError";
    this.contradicts = contradicts;
  }
}

export class ConfirmationTimeoutError extends Error {
  readonly signature: string;
  /** Solana RPC did not answer a single question about the transaction in all that time. */
  readonly unanswered: boolean;

  constructor(signature: string, unanswered = false) {
    super(`Transaction ${signature} confirmation timed out`);
    this.name = "ConfirmationTimeoutError";
    this.signature = signature;
    this.unanswered = unanswered;
  }
}

/** RPC error codes by which Solana refuses the very transaction it was sent. Any other says something about the node. */
const TRANSACTION_REFUSED_CODES: ReadonlySet<number | undefined> = new Set([-32_002, -32_003, -32_013, -32_602]);

/**
 * Whether the gateway's own Solana RPC let it down: a read that failed or did not fit together, a transaction it
 * did not take for a reason of its own. No request brings that about, so nobody is held to account for it, and it
 * can be tried again.
 */
export function isRpcOutage(err: unknown): boolean {
  if (err instanceof LedgerReadError) return true;
  if (err instanceof ConfirmationTimeoutError) return err.unanswered;
  if (!(err instanceof UpstreamError) || err.upstream !== "rpc") return false;
  return err.method !== "sendTransaction" || err.kind !== "rpc" || !TRANSACTION_REFUSED_CODES.has(err.rpcCode);
}

/** Program error code carried by an upstream or on-chain failure, if any. */
export function programErrorCodeOf(err: unknown): number | undefined {
  if (err instanceof UpstreamError || err instanceof OnChainFailureError) return err.programErrorCode;
  return undefined;
}

/** The program that the transaction's log proves to have raised the error of a failed transaction. */
export function raisedByOf(err: unknown): string | undefined {
  return err instanceof UpstreamError || err instanceof OnChainFailureError ? err.raisedBy : undefined;
}

/** The transaction a failure is about, when that transaction was sent. */
export function signatureOf(err: unknown): string | undefined {
  return err instanceof ConfirmationTimeoutError || err instanceof OnChainFailureError ? err.signature : undefined;
}
