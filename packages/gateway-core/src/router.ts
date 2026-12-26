/**
 * Runtime-agnostic Fetch-API `audren-gateway/v1` HTTP router (Cloudflare Workers + Node 22+).
 *
 * Every request passes, in order: CORS origin check, the per-client rate limiter, strict input
 * bounds, and — for relays — account, policy, budget and proof checks that all complete before the
 * operator's key signs or its RPC broadcasts anything.
 */

import {
  ASSET_VAULT_SIZE,
  base58Encode,
  bytesToHex,
  CARD_ACCOUNT_SIZE,
  CARD_FLAGS,
  CARD_PROOF_LEN,
  CARD_RECLAIM_SIG_LEN,
  CARD_RESHIELD_TAIL_LEN,
  DEFI_TICKET_SIZE,
  hexToBytes,
  IX_TAG,
  maspPoolPda,
  MAX_TICKET_EXPIRY_SLOTS,
  parseAssetVault,
  parseCardState,
  parseDefiTicket,
  poolConfigPda,
  rootHistPda,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  type AssetIdKb,
  type DigestKb,
  type ParsedDefiTicket,
} from "@audren-xyz/sdk";
import {
  decodeBase64Strict,
  optionalIntInRange,
  rateLimitKeyForAddress,
  requestFingerprint,
  requirePubkey,
} from "./bounds.js";
import { claimKey, ownerTag, releaseKey } from "./counter-store.js";
import {
  ConfirmationTimeoutError,
  GatewayHttpError,
  isAudrenProgramErrorCode,
  OnChainFailureError,
  signatureOf,
  UpstreamError,
} from "./errors.js";
import type { GmaSyncEngine, GmaSyncSnapshot } from "./gma-sync.js";
import { assertCardAccepts, assertTicketAccepts } from "./instruction-auth.js";
import {
  ledgerOpensFor,
  ledgerPageRef,
  nullifierPageOpened,
  type LedgerAccount,
  type LedgerOpens,
  type LedgerPageRef,
} from "./ledger-rent.js";
import { computeToken2022TransferFee, type OnChainMintInfo } from "./mint-inspector.js";
import { deriveAssociatedTokenAddress, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID, TOKEN_2022_PROGRAM_ID } from "./pda.js";
import {
  FREE_CARD_TAPS_PER_DAY,
  stateUnavailable,
  type GatewayOperation,
  type GatewayPolicyEngine,
  type ProofBufSlotAllocator,
  type BudgetHold,
  type RelayTerms,
  type WorkingBalanceClaim,
} from "./pool-and-policy.js";
import {
  MAX_COMPUTE_UNIT_LIMIT,
  MAX_IMT_WITNESS_BYTES,
  measureSpendRelay,
  parseSettlementPlan,
  type ParsedSettlementPlan,
  type SignatureOutcome,
} from "./rpc-executor.js";
import { verifyFixedAccounts, verifySettlementAccounts } from "./settlement-accounts.js";
import { assertAudrenOnlyTransaction } from "./tx-inspect.js";

export interface RelayAccountMeta {
  pubkey: string;
  isSigner: boolean;
  isWritable: boolean;
}

export interface EnsureAtaSpec {
  owner: string;
  mint: string;
  tokenProgram?: string;
}

export type RelayVaultKind = "spend" | "resumable_spend" | "transact" | "escrow" | "heavy_open" | "heavy_settle" | "exit";

/**
 * Told the signature of each transaction of a relay as soon as Solana may have it, so also when its outcome
 * is not known. `settles` marks the one that completes the relay. What a failed relay cost is known from this.
 */
export type BroadcastListener = (signature: string, settles: boolean) => void;

export interface RelayVaultParams {
  kind: RelayVaultKind;
  suiteId: number;
  bufNonce: bigint;
  bufferAddress: string;
  bufferBump: number;
  sessionId: number;
  proofBytes: Uint8Array;
  settlementIxBytes: Uint8Array;
  settlementAccounts?: RelayAccountMeta[];
  startIxBytes?: Uint8Array;
  startAccounts?: RelayAccountMeta[];
  computeUnitLimit?: number;
  /** Exactly the token accounts the router found missing and priced; the executor creates these and no others. */
  createAtas?: EnsureAtaSpec[];
  /** Exactly the ledger pages the router counted for this settlement; they are opened inside it. */
  openPages?: LedgerPageRef[];
  /** Called once the rent of a proof account has left the operator's wallet. */
  onRentLocked?: (account: "proof_buf" | "proof_state") => Promise<void>;
  /** Called with the number of nullifiers on the ledger that the settlement is finally built against. */
  onSettlementBuilt?: (nfCount: number) => Promise<void>;
  onBroadcast?: BroadcastListener;
}

export interface RelayResult {
  /** `"confirmed"` only when the executor itself observed the final transaction confirmed on its RPC. */
  status: "confirmed" | "submitted";
  signatures: string[];
  finalSignature: string;
  slot?: number;
  uploadTxCount?: number;
}

export interface RelayExecutor {
  readonly isOperatorSigned?: boolean;
  getOperatorBalanceLamports?(priority?: "public" | "relay"): Promise<bigint | undefined>;
  /** Current Solana slot; required for operator-signed relays (unused by passthrough gateways). */
  getSlot?(priority?: "public" | "relay"): Promise<bigint>;
  /** Reads at most `maxDataBytes` leading bytes of one account; required for operator-signed relays (unused by passthrough gateways). */
  getAccountInfo?(
    address: string,
    opts?: { maxDataBytes?: number; priority?: "public" | "relay" },
  ): Promise<{ owner: string; lamports: bigint; data: Uint8Array } | null>;
  /**
   * Which of `addresses` do not exist. Without it the router cannot check that a recipient account
   * exists, and treats every token account a relay may create as missing.
   */
  findMissingAccounts?(addresses: string[], priority?: "public" | "relay"): Promise<string[]>;
  checkSignatureStatus?(signature: string): Promise<SignatureOutcome>;
  relayVault(params: RelayVaultParams): Promise<RelayResult>;
  relayCard(params: {
    serializedTxBytes: Uint8Array;
    accounts?: RelayAccountMeta[];
    computeUnitLimit?: number;
    /** Exactly the token accounts the router priced for this card instruction. */
    createAtas?: EnsureAtaSpec[];
    onBroadcast?: BroadcastListener;
  }): Promise<RelayResult>;
}

export interface GatewayOperationRecord {
  operationId: string;
  /** 1 for the first record of an operation, and one more each time it is replaced. */
  revision: number;
  /** Fingerprint of the request that created the record; a different request under the same id is a conflict. */
  requestHash: string;
  kind: RelayVaultKind | "card";
  status: "in_progress" | "submitted" | "confirmed" | "failed";
  signatures: string[];
  finalSignature?: string;
  slot?: number;
  uploadTxCount?: number;
  error?: string;
  /** The relay's hold on the daily operator budget; internal, never returned to clients. */
  budget?: OperationBudgetHold;
  createdAtMs: number;
  updatedAtMs: number;
}

/** A relay's `BudgetHold` in a form that survives JSON: lamports are decimal strings. */
export interface OperationBudgetHold {
  id: string;
  /** `held` until the relay's outcome is known and what it did not cost has gone back to the budget. */
  state: "held" | "settled";
  part: BudgetHold["part"];
  lamports: string;
  txFee: string;
  maxTxs: number;
  rent: string;
  repaid: string;
  ledgerOpens: { address: string; lamports: string }[];
  ledgerCredit: string;
  /** UTC date of the daily budget the hold was taken from. */
  budgetDay: string;
}

const storedHold = (h: BudgetHold, state: OperationBudgetHold["state"]): OperationBudgetHold => ({
  id: h.id,
  state,
  part: h.part,
  lamports: h.lamports.toString(),
  txFee: h.txFee.toString(),
  maxTxs: h.maxTxs,
  rent: h.rent.toString(),
  repaid: h.repaid.toString(),
  ledgerOpens: h.ledgerOpens.map((o) => ({ ...o, lamports: o.lamports.toString() })),
  ledgerCredit: h.ledgerCredit.toString(),
  budgetDay: h.budgetDay,
});

const holdFromStore = (h: OperationBudgetHold): BudgetHold => ({
  id: h.id,
  part: h.part,
  lamports: BigInt(h.lamports),
  txFee: BigInt(h.txFee),
  maxTxs: h.maxTxs,
  rent: BigInt(h.rent),
  repaid: BigInt(h.repaid),
  ledgerOpens: h.ledgerOpens.map((o) => ({ ...o, lamports: BigInt(o.lamports) })),
  ledgerCredit: BigInt(h.ledgerCredit),
  budgetDay: h.budgetDay,
});

export interface GatewayOperationStore {
  get(operationId: string): Promise<GatewayOperationRecord | null> | GatewayOperationRecord | null;
  /**
   * Stores `record` if it follows the stored one, that is if its `revision` is one higher (1 when none
   * is stored), as one indivisible step, and reports whether it is stored. A record that is stored
   * already is reported as stored, so that a write may be repeated when its answer was lost.
   */
  set(record: GatewayOperationRecord): Promise<boolean> | boolean;
}

/** Whether `next` may replace `stored`, or is `stored`. For implementations of `GatewayOperationStore`. */
export function followsStoredOperation(stored: GatewayOperationRecord | null, next: GatewayOperationRecord): boolean {
  return next.revision === (stored?.revision ?? 0) + 1 || JSON.stringify(stored) === JSON.stringify(next);
}

/**
 * Operation records in this process's memory. Expired records are dropped first, then the oldest records in
 * a terminal state (`confirmed` / `failed`). A record that is `in_progress` or `submitted` is never
 * evicted: when the store holds only such records, new operations are refused instead.
 */
export class InMemoryOperationStore implements GatewayOperationStore {
  private readonly records = new Map<string, GatewayOperationRecord>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;

  constructor(opts?: { maxEntries?: number; ttlMs?: number }) {
    this.maxEntries = Math.max(1, Math.floor(opts?.maxEntries ?? 4_096));
    this.ttlMs = opts?.ttlMs ?? 3_600_000;
  }

  private makeRoom(nowMs: number): boolean {
    for (const [k, v] of this.records) {
      if (nowMs - v.updatedAtMs > this.ttlMs) this.records.delete(k);
    }
    if (this.records.size < this.maxEntries) return true;
    for (const [k, v] of this.records) {
      if (v.status === "confirmed" || v.status === "failed") {
        this.records.delete(k);
        if (this.records.size < this.maxEntries) return true;
      }
    }
    return this.records.size < this.maxEntries;
  }

  get(operationId: string): GatewayOperationRecord | null {
    const rec = this.records.get(operationId);
    if (!rec) return null;
    if (Date.now() - rec.updatedAtMs > this.ttlMs) {
      this.records.delete(operationId);
      return null;
    }
    return rec;
  }

  set(record: GatewayOperationRecord): boolean {
    if (!followsStoredOperation(this.get(record.operationId), record)) return false;
    if (!this.records.has(record.operationId) && this.records.size >= this.maxEntries && !this.makeRoom(Date.now())) {
      throw new GatewayHttpError(
        503,
        "OPERATIONS_BUSY",
        "This gateway is tracking as many unsettled operations as it can hold; retry shortly or submit directly on Solana (Direct Self-Pay).",
      );
    }
    this.records.set(record.operationId, record);
    return true;
  }
}

export interface GatewayProofVerifyInput {
  suiteId: 1 | 3;
  forestRoots: readonly DigestKb[];
  forestBasePos: Uint32Array;
  domainCtx: Uint8Array;
  nf1: Uint8Array;
  nf2?: Uint8Array;
  cmChg?: Uint8Array;
  hasChg: boolean;
  cmBob?: Uint8Array;
  hasBob: boolean;
  pubTotal: bigint;
  pubAsset: AssetIdKb;
  proofBytes: Uint8Array;
}

/** Bytes the verifier's static proof buffer holds (`MAX_PROOF_LEN` in `audren-prover/src/wasm.rs`). */
export const VERIFIER_PROOF_BUFFER_BYTES = 32 * 1024;
const FOREST_SLOTS = 256;

/**
 * Wraps a SmallWood+GKR verifier so that nothing is copied into its fixed-size buffers unless it
 * fits: an empty or oversized proof, an oversized domain context, or a malformed forest snapshot
 * is reported as an invalid proof without calling the verifier.
 */
export function createBoundedProofVerifier(
  verify: (req: GatewayProofVerifyInput) => Promise<boolean> | boolean,
): (req: GatewayProofVerifyInput) => Promise<boolean> {
  return async (req) => {
    if (req.proofBytes.length === 0 || req.proofBytes.length > VERIFIER_PROOF_BUFFER_BYTES) return false;
    if (req.domainCtx.length === 0 || req.domainCtx.length > 64) return false;
    if (req.forestRoots.length !== FOREST_SLOTS || req.forestBasePos.length !== FOREST_SLOTS) return false;
    if (req.nf1.length !== 32 || (req.nf2 !== undefined && req.nf2.length !== 32)) return false;
    if ((req.cmChg !== undefined && req.cmChg.length !== 32) || (req.cmBob !== undefined && req.cmBob.length !== 32)) return false;
    return (await verify(req)) === true;
  };
}

export interface GatewayRequestContext {
  /**
   * Address of the client this request is attributed to for rate limiting, resolved by the runtime
   * adapter from a source it controls (transport peer, or a proxy header it was configured to trust).
   * The router never reads client-identifying headers itself.
   */
  clientAddress?: string;
}

export interface GatewayLogEntry {
  /** `"error"` for a failure of the gateway or its upstream, `"warn"` for a settlement Solana refused. */
  level: "error" | "warn";
  errorId: string;
  route: string;
  name: string;
  message: string;
  upstreamDetail?: string;
  stack?: string;
}

export interface GatewayRouterDeps {
  sync: GmaSyncEngine;
  pool: ProofBufSlotAllocator;
  policy: GatewayPolicyEngine;
  executor: RelayExecutor;
  operations?: GatewayOperationStore;
  /** Local SmallWood+GKR verifier. Operator-signed Vault relays are refused when it is absent. */
  verifyProof?: (req: GatewayProofVerifyInput) => Promise<boolean> | boolean;
  /** Receives the server-side detail of every failure whose client response is generic. */
  logger?: (entry: GatewayLogEntry) => void;
}

/** Headers on every gateway response: CORS for the configured origins, `nosniff`, and no caching. */
export function buildCorsHeaders(req: Request, allowedOrigins: string[]): Record<string, string> {
  const base: Record<string, string> = {
    "access-control-allow-methods": "GET,POST,OPTIONS",
    "access-control-allow-headers": "content-type,x-api-key",
    "content-type": "application/json",
    "x-content-type-options": "nosniff",
    "cache-control": "no-store",
  };
  if (allowedOrigins.includes("*")) {
    base["access-control-allow-origin"] = "*";
    return base;
  }
  const origin = req.headers.get("origin");
  if (origin && allowedOrigins.includes(origin)) {
    base["access-control-allow-origin"] = origin;
    base["vary"] = "Origin";
  } else if (allowedOrigins.length > 0) {
    base["access-control-allow-origin"] = allowedOrigins[0];
    base["vary"] = "Origin";
  }
  return base;
}

async function parseJsonBody<T extends Record<string, unknown>>(req: Request): Promise<T> {
  let raw: unknown;
  try {
    raw = await req.json();
  } catch {
    throw new GatewayHttpError(400, "INVALID_JSON", "Request body must be valid JSON.");
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new GatewayHttpError(400, "INVALID_JSON", "Request body must be a JSON object.");
  }
  return raw as T;
}

function toB64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}

function parseAccountMetas(v: unknown, field: string, maxAccounts: number): RelayAccountMeta[] {
  if (!Array.isArray(v) || v.length === 0 || v.length > maxAccounts) {
    throw new GatewayHttpError(400, "INVALID_REQUEST", `${field} must be an array of 1..${maxAccounts} account metas.`);
  }
  return v.map((m, i) => {
    const meta = m as { pubkey?: unknown; isSigner?: unknown; isWritable?: unknown } | null;
    if (!meta || typeof meta !== "object" || typeof meta.isSigner !== "boolean" || typeof meta.isWritable !== "boolean") {
      throw new GatewayHttpError(400, "INVALID_REQUEST", `${field}[${i}] must be { pubkey, isSigner, isWritable }.`);
    }
    return { pubkey: requirePubkey(meta.pubkey, `${field}[${i}].pubkey`), isSigner: meta.isSigner, isWritable: meta.isWritable };
  });
}

function parseEnsureAtas(v: unknown, maxItems: number): EnsureAtaSpec[] {
  if (v === undefined || v === null) return [];
  if (!Array.isArray(v) || v.length > maxItems) {
    throw new GatewayHttpError(400, "INVALID_REQUEST", `ensureAtas must be an array of at most ${maxItems} entries.`);
  }
  return v.map((raw, i) => {
    const spec = raw as { owner?: unknown; mint?: unknown; tokenProgram?: unknown } | null;
    if (!spec || typeof spec !== "object") {
      throw new GatewayHttpError(400, "INVALID_REQUEST", `ensureAtas[${i}] must be { owner, mint, tokenProgram? }.`);
    }
    const tokenProgram =
      spec.tokenProgram === undefined || spec.tokenProgram === null
        ? SPL_TOKEN_PROGRAM_ID
        : requirePubkey(spec.tokenProgram, `ensureAtas[${i}].tokenProgram`);
    return {
      owner: requirePubkey(spec.owner, `ensureAtas[${i}].owner`),
      mint: requirePubkey(spec.mint, `ensureAtas[${i}].mint`),
      tokenProgram,
    };
  });
}

function isTokenProgram(pk: string | undefined): boolean {
  return pk === SPL_TOKEN_PROGRAM_ID || pk === TOKEN_2022_PROGRAM_ID;
}

const VALID_VAULT_KINDS = new Set<string>(["spend", "resumable_spend", "transact", "escrow", "heavy_open", "heavy_settle", "exit"]);
const VALID_CARD_OPCODES = new Set<number>([IX_TAG.CardPay, IX_TAG.CardReclaim, IX_TAG.CardSwap]);
const CARD_MAGIC = "AUDRCRD1";
/** A proof whose `validUntilSlot` is closer than this (about one minute) cannot finish a multi-transaction relay. */
export const VALID_UNTIL_SAFETY_MARGIN_SLOTS = 150n;
/** Maximum notes per epoch (`889,192,448`) and safety headroom before refusing new DeFi ticket opens. */
const MAX_EPOCH_NOTES = 889_192_448;
const DEFI_EPOCH_CAPACITY_HEADROOM = 256;
/** After a relay fails with operator fees already spent, its note, ticket or Card waits this long. */
export const FAILED_RELAY_COOLDOWN_MS = 60_000;
/** Longest wait after repeated paid-for failures of one note, ticket, Card or client. */
export const MAX_FAILURE_COOLDOWN_MS = 3_600_000;
/** A failure older than this no longer lengthens the next wait. */
const FAILURE_MEMORY_MS = 6 * 3_600_000;
/** Paid-for failures a client may cause on one route before it has to wait: an honest one can lose a race. */
const CLIENT_FREE_FAILURES = 2;
/** Longest a relay's lock outlives an instance that died in the middle of it, and longer than any transaction of the relay stays valid. */
const RELAY_LOCK_TTL_MS = 900_000;
/** How often, and how far apart, a swap ticket is looked for before its settlement is refused. */
const TICKET_READS = 4;
const TICKET_READ_INTERVAL_MS = 500;
/** `quoteId`s this gateway issues are 123 characters. */
const MAX_QUOTE_ID_CHARS = 128;

/** What a relay spends, in the words its client knows. */
type RelaySubject = { kind: "note" | "ticket" | "card"; id: string };

const LEDGER_MAX_AGE_MS = 2_000;
/**
 * `/v1/info`, `/v1/health` and `/v1/quote` answer from the last verified ledger while it is younger
 * than this; only then do they ask for a new read, at public priority, so polling them causes at most
 * one ledger read per interval and never touches the RPC calls reserved for relays.
 */
export const PUBLIC_LEDGER_MAX_AGE_MS = 30_000;
/** Oldest ledger a quote relies on for which pages are full or missing when a page is about to end. */
const CHARGED_LEDGER_MAX_AGE_MS = 2_000;
const OPERATOR_BALANCE_TTL_MS = 10_000;
const ROUTE_COST_RELAY = 10;
const ROUTE_COST_QUOTE = 4;
const ROUTE_COST_WITNESS = 2;

function routeCost(method: string, path: string): number {
  if (method === "POST" && (path === "/v1/relay/vault" || path === "/v1/relay/card")) return ROUTE_COST_RELAY;
  if (method === "POST" && path === "/v1/quote") return ROUTE_COST_QUOTE;
  if (method === "POST" && path === "/v1/witness") return ROUTE_COST_WITNESS;
  return 1;
}

/** Exact length of `0x0F CardPay`, and the fixed part of `0x12 CardSwap` before its router data. */
const CARD_PAY_IX_LEN = 28 + CARD_PROOF_LEN;
const CARD_SWAP_HEADER_LEN = 30 + CARD_PROOF_LEN;
/** JSON-RPC error code of a `sendTransaction` whose preflight simulation failed. */
const RPC_PREFLIGHT_FAILURE = -32002;

function newErrorId(): string {
  return bytesToHex(crypto.getRandomValues(new Uint8Array(8)));
}

function publicOperation(rec: GatewayOperationRecord): Omit<GatewayOperationRecord, "requestHash" | "budget" | "revision"> {
  const { requestHash: _requestHash, budget: _budget, revision: _revision, ...rest } = rec;
  return rest;
}

/**
 * Most account references one instruction may carry. This bounds the instruction's own account
 * list, where an account may legitimately appear more than once; the transaction's account-lock
 * limit applies to the distinct keys of the compiled transaction and is checked separately.
 */
export const MAX_INSTRUCTION_ACCOUNT_REFERENCES = 128;

/** Distinct account keys a relayed instruction locks: the operator fee payer, the program, and its accounts. */
function assertAccountLocks(
  label: string,
  accounts: readonly RelayAccountMeta[],
  feePayer: string,
  programId: string,
  maxAccountLocks: number,
): void {
  const unique = new Set<string>([feePayer, programId]);
  for (let i = 1; i < accounts.length; i++) unique.add(accounts[i].pubkey);
  if (unique.size > maxAccountLocks) {
    throw new GatewayHttpError(
      422,
      "TX_TOO_LARGE",
      `${label} locks ${unique.size} distinct accounts, above this gateway's limit of ${maxAccountLocks} per transaction.`,
      { uniqueAccounts: unique.size, maxAccountLocks },
    );
  }
}

export function createGatewayHandler(
  deps: GatewayRouterDeps,
): (req: Request, ctx?: GatewayRequestContext) => Promise<Response> {
  const opStore: GatewayOperationStore = deps.operations ?? new InMemoryOperationStore();
  const verifyProof = deps.verifyProof ? createBoundedProofVerifier(deps.verifyProof) : undefined;
  const { state } = deps.policy;

  /**
   * Records a relay that failed after the operator paid. From the first failure past `free`, the wait
   * doubles each time, up to an hour.
   */
  const recordPaidFailure = async (key: string, free: number): Promise<void> => {
    const failures = (await state.get(`fails|${key}`)) + 1;
    await state.set(`fails|${key}`, failures, FAILURE_MEMORY_MS);
    if (failures <= free) return;
    const waitMs = Math.min(MAX_FAILURE_COOLDOWN_MS, FAILED_RELAY_COOLDOWN_MS * 2 ** Math.min(failures - free - 1, 10));
    await state.set(`wait|${key}`, Date.now() + waitMs, waitMs);
  };
  const waitLeftMs = async (key: string): Promise<number> => Math.max(0, (await state.get(`wait|${key}`)) - Date.now());
  const describedErrors = new WeakMap<object, { status: number; body: Record<string, unknown> }>();
  let balanceCache: { atMs: number; value: bigint | undefined } | null = null;
  const log = deps.logger ?? ((entry: GatewayLogEntry) => console.error(JSON.stringify(entry)));

  const validOpId = (id: unknown): string | undefined => {
    if (id === undefined || id === null || id === "") return undefined;
    if (typeof id !== "string" || !/^[A-Za-z0-9_.:-]{4,96}$/.test(id)) {
      throw new GatewayHttpError(
        400,
        "INVALID_OPERATION_ID",
        "operationId must be 4..96 URL-safe ASCII characters ([A-Za-z0-9_.:-])",
      );
    }
    return id;
  };

  /** Maps any thrown value to the client response; detail of non-client errors goes to the log only, once. */
  const describeError = (err: unknown, route: string): { status: number; body: Record<string, unknown> } => {
    if (err instanceof GatewayHttpError) {
      return { status: err.status, body: { error: err.code, message: err.message, ...(err.details ? { details: err.details } : {}) } };
    }
    if (err && typeof err === "object") {
      const seen = describedErrors.get(err);
      if (seen) return seen;
    }
    let out: { status: number; body: Record<string, unknown> };
    /** A settlement outcome Solana decided: reported to the client and logged under the same id. */
    const settlementOutcome = (status: number, code: string, message: string, details: Record<string, unknown>) => {
      const errorId = newErrorId();
      log({
        level: "warn",
        errorId,
        route,
        name: code,
        message: Object.entries(details).map(([k, v]) => `${k}=${String(v)}`).join(" ") || code,
        ...(err instanceof UpstreamError && err.upstreamDetail ? { upstreamDetail: err.upstreamDetail } : {}),
      });
      return { status, body: { error: code, message, details: { ...details, errorId } } };
    };
    if (err instanceof ConfirmationTimeoutError) {
      out = settlementOutcome(
        504,
        "CONFIRMATION_TIMEOUT",
        "A transaction was broadcast but its confirmation was not observed in time. Check its signature on Solana before retrying.",
        { signature: err.signature },
      );
    } else if (err instanceof OnChainFailureError) {
      const code = isAudrenProgramErrorCode(err.programErrorCode) ? err.programErrorCode : undefined;
      out = settlementOutcome(
        422,
        "SETTLEMENT_FAILED",
        `A relayed transaction was included on Solana and failed${code !== undefined ? ` with Audren program error ${code}` : ""}. Refresh pool state and rebuild the request.`,
        { signature: err.signature, ...(code !== undefined ? { programErrorCode: code } : {}) },
      );
    } else if (err instanceof UpstreamError && err.kind === "rpc" && err.method === "sendTransaction" && err.rpcCode === RPC_PREFLIGHT_FAILURE) {
      // Solana simulated the transaction and refused to broadcast it: the request, not the RPC, is
      // what failed, whichever program reported the error.
      const code = isAudrenProgramErrorCode(err.programErrorCode) ? err.programErrorCode : undefined;
      out = settlementOutcome(
        422,
        "SETTLEMENT_REJECTED",
        code !== undefined
          ? `Solana preflight simulation rejected the transaction with Audren program error ${code}. Refresh pool state and rebuild the request.`
          : "Solana preflight simulation rejected the transaction (the failure was not an Audren program error: for example a missing or frozen token account, or a router program that failed). Check the accounts the settlement names and rebuild the request.",
        code !== undefined ? { programErrorCode: code } : {},
      );
    } else if (err instanceof UpstreamError && isAudrenProgramErrorCode(err.programErrorCode)) {
      out = settlementOutcome(
        422,
        "SETTLEMENT_REJECTED",
        `Solana preflight simulation rejected the transaction with Audren program error ${err.programErrorCode}. Refresh pool state and rebuild the request.`,
        { programErrorCode: err.programErrorCode },
      );
    } else {
      const errorId = newErrorId();
      const upstream = err instanceof UpstreamError;
      log({
        level: "error",
        errorId,
        route,
        name: err instanceof Error ? err.name : typeof err,
        message: err instanceof Error ? err.message : String(err),
        ...(upstream && err.upstreamDetail ? { upstreamDetail: err.upstreamDetail } : {}),
        ...(err instanceof Error && err.stack ? { stack: err.stack } : {}),
      });
      out = upstream
        ? {
            status: 503,
            body: {
              error: "RPC_UNAVAILABLE",
              message: `The gateway's upstream Solana RPC request failed (ref ${errorId}). Retry shortly or submit directly on Solana.`,
              details: { errorId },
            },
          }
        : {
            status: 500,
            body: { error: "INTERNAL_ERROR", message: `Internal gateway error (ref ${errorId}).`, details: { errorId } },
          };
    }
    if (err && typeof err === "object") describedErrors.set(err, out);
    return out;
  };

  return async (req: Request, ctx?: GatewayRequestContext): Promise<Response> => {
    const cors = buildCorsHeaders(req, deps.policy.config.corsOrigins);
    let route = req.method;
    /**
     * Every response goes out through here. A 5xx error body that has no `details.errorId` yet gets
     * one, logged with the error code, so every server-side failure a client sees can be found.
     */
    const json = (body: unknown, status = 200, extraHeaders?: Record<string, string>) => {
      let out = body;
      const b = body as { error?: unknown; message?: unknown; details?: Record<string, unknown> } | null;
      if (status >= 500 && b && typeof b === "object" && typeof b.error === "string" && typeof b.details?.errorId !== "string") {
        const errorId = newErrorId();
        log({ level: "error", errorId, route, name: b.error, message: typeof b.message === "string" ? b.message : b.error });
        out = { ...b, details: { ...(b.details ?? {}), errorId } };
      }
      return new Response(JSON.stringify(out), { status, headers: extraHeaders ? { ...cors, ...extraHeaders } : cors });
    };

    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });

    const reqOrigin = req.headers.get("origin");
    if (
      reqOrigin &&
      !deps.policy.config.corsOrigins.includes("*") &&
      !deps.policy.config.corsOrigins.includes(reqOrigin)
    ) {
      return json(
        { error: "ORIGIN_NOT_ALLOWED", message: "This Origin is not in the gateway's CORS_ORIGINS allowlist." },
        403,
      );
    }

    let path: string;
    let url: URL;
    try {
      url = new URL(req.url);
      path = url.pathname;
    } catch {
      return json({ error: "INVALID_REQUEST", message: "Malformed request URL." }, 400);
    }
    route = `${req.method} ${path.startsWith("/v1/operations/") ? "/v1/operations/:id" : path}`;

    const clientKey = ctx?.clientAddress === undefined ? "local" : rateLimitKeyForAddress(ctx.clientAddress);
    /** The client under which failed relays of one route are counted; shared state never holds its address. */
    const clientFailureKey = ctx?.clientAddress === undefined ? undefined : `${path}|${deps.policy.pseudonym(clientKey)}`;
    if (!(await deps.policy.checkRateLimit(clientKey, routeCost(req.method, path)))) {
      // The limiter counts per clock minute; the bucket is fresh when the next one starts.
      const secondsLeft = Math.max(1, Math.ceil((60_000 - (Date.now() % 60_000)) / 1_000));
      return json({ error: "RATE_LIMITED", message: "Too many requests; retry shortly." }, 429, { "retry-after": String(secondsLeft) });
    }

    /** The verified ledger, at most `LEDGER_MAX_AGE_MS` old; a ledger that cannot be synced is a 503, never an empty one. */
    const requireFreshLedger = async (priority: "public" | "relay" = "public"): Promise<GmaSyncSnapshot> => {
      try {
        return await deps.sync.syncWithTtl(LEDGER_MAX_AGE_MS, { priority });
      } catch (err) {
        if (err instanceof GatewayHttpError) throw err;
        const described = describeError(err, route);
        const errorId = (described.body.details as { errorId?: string } | undefined)?.errorId;
        throw new GatewayHttpError(
          503,
          "RPC_UNAVAILABLE",
          `Unable to sync pool state from Solana RPC${errorId ? ` (ref ${errorId})` : ""}; retry shortly.`,
          errorId ? { errorId } : undefined,
        );
      }
    };

    /** Runs an RPC-backed check; any failure that is not already a client error becomes `503 RPC_UNAVAILABLE`. */
    const viaRpc = async <T>(what: string, fn: () => Promise<T>): Promise<T> => {
      try {
        return await fn();
      } catch (err) {
        if (err instanceof GatewayHttpError) throw err;
        const described = describeError(err, route);
        const errorId = (described.body.details as { errorId?: string } | undefined)?.errorId;
        // A settlement Solana refused is the caller's answer, not an RPC outage.
        if (described.status === 422 || described.status === 504) {
          throw new GatewayHttpError(described.status, String(described.body.error), String(described.body.message), described.body.details as Record<string, unknown>);
        }
        throw new GatewayHttpError(
          503,
          "RPC_UNAVAILABLE",
          `Unable to ${what} on Solana RPC${errorId ? ` (ref ${errorId})` : ""}; retry shortly.`,
          errorId ? { errorId } : undefined,
        );
      }
    };

    /**
     * Bookkeeping around a relay whose outcome is already decided on-chain. A shared store that cannot
     * be reached is logged and never replaces the relay's own answer; what it leaves behind (a lock, a
     * budget hold) expires by itself.
     */
    const keepBooks = async (step: () => Promise<unknown>): Promise<void> => {
      try {
        await step();
      } catch (err) {
        log({ level: "error", errorId: newErrorId(), route, name: "BOOKKEEPING_FAILED", message: err instanceof Error ? err.message : String(err) });
      }
    };

    /**
     * The claim on an operation id while its relay runs. It names this very request, so that a late
     * release cannot end the claim of a newer one, and beside it stands what was requested.
     */
    const claimant = newErrorId();
    /** Set once a relay has a record, so that an error after that can name it. */
    let startedOperation: string | undefined;
    const operationRequestKey = (opId: string): string => `operation|${opId}|request`;
    const claimOperation = (opId: string, requestHash: string) => {
      const request = ownerTag(requestHash);
      return claimKey(state, `operation|${opId}`, claimant, RELAY_LOCK_TTL_MS, [
        { op: "add", key: operationRequestKey(opId), amount: request, limit: request, ttlMs: RELAY_LOCK_TTL_MS },
      ]);
    };
    const releaseOperation = (opId: string, requestHash: string): Promise<void> =>
      releaseKey(state, `operation|${opId}`, claimant, [{ op: "subtract", key: operationRequestKey(opId), amount: ownerTag(requestHash) }]);
    /** The operation's record as this request found it or last stored it: what its next record replaces. */
    let operationRecord: GatewayOperationRecord | null = null;
    /** Set when a payment was sent and its record could not be stored. Its id then stays claimed until no transaction of it can land any more, so that a repeated request does not send it again. */
    let outcomeUnrecorded = false;

    /** How old the ledger behind this answer is (`null` before the first verified read), and the most it may be. */
    const ledgerAge = (): { ledgerAgeMs: number | null; ledgerMaxAgeMs: number } => {
      const age = deps.sync.ledgerAgeMs();
      return { ledgerAgeMs: Number.isFinite(age) ? Math.max(0, Math.round(age)) : null, ledgerMaxAgeMs: PUBLIC_LEDGER_MAX_AGE_MS };
    };

    try {
      if (req.method === "GET" && path === "/v1/info") {
        // Pool cursors are advisory here; an unreachable RPC still returns the gateway's static metadata.
        const snap = await deps.sync.syncWithTtl(PUBLIC_LEDGER_MAX_AGE_MS, { priority: "public" }).catch(() => deps.sync.snapshot());
        return json({
          protocol: "audren-gateway/v1",
          protocolVersion: 1,
          cluster: deps.policy.config.cluster,
          epoch: deps.policy.config.epoch,
          programId: deps.policy.config.programId,
          maspPoolPda: deps.policy.config.poolPda,
          poolConfigPda: deps.policy.config.poolConfigPda ?? deps.sync.addrs.poolConfigPda,
          ...(deps.sync.addrs.checkpointRingPda ? { checkpointRingPda: deps.sync.addrs.checkpointRingPda } : {}),
          feePayer: deps.policy.config.feePayer,
          feeOwner: deps.policy.config.feeOwner,
          feeAtas: deps.policy.config.feeAtas,
          supportedMints: deps.policy.config.supportedMints,
          mintPolicy: deps.policy.config.mintPolicy,
          pricingMode: deps.policy.config.pricingMode,
          autoCreateAtas: deps.policy.config.autoCreateAtas,
          maxTxSize: deps.policy.config.maxTxSize,
          txVersion: deps.policy.config.txVersion,
          signerScheme: deps.policy.config.signerScheme,
          maxConcurrentProofs: deps.pool.totalCount(),
          availableProofSlots: deps.pool.availableCount(),
          nextSeq: snap.nextSeq,
          nfCount: snap.nfCount,
          leafPageSeq: snap.leafPageSeq,
          nfPageSeq: snap.nfPageSeq,
          memoPageSeq: snap.memoPageSeq,
          ctPageSeq: snap.ctPageSeq,
          checkpointSeqs: snap.checkpointSeqs,
          paused: snap.paused,
          ...ledgerAge(),
          zeroIndexerGma: true,
          relayMode: deps.executor.isOperatorSigned ? "operator-signed" : "passthrough",
        });
      }

      if (req.method === "GET" && path === "/v1/health") {
        const blockers: string[] = [...deps.policy.config.configBlockers];
        let snap: GmaSyncSnapshot;
        let syncFailed = false;
        try {
          snap = await deps.sync.syncWithTtl(PUBLIC_LEDGER_MAX_AGE_MS, { priority: "public" });
        } catch (err) {
          syncFailed = true;
          snap = deps.sync.snapshot();
          const errorId = (describeError(err, route).body.details as { errorId?: string } | undefined)?.errorId;
          blockers.push(`Unable to sync pool state from Solana RPC${errorId ? ` (ref ${errorId})` : ""}.`);
        }
        let opBalance: bigint | undefined;
        if (deps.executor.getOperatorBalanceLamports) {
          // One balance read serves every health check for 10 seconds.
          if (balanceCache && Date.now() - balanceCache.atMs < OPERATOR_BALANCE_TTL_MS) {
            opBalance = balanceCache.value;
          } else {
            try {
              opBalance = await deps.executor.getOperatorBalanceLamports();
              balanceCache = { atMs: Date.now(), value: opBalance };
            } catch (err) {
              const errorId = (describeError(err, route).body.details as { errorId?: string } | undefined)?.errorId;
              blockers.push(`Unable to read the operator SOL balance from Solana RPC${errorId ? ` (ref ${errorId})` : ""}.`);
            }
          }
        }
        if (!deps.executor.isOperatorSigned) {
          blockers.push("RELAYER_SECRET_KEY is not configured (gateway is running in passthrough/read-only mode).");
        } else if (!verifyProof) {
          blockers.push("No SmallWood+GKR proof verifier is wired, so Vault relays are refused.");
        }
        if (opBalance !== undefined) {
          try {
            const minWorkingLamports = await deps.policy.workingBalanceLamports("public");
            const sol = (lamports: bigint) => (Number(lamports) / 1e9).toFixed(4);
            if (opBalance < minWorkingLamports) {
              blockers.push(
                `Operator fee-payer ${deps.policy.config.feePayer} has ${sol(opBalance)} SOL, below the ${sol(minWorkingLamports)} SOL one relay needs while it runs (proof-account rent, refunded when it settles, plus transaction fees).`,
              );
            }
          } catch (err) {
            const errorId = (describeError(err, route).body.details as { errorId?: string } | undefined)?.errorId;
            blockers.push(`Unable to read account rent from Solana RPC${errorId ? ` (ref ${errorId})` : ""}.`);
          }
        }
        return json(
          {
            ok: !syncFailed,
            ready: blockers.length === 0,
            blockers,
            relayMode: deps.executor.isOperatorSigned ? "operator-signed" : "passthrough",
            pricingMode: deps.policy.config.pricingMode,
            mintPolicy: deps.policy.config.mintPolicy,
            maxConcurrentProofs: deps.pool.totalCount(),
            availableProofSlots: deps.pool.availableCount(),
            ...(opBalance !== undefined ? { operatorBalanceLamports: opBalance.toString() } : {}),
            epoch: snap.epoch,
            forestRootHex: snap.forestRootHex,
            cmRootHex: snap.cmRootHex,
            nfRootHex: snap.nfRootHex,
            nextSeq: snap.nextSeq,
            nfCount: snap.nfCount,
            leafPageSeq: snap.leafPageSeq,
            nfPageSeq: snap.nfPageSeq,
            memoPageSeq: snap.memoPageSeq,
            ctPageSeq: snap.ctPageSeq,
            leafPageFillPct: snap.leafPageFillPct,
            memoPageFillPct: snap.memoPageFillPct,
            ctPageFillPct: snap.ctPageFillPct,
            checkpointSeqs: snap.checkpointSeqs,
            paused: snap.paused,
            ledgerPagesToOpen: snap.pagesToOpen.length,
            ...ledgerAge(),
          },
          syncFailed ? 503 : 200,
        );
      }

      if (req.method === "GET" && path === "/v1/ledger/pages") {
        const parseNonNegInt = (raw: string | null, fallback: number): number | null => {
          if (raw === null || raw === "") return fallback;
          if (!/^\d+$/.test(raw)) return null;
          const n = Number(raw);
          return Number.isSafeInteger(n) && n >= 0 ? n : null;
        };
        const fromLeafPage = parseNonNegInt(url.searchParams.get("fromLeafPage"), 0);
        const fromNfPage = parseNonNegInt(url.searchParams.get("fromNfPage"), 0);
        const fromMemoPage = parseNonNegInt(url.searchParams.get("fromMemoPage"), 0);
        const fromCtPage = parseNonNegInt(url.searchParams.get("fromCtPage"), 0);
        const limitRaw = parseNonNegInt(url.searchParams.get("limit"), 50);
        const snapParam = url.searchParams.get("snapshotNextSeq");
        const requestedSnapSeq =
          snapParam === null || snapParam === "" ? undefined : parseNonNegInt(snapParam, -1);
        const snapIdParam = url.searchParams.get("snapshotId");
        const requestedSnapId =
          snapIdParam === null || snapIdParam === ""
            ? undefined
            : /^[0-9a-f]{64}$/i.test(snapIdParam)
              ? snapIdParam.toLowerCase()
              : null;
        if (
          fromLeafPage === null ||
          fromNfPage === null ||
          fromMemoPage === null ||
          fromCtPage === null ||
          limitRaw === null ||
          limitRaw < 1 ||
          limitRaw > 100 ||
          requestedSnapSeq === null ||
          requestedSnapId === null
        ) {
          return json(
            {
              error: "INVALID_REQUEST",
              message:
                "fromLeafPage, fromNfPage, fromMemoPage, fromCtPage, and optional snapshotNextSeq must be >= 0; optional snapshotId must be 64 hex chars; limit must be 1..100.",
            },
            400,
          );
        }
        const limit = limitRaw;
        const snap = await requireFreshLedger();
        const raw = deps.sync.getRawPages();
        if (!raw) {
          return json({ error: "RPC_UNAVAILABLE", message: "Ledger pages cache unavailable." }, 503);
        }
        if (requestedSnapSeq !== undefined && snap.nextSeq !== requestedSnapSeq) {
          return json(
            {
              error: "SNAPSHOT_CHANGED",
              message: `Ledger snapshot advanced from nextSeq=${requestedSnapSeq} to nextSeq=${snap.nextSeq}; restart pagination from page 0.`,
              details: { snapshotNextSeq: snap.nextSeq, snapshotId: raw.snapshotId },
            },
            409,
          );
        }
        if (requestedSnapId !== undefined && raw.snapshotId !== requestedSnapId) {
          return json(
            {
              error: "SNAPSHOT_CHANGED",
              message: `Ledger snapshot changed from snapshotId=${requestedSnapId.slice(0, 16)}... to ${raw.snapshotId.slice(0, 16)}...; restart pagination from page 0.`,
              details: { snapshotNextSeq: snap.nextSeq, snapshotId: raw.snapshotId },
            },
            409,
          );
        }
        const sliceLeafEnd = Math.min(raw.leafPages.length, fromLeafPage + limit);
        const sliceNfEnd = Math.min(raw.nfPages.length, fromNfPage + limit);
        const sliceMemoEnd = Math.min(raw.memoPages.length, fromMemoPage + limit);
        const sliceCtEnd = Math.min(raw.ctPages.length, fromCtPage + limit);

        const leafPages = [];
        for (let i = fromLeafPage; i < sliceLeafEnd; i++) {
          leafPages.push({ pageId: i, dataBase64: toB64(raw.leafPages[i]) });
        }
        const nfPages = [];
        for (let i = fromNfPage; i < sliceNfEnd; i++) {
          nfPages.push({ pageId: i, dataBase64: toB64(raw.nfPages[i]) });
        }
        const memoPages = [];
        for (let i = fromMemoPage; i < sliceMemoEnd; i++) {
          const d = raw.memoPages[i];
          memoPages.push({ pageId: i, dataBase64: d ? toB64(d) : null });
        }
        const ctPages = [];
        for (let i = fromCtPage; i < sliceCtEnd; i++) {
          const d = raw.ctPages[i];
          ctPages.push({ pageId: i, dataBase64: d ? toB64(d) : null });
        }

        const nextCursor = {
          fromLeafPage: sliceLeafEnd,
          fromNfPage: sliceNfEnd,
          fromMemoPage: sliceMemoEnd,
          fromCtPage: sliceCtEnd,
        };
        const hasMore =
          nextCursor.fromLeafPage < raw.leafPages.length ||
          nextCursor.fromNfPage < raw.nfPages.length ||
          nextCursor.fromMemoPage < raw.memoPages.length ||
          nextCursor.fromCtPage < raw.ctPages.length;

        return new Response(
          JSON.stringify({
            protocol: "audren-gateway/v1",
            epoch: raw.epoch,
            programId: deps.policy.config.programId,
            cluster: deps.policy.config.cluster,
            snapshotNextSeq: snap.nextSeq,
            snapshotId: raw.snapshotId,
            nextSeq: snap.nextSeq,
            nfCount: snap.nfCount,
            leafPageCount: raw.leafPages.length,
            nfPageCount: raw.nfPages.length,
            memoPageCount: raw.memoPages.length,
            ctPageCount: raw.ctPages.length,
            poolBase64: toB64(raw.poolData),
            configBase64: toB64(raw.cfgData),
            checkpointRingBase64: raw.ckptData ? toB64(raw.ckptData) : null,
            leafPages,
            nfPages,
            memoPages,
            ctPages,
            hasMore,
            nextCursor,
          }),
          {
            status: 200,
            headers: {
              ...cors,
              // Public on-chain bytes that clients verify themselves: the one response a shared cache may hold.
              "cache-control": "public, max-age=2",
            },
          },
        );
      }

      if (req.method === "POST" && path === "/v1/quote") {
        const body = await parseJsonBody<{
          operation?: GatewayOperation;
          mint?: string;
          isNativeSol?: boolean;
          isResumable?: boolean;
          suiteId?: number;
          kemCount?: number;
          hasXwing?: boolean;
          nOut?: 0 | 1 | 2 | 3;
          createRecipientAta?: boolean;
          createEscrowAta?: boolean;
          extraAtaCount?: number;
          newImtShards?: number;
        }>(req);
        if (typeof body.operation !== "string" || body.operation.length > 32) {
          return json({ error: "INVALID_REQUEST", message: "operation and mint are required" }, 400);
        }
        requirePubkey(body.mint, "mint");
        // Sized and priced against the ledger as last verified (at most 30 s old when Solana RPC answers).
        const isCardOp = body.operation.startsWith("card_");
        const ledgerSeen = async (maxAgeMs: number) =>
          isCardOp
            ? deps.sync.snapshot()
            : viaRpc("read the ledger", () => deps.sync.syncWithTtl(maxAgeMs, { priority: "public" })).catch((err) => {
                // An older ledger still prices a quote; none at all does not.
                if (Number.isFinite(deps.sync.ledgerAgeMs())) return deps.sync.snapshot();
                throw err;
              });
        let snap = await ledgerSeen(PUBLIC_LEDGER_MAX_AGE_MS);
        const isExit = body.operation === "exit";
        const isSwap = body.operation === "swap" || body.operation === "heavy_swap";
        const twoInputs = body.suiteId === SUITE_2IN_UNION;
        const nullifiers = twoInputs ? 2 : 1;
        const nOut = typeof body.nOut === "number" ? body.nOut : isExit ? 0 : 2;
        const kem = typeof body.kemCount === "number" ? body.kemCount : body.hasXwing ? 1 : 0;
        if (body.newImtShards !== undefined && body.newImtShards !== null) {
          optionalIntInRange(body.newImtShards, "newImtShards", 0, nullifiers, 0);
        }
        const notes = body.operation === "heavy_swap" ? Math.min(1, nOut) : isSwap ? Math.max(1, nOut) : nOut;
        const price = async () => {
          // A client that says how many of its notes fall in a new nullifier shard pays for exactly
          // those. Otherwise each note may, for as long as the ledger has shards nobody has used; a
          // gateway whose relays carry no fee leaves that question to the relay.
          const newShards =
            body.newImtShards ??
            (deps.policy.config.pricingMode !== "subsidized"
              ? Math.min(nullifiers, deps.sync.getImt().shards.filter((shard) => shard.nextIdx() <= 1).length)
              : 0);
          const ledgerOpens: LedgerOpens | undefined = isCardOp
            ? undefined
            : ledgerOpensFor(
                deps.policy.config.programId,
                deps.policy.config.epoch,
                {
                  nullifiers,
                  notes,
                  compactMemos: Math.max(0, notes - kem),
                  mails: kem,
                  newShards: Array<null>(newShards).fill(null),
                },
                snap,
              );
          const quote = await deps.policy.quoteAsync({
            operation: body.operation as GatewayOperation,
            mint: body.mint as string,
            isNativeSol: body.isNativeSol,
            isResumable: body.isResumable,
            suiteId: body.suiteId,
            kemCount: body.kemCount,
            hasXwing: body.hasXwing,
            nOut: body.nOut,
            createRecipientAta: body.createRecipientAta,
            createEscrowAta: body.createEscrowAta,
            extraAtaCount: body.extraAtaCount,
            ledgerOpens,
          });
          return { quote, ledgerOpens };
        };
        let { quote, ledgerOpens } = await price();
        if (!isCardOp && (quote.ledgerOpenRentLamports !== "0" || snap.pagesToOpen.length > 0)) {
          // Around the end of a page the last few payments decide whether this one has to open the
          // next page, so the price is worked out from the ledger as it is now.
          snap = await ledgerSeen(CHARGED_LEDGER_MAX_AGE_MS);
          ({ quote, ledgerOpens } = await price());
        }
        // A spend whose settlement cannot fit this gateway's transaction size is refused here, at
        // quote time, with the same measurement the relay applies before chunk 0: no client is quoted
        // (and left to prove) for a relay that would then be refused.
        if (quote.operation === "spend" || quote.operation === "transact" || quote.operation === "exit") {
          const hasRecipientNote = !isExit && (nOut >= 2 || kem > 0);
          const tokenAsset = body.mint !== SYSTEM_PROGRAM_ID && body.isNativeSol !== true;
          const requestedAtas =
            (body.createRecipientAta ? 1 : 0) + (body.createEscrowAta ? 1 : 0) + (typeof body.extraAtaCount === "number" ? body.extraAtaCount : 0);
          const fit = measureSpendRelay({
            programId: deps.policy.config.programId,
            epoch: deps.policy.config.epoch,
            feePayer: deps.policy.config.feePayer,
            maxTxSize: deps.policy.config.maxTxSize,
            txVersion: deps.policy.config.txVersion,
            signerScheme: deps.policy.config.signerScheme,
            resumable: twoInputs || body.isResumable === true,
            twoInputs,
            hasChange: nOut > kem,
            hasRecipientNote,
            recipientMemo: kem > 0 ? "xwing" : hasRecipientNote ? "compact" : "none",
            publicAmount: isExit,
            relayerFee: quote.pricingMode === "cost-recovery",
            tokenAsset,
            witnessBytes: Math.min(MAX_IMT_WITNESS_BYTES, deps.sync.maxImtWitnessBytes() + 32),
            liveNextSeq: snap.nextSeq,
            liveNfCount: snap.nfCount,
            ataCreations: requestedAtas + (tokenAsset && quote.feeAtaExists === false ? 1 : 0),
            openPages: ledgerOpens?.pages ?? [],
          });
          if (!fit.fits) {
            throw new GatewayHttpError(
              422,
              "TX_TOO_LARGE",
              `This gateway (maxTxSize ${fit.maxTxSize} B, ${fit.maxAccountLocks} accounts) cannot settle this combination: it needs ${fit.wireLength} B / ${fit.accountCount} accounts in one transaction. Use fewer outputs or token-account creations, a compact Contact Channel memo instead of first-contact X-Wing mail, or submit directly on Solana (Direct Self-Pay).`,
              { wireBytes: fit.wireLength, uniqueAccounts: fit.accountCount, maxTxSize: fit.maxTxSize },
            );
          }
        }
        return json(quote);
      }

      if (req.method === "POST" && path === "/v1/witness") {
        const body = await parseJsonBody<{ nf0Hex?: unknown; nf1Hex?: unknown }>(req);
        const firstHex = body.nf0Hex;
        const secondHex = body.nf1Hex === null ? undefined : body.nf1Hex;
        if (typeof firstHex !== "string" || !/^[0-9a-fA-F]{64}$/.test(firstHex)) {
          return json({ error: "INVALID_REQUEST", message: "nf0Hex (64 hex chars) required" }, 400);
        }
        if (secondHex !== undefined && (typeof secondHex !== "string" || !/^[0-9a-fA-F]{64}$/.test(secondHex))) {
          return json({ error: "INVALID_REQUEST", message: "nf1Hex must be 64 hex chars when provided" }, 400);
        }
        const snap = await requireFreshLedger();
        const imt = deps.sync.getImt();
        const nf0 = hexToBytes(firstHex);
        const s0 = nf0[0];
        if (secondHex) {
          const nf1 = hexToBytes(secondHex);
          const s1 = nf1[0];
          let w0: Uint8Array;
          let w1: Uint8Array;
          try {
            [w0, w1] = deps.sync.prepareWitnessPair(nf0, nf1);
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            if (/already present|already spent|duplicate/i.test(msg)) {
              throw new GatewayHttpError(409, "NULLIFIER_ALREADY_SPENT", msg);
            }
            throw err;
          }
          return json({
            epoch: snap.epoch,
            forestRootHex: snap.forestRootHex,
            cmRootHex: snap.cmRootHex,
            nfRootHex: snap.nfRootHex,
            nextSeq: snap.nextSeq,
            nfCount: snap.nfCount,
            leafPageSeq: snap.leafPageSeq,
            nfPageSeq: snap.nfPageSeq,
            memoPageSeq: snap.memoPageSeq,
            ctPageSeq: snap.ctPageSeq,
            checkpointSeqs: snap.checkpointSeqs,
            paused: snap.paused,
            shard0: s0,
            shard0RootHex: bytesToHex(imt.shards[s0].root()),
            shard1: s1,
            shard1RootHex: bytesToHex(imt.shards[s1].root()),
            witness0Base64: toB64(w0),
            witness1Base64: toB64(w1),
          });
        }
        let w0: Uint8Array;
        try {
          w0 = imt.buildWitness(nf0);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (/already present|already spent/i.test(msg)) {
            throw new GatewayHttpError(409, "NULLIFIER_ALREADY_SPENT", msg);
          }
          throw err;
        }
        return json({
          epoch: snap.epoch,
          forestRootHex: snap.forestRootHex,
          cmRootHex: snap.cmRootHex,
          nfRootHex: snap.nfRootHex,
          nextSeq: snap.nextSeq,
          nfCount: snap.nfCount,
          leafPageSeq: snap.leafPageSeq,
          nfPageSeq: snap.nfPageSeq,
          memoPageSeq: snap.memoPageSeq,
          ctPageSeq: snap.ctPageSeq,
          checkpointSeqs: snap.checkpointSeqs,
          paused: snap.paused,
          shard0: s0,
          shard0RootHex: bytesToHex(imt.shards[s0].root()),
          witness0Base64: toB64(w0),
        });
      }

      /** Replaces a record and answers with what is stored now, which is another request's if that one was faster. */
      const replaceRecord = async (rec: GatewayOperationRecord, next: GatewayOperationRecord): Promise<GatewayOperationRecord | undefined> => {
        let stored: GatewayOperationRecord | undefined;
        await keepBooks(async () => {
          const replacement = { ...next, revision: rec.revision + 1 };
          stored = (await opStore.set(replacement)) ? replacement : ((await opStore.get(rec.operationId)) ?? undefined);
        });
        return stored;
      };

      /**
       * An operation's record after a look at what it left open: the outcome of a transaction that was
       * sent, the end of a relay that was cut off, and the budget hold of one whose outcome was learned
       * late or while the shared state could not be reached. `unclaimed` tells that the caller does not
       * hold the operation's claim itself.
       */
      const broughtUpToDate = async (rec: GatewayOperationRecord, unclaimed: boolean): Promise<GatewayOperationRecord> => {
        let current = rec;
        const failed = (error: string): GatewayOperationRecord => ({ ...rec, status: "failed", error, updatedAtMs: Date.now() });
        const pastValidity = Date.now() - rec.updatedAtMs >= RELAY_LOCK_TTL_MS;
        if (rec.status === "submitted" && rec.finalSignature && deps.executor.checkSignatureStatus) {
          try {
            const live = await deps.executor.checkSignatureStatus(rec.finalSignature);
            if (live.status === "confirmed") {
              current = { ...rec, status: "confirmed", slot: live.slot ?? rec.slot, updatedAtMs: Date.now() };
            } else if (live.status === "failed") {
              const code = isAudrenProgramErrorCode(live.programErrorCode) ? live.programErrorCode : undefined;
              current = {
                ...failed(`The final transaction was included on Solana and failed${code !== undefined ? ` with Audren program error ${code}` : ""}.`),
                slot: live.slot ?? rec.slot,
              };
            } else if (live.status === "not_found" && pastValidity) {
              current = failed("The final transaction did not reach Solana and is no longer valid. The same request can be sent again.");
            }
            if (current !== rec) deps.sync.ledgerChanged();
          } catch (err) {
            // The stored `submitted` state stands when the status lookup itself fails.
            describeError(err, route);
          }
        } else if (rec.status === "in_progress" && unclaimed && pastValidity && (await state.get(`operation|${rec.operationId}`)) === 0) {
          // No relay runs longer than its claim lasts. What this one cost is not known, so its hold stays for the day.
          const { budget: _budget, ...rest } = failed(
            "The gateway was interrupted before it recorded how this relay ended. Check on Solana whether the payment settled; the same request can be sent again and settles at most once.",
          );
          current = rest;
        }
        // Stored first, then settled: of two looks that saw different things only one decides what the hold becomes.
        if (current !== rec) {
          const kept = await replaceRecord(rec, current);
          if (!kept) return current;
          current = kept;
        }
        const { budget, status } = current;
        if (budget?.state === "held" && (status === "confirmed" || status === "failed")) {
          await keepBooks(async () => {
            // A relay that failed before anything was sent cost nothing.
            const outcome = status === "failed" && current.signatures.length === 0 ? "not_broadcast" : status;
            await deps.policy.settleHold(holdFromStore(budget), outcome, current.signatures.length);
            current = (await replaceRecord(current, { ...current, budget: { ...budget, state: "settled" } })) ?? current;
          });
        }
        return current;
      };

      if (req.method === "GET" && path.startsWith("/v1/operations/")) {
        let rawId: string;
        try {
          rawId = decodeURIComponent(path.slice("/v1/operations/".length));
        } catch {
          throw new GatewayHttpError(400, "INVALID_OPERATION_ID", "operationId is not valid percent-encoding.");
        }
        const opId = validOpId(rawId);
        if (!opId) return json({ error: "INVALID_REQUEST", message: "operationId required" }, 400);
        const rec = await opStore.get(opId);
        if (!rec) return json({ error: "NOT_FOUND", message: "Unknown operationId." }, 404);
        const current = await broughtUpToDate(rec, true);
        return json({ ok: true, ...publicOperation(current) });
      }

      /**
       * Idempotency gate. Returns a response when the operation id is already known (replay, still
       * running, or reused for a different request); otherwise claims the id until `endOperation`.
       */
      const beginOperation = async (opId: string | undefined, requestHash: string): Promise<Response | null> => {
        if (!opId) return null;
        const conflict = () =>
          json(
            {
              error: "OPERATION_ID_CONFLICT",
              message: "This operationId was already used for a different request. Use a fresh operationId per request.",
            },
            409,
          );
        // The id is claimed before the stored record is read, so two requests that arrive together
        // cannot both find it free.
        for (let attempt = 0; ; attempt++) {
          const claim = await claimOperation(opId, requestHash);
          if (claim === "claimed" || claim === "same") break;
          const running = await state.get(operationRequestKey(opId));
          if (running === ownerTag(requestHash)) return json({ ok: true, operationId: opId, status: "in_progress", signatures: [] }, 202);
          if (running !== 0) return conflict();
          // Released between the two reads.
          if (attempt === 2) throw stateUnavailable();
        }
        let answer: Response | null = null;
        try {
          const stored = await opStore.get(opId);
          const existing = stored?.requestHash === requestHash ? await broughtUpToDate(stored, false) : stored;
          operationRecord = existing;
          if (existing && existing.requestHash !== requestHash) {
            answer = conflict();
          } else if (existing?.status === "confirmed" || existing?.status === "submitted") {
            answer = json({
              ok: true,
              operationId: opId,
              idempotentReplay: true,
              status: existing.status,
              signatures: existing.signatures,
              ...(existing.finalSignature ? { finalSignature: existing.finalSignature } : {}),
              ...(existing.slot !== undefined ? { slot: existing.slot } : {}),
              ...(existing.uploadTxCount !== undefined ? { uploadTxCount: existing.uploadTxCount } : {}),
            });
          }
          // An `in_progress` record nobody holds the claim of belongs to a relay that was cut off
          // longer ago than any of its transactions stays valid, so the request runs again.
        } catch (err) {
          await endOperation(opId, requestHash);
          throw err;
        }
        if (answer) await endOperation(opId, requestHash);
        return answer;
      };
      const endOperation = async (opId: string | undefined, requestHash: string): Promise<void> => {
        if (opId && !outcomeUnrecorded) await keepBooks(() => releaseOperation(opId, requestHash));
      };

      const SUBJECT_ERRORS: Record<RelaySubject["kind"], { waiting: string; busy: string; name: string }> = {
        note: { waiting: "NULLIFIER_COOLDOWN", busy: "NULLIFIER_IN_FLIGHT", name: "note" },
        ticket: { waiting: "RELAY_COOLDOWN", busy: "RELAY_IN_FLIGHT", name: "swap ticket" },
        card: { waiting: "RELAY_COOLDOWN", busy: "RELAY_IN_FLIGHT", name: "Card" },
      };
      const subjectKey = (s: RelaySubject) => `${s.kind}|${s.id}`;

      /** Refuses a relay whose note, ticket or Card, or whose client, still has to wait after a failure the operator paid for. */
      const requireNoCooldown = async (subjects: readonly RelaySubject[]): Promise<void> => {
        for (const s of subjects) {
          const retryAfterMs = await waitLeftMs(subjectKey(s));
          if (retryAfterMs > 0) {
            const e = SUBJECT_ERRORS[s.kind];
            throw new GatewayHttpError(
              429,
              e.waiting,
              `A relay of this ${e.name} just failed after the operator paid for it; retry after the cooldown or submit directly on Solana.`,
              { retryAfterMs },
            );
          }
        }
        const retryAfterMs = clientFailureKey ? await waitLeftMs(`client|${clientFailureKey}`) : 0;
        if (retryAfterMs > 0) {
          throw new GatewayHttpError(
            429,
            "CLIENT_COOLDOWN",
            "Relays from this address have failed after the operator paid for them; retry after the cooldown or submit directly on Solana.",
            { retryAfterMs },
          );
        }
      };

      /**
       * Runs one relay that has passed every check. In order: its note, ticket or Card is locked, so
       * copies of one request are never paid for twice; its cost is held in the daily budget; the
       * operator's balance is checked; and only then is anything signed. The hold is settled when the
       * outcome is known: at once, or through `GET /v1/operations/:id` for a relay reported as
       * `submitted`.
       */
      const runRelay = async (p: {
        opId: string | undefined;
        requestHash: string;
        kind: GatewayOperationRecord["kind"];
        subjects: readonly RelaySubject[];
        /** `null` for a transaction the client signed and pays for itself. */
        terms: RelayTerms | null;
        run: (books: {
          balance: WorkingBalanceClaim | null;
          /** Counts a ledger account the settlement turned out to be the first to need, or throws when the budget has no room for it. */
          opens: (account: LedgerAccount) => Promise<void>;
          onBroadcast: BroadcastListener;
        }) => Promise<RelayResult>;
      }): Promise<Response> => {
        const startedAt = Date.now();
        const relayId = newErrorId();
        // Every relay has an id its outcome can be looked up by, and its hold settled, later.
        const operationId = p.opId ?? `op_${bytesToHex(crypto.getRandomValues(new Uint8Array(16)))}`;
        const locked: string[] = [];
        let balance: WorkingBalanceClaim | null = null;
        try {
          for (const s of p.subjects) {
            const key = `lock|${subjectKey(s)}`;
            // Released at the end even if the store took the claim and its answer was lost; only this relay's own claim is.
            locked.push(key);
            const claim = await claimKey(state, key, relayId, RELAY_LOCK_TTL_MS);
            if (claim === "unavailable") throw stateUnavailable();
            if (claim === "other") {
              const e = SUBJECT_ERRORS[s.kind];
              throw new GatewayHttpError(
                409,
                e.busy,
                `A relay of this ${e.name} is already running on this gateway. Wait for it to finish (GET /v1/operations/:operationId) instead of sending it again.`,
              );
            }
          }
          // A copy of this relay may have failed between the first check and the lock.
          await requireNoCooldown(p.subjects);

          const reservation = p.terms ? await deps.policy.reserveRelay(p.terms, relayId) : null;
          let settled = false;
          const settle = async (outcome: "confirmed" | "failed" | "not_broadcast", txs?: number): Promise<void> => {
            if (!reservation) return;
            await keepBooks(async () => {
              await deps.policy.settleHold(reservation, outcome, txs);
              settled = true;
            });
          };
          const record = async (fields: Pick<GatewayOperationRecord, "status" | "signatures"> & Partial<GatewayOperationRecord>): Promise<void> => {
            const next: GatewayOperationRecord = {
              operationId,
              revision: (operationRecord?.revision ?? 0) + 1,
              requestHash: p.requestHash,
              kind: p.kind,
              ...(reservation ? { budget: storedHold(reservation, settled ? "settled" : "held") } : {}),
              createdAtMs: startedAt,
              updatedAtMs: Date.now(),
              ...fields,
            };
            // Refused when another request has taken the operation over, after this one's claim ran out.
            if (!(await opStore.set(next))) throw stateUnavailable();
            operationRecord = next;
          };

          try {
            const readBalance = deps.executor.getOperatorBalanceLamports?.bind(deps.executor);
            if (p.terms && readBalance) {
              const { peakLamports } = p.terms;
              balance = await deps.policy.claimWorkingBalance(peakLamports, () => viaRpc("read the operator balance", () => readBalance("relay")));
            }
            await record({ status: "in_progress", signatures: [] });
            startedOperation = operationId;
          } catch (err) {
            await settle("not_broadcast");
            throw err;
          }

          const sent: string[] = [];
          let settlement: string | undefined;
          const onBroadcast: BroadcastListener = (signature, settles) => {
            sent.push(signature);
            if (settles) settlement = signature;
          };
          let res: RelayResult;
          try {
            res = await p.run({
              balance,
              onBroadcast,
              opens: async (account) => {
                if (!reservation) return;
                const rent = await deps.policy.extendHold(reservation, account);
                await keepBooks(async () => balance?.extend(rent));
              },
            });
          } catch (err) {
            const failing = signatureOf(err);
            if (failing !== undefined && !sent.includes(failing)) onBroadcast(failing, true);
            const spentFees = sent.length > 0;
            if (spentFees) deps.sync.ledgerChanged();
            await settle(spentFees ? "failed" : "not_broadcast");
            if (spentFees && p.terms) {
              for (const s of p.subjects) await keepBooks(() => recordPaidFailure(subjectKey(s), 0));
              if (clientFailureKey) await keepBooks(() => recordPaidFailure(`client|${clientFailureKey}`, CLIENT_FREE_FAILURES));
            }
            await keepBooks(() =>
              record({
                status: "failed",
                signatures: sent,
                ...(settlement !== undefined ? { finalSignature: settlement } : {}),
                error: String(describeError(err, route).body.message),
              }),
            );
            throw err;
          }
          deps.sync.ledgerChanged();
          // `submitted` leaves the hold in place, and what the relay still needs claimed: the outcome is not known yet.
          if (res.status === "confirmed") await settle("confirmed", res.signatures.length);
          else balance = null;
          outcomeUnrecorded = true;
          await keepBooks(async () => {
            await record({
              status: res.status,
              signatures: res.signatures,
              finalSignature: res.finalSignature,
              slot: res.slot,
              uploadTxCount: res.uploadTxCount,
            });
            outcomeUnrecorded = false;
          });
          return json({ ok: true, operationId, ...res });
        } finally {
          const claim = balance;
          if (claim) await keepBooks(() => claim.release());
          for (const key of locked) await keepBooks(() => releaseKey(state, key, relayId));
        }
      };

      /** The first `size` bytes of an account (and one more, so that a longer one is recognised). */
      const readAccount = async (address: string, size: number): Promise<{ owner: string; data: Uint8Array } | null> => {
        if (!deps.executor.getAccountInfo) {
          throw new GatewayHttpError(503, "RPC_UNAVAILABLE", "This gateway cannot read Solana accounts and refuses this relay.");
        }
        return deps.executor.getAccountInfo(address, { maxDataBytes: size + 1, priority: "relay" });
      };
      const currentSlot = async (): Promise<bigint> => {
        if (!deps.executor.getSlot) {
          throw new GatewayHttpError(503, "RPC_UNAVAILABLE", "This gateway cannot read the current Solana slot and refuses this relay.");
        }
        return deps.executor.getSlot("relay");
      };

      /** An open swap ticket. Its settlement often follows the open so closely that the RPC node has yet to see it. */
      const readTicket = async (address: string): Promise<ParsedDefiTicket | null> => {
        for (let read = 1; ; read++) {
          const info = await readAccount(address, DEFI_TICKET_SIZE);
          if (info?.owner === deps.policy.config.programId && info.data.length === DEFI_TICKET_SIZE) return parseDefiTicket(info.data);
          if (read === TICKET_READS) return null;
          await new Promise((resolve) => setTimeout(resolve, TICKET_READ_INTERVAL_MS));
        }
      };

      const maxTxSize = deps.policy.config.maxTxSize;
      const maxAccountLocks = maxTxSize > 4_096 ? 128 : 64;
      const maxAccounts = MAX_INSTRUCTION_ACCOUNT_REFERENCES;

      if (req.method === "POST" && path === "/v1/relay/vault") {
        const body = await parseJsonBody<Record<string, unknown>>(req);
        if (typeof body.kind !== "string" || !VALID_VAULT_KINDS.has(body.kind)) {
          return json(
            { error: "INVALID_REQUEST", message: "kind must be one of spend, resumable_spend, transact, escrow, heavy_open, heavy_settle, exit." },
            400,
          );
        }
        if (!deps.executor.isOperatorSigned) {
          throw new GatewayHttpError(
            503,
            "RELAY_UNAVAILABLE",
            "This gateway holds no operator key and cannot relay Vault proofs. Submit directly on Solana (Direct Self-Pay) or use an operator-signed gateway.",
          );
        }
        const kind = body.kind as RelayVaultKind;
        if (body.setupInstructions !== undefined && !(Array.isArray(body.setupInstructions) && body.setupInstructions.length === 0)) {
          throw new GatewayHttpError(
            400,
            "SETUP_INSTRUCTIONS_NOT_ALLOWED",
            "Caller-supplied setup instructions are never signed by the operator. The gateway opens the ledger pages a settlement needs itself, and creates allow-listed token accounts via ensureAtas.",
          );
        }
        const suiteId = body.suiteId === undefined ? SUITE_1IN_UNION : body.suiteId;
        if (suiteId !== SUITE_1IN_UNION && suiteId !== SUITE_2IN_UNION) {
          return json(
            { error: "INVALID_REQUEST", message: "Unsupported suiteId. Expected 1 (SUITE_1IN_UNION) or 3 (SUITE_2IN_UNION)." },
            400,
          );
        }
        if (body.quoteId !== undefined && (typeof body.quoteId !== "string" || body.quoteId.length > MAX_QUOTE_ID_CHARS)) {
          return json({ error: "INVALID_REQUEST", message: `quoteId must be a string of at most ${MAX_QUOTE_ID_CHARS} characters.` }, 400);
        }
        const quoteId = body.quoteId as string | undefined;
        const computeUnitLimit =
          body.computeUnitLimit === undefined || body.computeUnitLimit === null
            ? undefined
            : optionalIntInRange(body.computeUnitLimit, "computeUnitLimit", 1, MAX_COMPUTE_UNIT_LIMIT, MAX_COMPUTE_UNIT_LIMIT);
        const settlementAccounts = parseAccountMetas(body.settlementAccounts, "settlementAccounts", maxAccounts);
        const startAccounts =
          kind === "resumable_spend" ? parseAccountMetas(body.startAccounts, "startAccounts", maxAccounts) : undefined;
        const ensureAtas = parseEnsureAtas(body.ensureAtas, 4);
        const opId = validOpId(body.operationId);

        const settlementIxBytes = decodeBase64Strict(body.settlementIxBase64, "settlementIxBase64", maxTxSize);
        const startIxBytes =
          kind === "resumable_spend" ? decodeBase64Strict(body.startIxBase64, "startIxBase64", maxTxSize) : undefined;
        const maxProofForSuite = suiteId === SUITE_2IN_UNION ? 20_480 : 16_384;
        const proofBytes =
          kind === "heavy_settle" ? new Uint8Array(0) : decodeBase64Strict(body.proofBase64, "proofBase64", maxProofForSuite);
        if (settlementIxBytes.length === 0 || (startIxBytes !== undefined && startIxBytes.length === 0)) {
          return json({ error: "INVALID_REQUEST", message: "settlementIxBase64 (and startIxBase64 for resumable_spend) must not be empty." }, 400);
        }
        if (kind !== "heavy_settle" && proofBytes.length === 0) {
          return json({ error: "INVALID_REQUEST", message: "proofBase64 must decode to a non-empty proof." }, 400);
        }

        const requestHash = requestFingerprint(body);
        const early = await beginOperation(opId, requestHash);
        if (early) return early;

        try {
          const programId = deps.policy.config.programId;
          const epoch = deps.policy.config.epoch;
          let snap = await requireFreshLedger("relay");

          if (kind === "heavy_settle") {
            // `[0x0E, 1]` refunds an expired ticket; `[0x0E, 0, hasMemoPage2, ...router data]` executes the swap.
            const settleMode = settlementIxBytes[1];
            const wellFormed =
              settlementIxBytes[0] === IX_TAG.SettleDefiEscrow &&
              ((settleMode === 1 && settlementIxBytes.length === 2) ||
                (settleMode === 0 && settlementIxBytes.length >= 3 && settlementIxBytes[2] <= 1));
            if (!wellFormed || settlementAccounts.length < 18) {
              throw new GatewayHttpError(
                400,
                "INVALID_SETTLEMENT_IX",
                "heavy_settle requires a 0x0E SettleDefiEscrow instruction of the exact length its mode takes, with its 18 fixed accounts.",
              );
            }
            if (settleMode === 0 && snap.paused !== 0) {
              throw new GatewayHttpError(
                503,
                "POOL_PAUSED",
                "Pool is currently paused; swap settlements are suspended, though expired tickets can still be refunded (mode=1).",
              );
            }
            verifyFixedAccounts(
              "0x0E SettleDefiEscrow",
              {
                fixed: [
                  { index: 1, role: "MaspPool", pubkey: maspPoolPda(programId, epoch).address, writable: true },
                  { index: 2, role: "RootHistory", pubkey: rootHistPda(programId, epoch).address, writable: true },
                  { index: 3, role: "PoolConfig", pubkey: poolConfigPda(programId, epoch).address, writable: true },
                ],
                caller: [],
                pagesStart: settlementAccounts.length,
                pagesEnd: settlementAccounts.length,
                leafPagesMax: 0,
                memoPages: 0,
                ctPages: 0,
                nfPagesMin: 0,
                nfPagesMax: 0,
              },
              settlementAccounts,
            );
            await viaRpc("inspect the escrow mints", async () => {
              await deps.policy.assertRelayableMint(settlementAccounts[7].pubkey, settlementAccounts[8].pubkey);
              await deps.policy.assertRelayableMint(settlementAccounts[14].pubkey, settlementAccounts[15].pubkey);
            });
            assertAccountLocks("0x0E SettleDefiEscrow", settlementAccounts, deps.policy.config.feePayer, programId, maxAccountLocks);
            const subjects: RelaySubject[] = [{ kind: "ticket", id: settlementAccounts[4].pubkey }];
            await requireNoCooldown(subjects);
            const ticket = await viaRpc("inspect the swap ticket", () => readTicket(settlementAccounts[4].pubkey));
            if (!ticket) {
              throw new GatewayHttpError(409, "TICKET_NOT_OPEN", "This swap ticket is not open: it was settled or refunded already, or never opened.");
            }
            const slot = await viaRpc("read the current slot", currentSlot);
            assertTicketAccepts({ ticket, epoch, ix: settlementIxBytes, accounts: settlementAccounts, slot });
            // The swap's output, and a refund of what the router left over, each append a note; the
            // instruction names a second leaf page exactly when both can be needed at a page's end.
            const secondLeafPage = ledgerPageRef(programId, epoch, "leaf", (snap.nextSeq >>> 8) + 1).address;
            const opens = ledgerOpensFor(
              programId,
              epoch,
              {
                nullifiers: 0,
                notes: settleMode === 0 && settlementAccounts[18]?.pubkey === secondLeafPage ? 2 : 1,
                compactMemos: settleMode === 0 && settlementIxBytes[2] === 1 ? 2 : 1,
                mails: 0,
                newShards: [],
              },
              snap,
            );
            const terms = await deps.policy.checkTicketSettlement(opens);
            const lease = deps.pool.acquire();
            if (!lease) {
              return json({ error: "SLOTS_BUSY", message: "All concurrent relay slots are busy; retry in a few seconds." }, 503);
            }
            try {
              return await runRelay({
                opId,
                requestHash,
                kind,
                subjects,
                terms,
                run: ({ onBroadcast }) =>
                  deps.executor.relayVault({
                    onBroadcast,
                    kind,
                    suiteId: SUITE_1IN_UNION,
                    bufNonce: lease.bufNonce,
                    bufferAddress: lease.bufferAddress,
                    bufferBump: lease.bufferBump,
                    sessionId: lease.sessionId,
                    proofBytes,
                    settlementIxBytes,
                    settlementAccounts,
                    computeUnitLimit,
                    openPages: opens.pages,
                  }),
              });
            } finally {
              deps.pool.release(lease.slotId, lease.sessionId);
            }
          }

          const plan: ParsedSettlementPlan = parseSettlementPlan({
            kind,
            settlementIxBytes,
            settlementAccounts,
            startIxBytes,
            startAccounts,
            feeOwner: deps.policy.config.feeOwner,
            programId,
            epoch,
          });
          if (plan.suiteId !== suiteId) {
            throw new GatewayHttpError(400, "INVALID_SUITE", `suiteId=${String(suiteId)} does not match the settlement instruction's suite ${plan.suiteId}.`);
          }
          if (plan.offsets.proofInlineLen !== 0) {
            throw new GatewayHttpError(
              400,
              "INVALID_SETTLEMENT_IX",
              "Send the whole proof in proofBase64; the settlement instruction must carry no inline proof bytes (the gateway splices them).",
            );
          }
          if (plan.boundRelayer !== undefined && plan.boundRelayer !== deps.policy.config.feePayer) {
            throw new GatewayHttpError(
              400,
              "RELAYER_MISMATCH",
              `Settlement instruction binds relayer ${plan.boundRelayer}, which does not match this gateway's fee payer (${deps.policy.config.feePayer}).`,
            );
          }
          // If the settlement targets a newly pinned checkpoint not yet in the cached snapshot, refresh ONCE
          // BEFORE pause/capacity checks, account verification, ledger-page planning, and fee quoting so all
          // downstream checks and `openPages` reflect the exact refreshed chain state.
          if (
            plan.proofVerify?.useCheckpoint &&
            !deps.sync.getForestSnapshotAt(plan.proofVerify.targetSeq, { useCheckpoint: true }) &&
            typeof deps.sync.sync === "function"
          ) {
            snap = await viaRpc("refresh checkpoint ring state", () => deps.sync.sync({ priority: "relay" }));
          }
          // Mirror on-chain governance pause gates BEFORE uploading proof chunks:
          // - PAUSE_HARD (2) blocks all Vault spends & swaps.
          // - PAUSE_SOFT (1) blocks swaps and non-exit spends, keeping whole-note exits open.
          const allowedUnderSoftPause =
            (plan.discriminant === IX_TAG.SpendMasp || plan.discriminant === IX_TAG.FinishResumableSpend) &&
            plan.nOut === 0 &&
            plan.pubAmount + plan.feeAmount > 0n;
          if (snap.paused === 2 || (snap.paused === 1 && !allowedUnderSoftPause)) {
            throw new GatewayHttpError(
              503,
              "POOL_PAUSED",
              snap.paused === 2
                ? "Pool is in hard pause; Vault relays are suspended until unpaused."
                : "Pool is in soft pause; only whole-note public exits remain open until unpaused.",
            );
          }
          if (
            plan.operation === "heavy_swap" &&
            snap.nextSeq >= MAX_EPOCH_NOTES - DEFI_EPOCH_CAPACITY_HEADROOM
          ) {
            throw new GatewayHttpError(
              503,
              "EPOCH_NEAR_CAPACITY",
              "This epoch is within 256 notes of capacity; refusing new 0x0D DeFi escrow opens so no ticket can become unsettleable.",
            );
          }

          // Every program-determined account is compared with the address the gateway derives itself,
          // before a single proof chunk is paid for.
          const cursor = { nextSeq: snap.nextSeq, memoPageSeq: snap.memoPageSeq, ctPageSeq: snap.ctPageSeq };
          verifySettlementAccounts({
            label: `${kind} settlement`,
            layout: plan.layout,
            accounts: settlementAccounts,
            programId,
            epoch,
            cursor,
          });
          if (plan.startLayout && startAccounts) {
            verifyFixedAccounts("0x13 StartResumableSpend", plan.startLayout, startAccounts);
          }

          const nullifiers = plan.nf2 ? [plan.nf1, plan.nf2] : [plan.nf1];
          const nullifierKeys = nullifiers.map((nf) => bytesToHex(nf));
          if (nullifiers.some((nf) => deps.sync.isNullifierSpent(nf))) {
            throw new GatewayHttpError(
              409,
              "NULLIFIER_ALREADY_SPENT",
              "One or more input nullifiers are already spent on-chain; refusing to upload or stage proof.",
            );
          }
          const subjects: RelaySubject[] = nullifierKeys.map((id) => ({ kind: "note", id }));
          await requireNoCooldown(subjects);

          if (plan.validUntilSlot !== undefined || plan.ticketExpirySlot !== undefined) {
            const curSlot = await viaRpc("read the current slot", currentSlot);
            if (plan.validUntilSlot !== undefined) {
              if (curSlot > plan.validUntilSlot) {
                throw new GatewayHttpError(
                  422,
                  "PROOF_EXPIRED",
                  `Proof validUntilSlot (${plan.validUntilSlot}) is already behind current Solana slot (${curSlot}); regenerate with a fresh deadline.`,
                );
              }
              if (plan.validUntilSlot < curSlot + VALID_UNTIL_SAFETY_MARGIN_SLOTS) {
                throw new GatewayHttpError(
                  422,
                  "PROOF_EXPIRES_TOO_SOON",
                  `Proof validUntilSlot (${plan.validUntilSlot}) is less than ${VALID_UNTIL_SAFETY_MARGIN_SLOTS} slots ahead of current slot ${curSlot}; a multi-transaction relay cannot finish in time. Regenerate with a later deadline.`,
                  { currentSlot: curSlot.toString(), minValidUntilSlot: (curSlot + VALID_UNTIL_SAFETY_MARGIN_SLOTS).toString() },
                );
              }
            }
            if (plan.ticketExpirySlot !== undefined) {
              if (curSlot >= plan.ticketExpirySlot) {
                throw new GatewayHttpError(
                  422,
                  "TICKET_EXPIRED",
                  `0x0D OpenDefiEscrow expirySlot (${plan.ticketExpirySlot}) is already at or behind current Solana slot (${curSlot}).`,
                  { currentSlot: curSlot.toString(), expirySlot: plan.ticketExpirySlot.toString() },
                );
              }
              if (plan.ticketExpirySlot > curSlot + MAX_TICKET_EXPIRY_SLOTS) {
                throw new GatewayHttpError(
                  422,
                  "TICKET_EXPIRY_OUT_OF_RANGE",
                  `0x0D OpenDefiEscrow expirySlot (${plan.ticketExpirySlot}) exceeds the on-chain maximum of ${MAX_TICKET_EXPIRY_SLOTS} slots ahead of current slot ${curSlot}.`,
                  { currentSlot: curSlot.toString(), maxExpirySlot: (curSlot + MAX_TICKET_EXPIRY_SLOTS).toString() },
                );
              }
            }
          }

          // Token accounts the settlement may need created: the escrow accounts the program derives,
          // and any account of the instruction that is the associated token account of an owner the
          // caller names in `ensureAtas`. The gateway's own fee account is handled by the fee quote.
          const creatable = new Map<string, EnsureAtaSpec>();
          for (const a of plan.autoAtas) {
            if (a.role !== "fee_ata" && isTokenProgram(a.tokenProgram)) creatable.set(a.ata, { owner: a.owner, mint: a.mint, tokenProgram: a.tokenProgram });
          }
          for (const spec of ensureAtas) {
            if (!isTokenProgram(spec.tokenProgram)) continue;
            const ata = deriveAssociatedTokenAddress(spec.owner, spec.mint, spec.tokenProgram!);
            if (ata !== plan.feeDest && plan.allowedRecipientOrTokenAccounts.has(ata)) creatable.set(ata, spec);
          }

          const mintInfos = new Map<string, OnChainMintInfo | undefined>();
          await viaRpc("inspect the relay's mints", async () => {
            const inspected = new Set<string>();
            for (const m of plan.visibleMints) {
              const key = `${m.mint}|${m.tokenProgram}`;
              if (inspected.has(key)) continue;
              inspected.add(key);
              mintInfos.set(key, await deps.policy.assertRelayableMint(m.mint, m.tokenProgram));
            }
            for (const spec of creatable.values()) {
              const tp = spec.tokenProgram ?? SPL_TOKEN_PROGRAM_ID;
              const key = `${spec.mint}|${tp}`;
              if (inspected.has(key)) continue;
              inspected.add(key);
              mintInfos.set(key, await deps.policy.assertRelayableMint(spec.mint, tp));
            }
          });
          if (plan.ticketSwapInAmount !== undefined && plan.visibleMints.length > 0) {
            const src = plan.visibleMints[0];
            const srcInfo = mintInfos.get(`${src.mint}|${src.tokenProgram}`);
            if (srcInfo?.hasTransferFee) {
              // Evaluate reachable 2-hop open + timeout-refund fee paths:
              // 1. Open under active schedule, refund under active schedule.
              // 2. If a future fee change is scheduled, open under active schedule and refund under scheduled schedule.
              // 3. Only evaluate opening under the scheduled schedule when the current epoch is unknown or the
              //    scheduled epoch is at most one epoch away (could activate on an epoch boundary during submission).
              const activeHop1 =
                plan.ticketSwapInAmount -
                computeToken2022TransferFee(plan.ticketSwapInAmount, srcInfo.transferFeeBps, srcInfo.transferFeeMax);
              const activeHop2 =
                activeHop1 > 0n
                  ? activeHop1 - computeToken2022TransferFee(activeHop1, srcInfo.transferFeeBps, srcInfo.transferFeeMax)
                  : 0n;
              if (activeHop1 <= 0n || activeHop2 <= 0n) {
                throw new GatewayHttpError(
                  422,
                  "DUST_SWAP_AMOUNT",
                  `0x0D OpenDefiEscrow swapInAmount (${plan.ticketSwapInAmount}) is too small to remain positive after Token-2022 transfer fees (${srcInfo.transferFeeBps} bps) on open and timeout refund.`,
                );
              }
              if (srcInfo.scheduledTransferFeeBps !== undefined) {
                const schedBps = srcInfo.scheduledTransferFeeBps;
                const schedMax = srcInfo.scheduledTransferFeeMax;
                const crossHop2 = activeHop1 - computeToken2022TransferFee(activeHop1, schedBps, schedMax);
                const futureOpenReachable =
                  Boolean(srcInfo.transferFeeEpochUnknown) ||
                  srcInfo.transferFeeCurrentEpoch === undefined ||
                  srcInfo.transferFeeNewerEpoch === undefined ||
                  srcInfo.transferFeeNewerEpoch <= srcInfo.transferFeeCurrentEpoch ||
                  (srcInfo.transferFeeNewerEpoch === srcInfo.transferFeeCurrentEpoch + 1n &&
                    (srcInfo.transferFeeSlotsRemainingInEpoch === undefined ||
                      srcInfo.transferFeeSlotsRemainingInEpoch <= 1_000n));
                let futureOpenInsolvent = false;
                if (futureOpenReachable) {
                  const schedHop1 =
                    plan.ticketSwapInAmount - computeToken2022TransferFee(plan.ticketSwapInAmount, schedBps, schedMax);
                  const schedHop2 =
                    schedHop1 > 0n ? schedHop1 - computeToken2022TransferFee(schedHop1, schedBps, schedMax) : 0n;
                  futureOpenInsolvent = schedHop1 <= 0n || schedHop2 <= 0n;
                }
                if (crossHop2 <= 0n || futureOpenInsolvent) {
                  throw new GatewayHttpError(
                    422,
                    "DUST_SWAP_AMOUNT",
                    `0x0D OpenDefiEscrow swapInAmount (${plan.ticketSwapInAmount}) is too small to remain positive after Token-2022 transfer fees (${schedBps} bps scheduled) on open and timeout refund.`,
                  );
                }
              }
            }
            if (plan.ticketSrcVault) {
              const vaultInfo = await viaRpc("inspect the source AssetVault", () =>
                readAccount(plan.ticketSrcVault!, ASSET_VAULT_SIZE),
              );
              if (!vaultInfo || vaultInfo.owner !== programId || vaultInfo.data.length !== ASSET_VAULT_SIZE) {
                throw new GatewayHttpError(
                  422,
                  "INVALID_SOURCE_VAULT",
                  "0x0D OpenDefiEscrow source AssetVault is missing or not a valid Audren AssetVault.",
                  { srcVault: plan.ticketSrcVault },
                );
              }
              let parsedVault: ReturnType<typeof parseAssetVault>;
              try {
                parsedVault = parseAssetVault(vaultInfo.data);
              } catch {
                throw new GatewayHttpError(
                  422,
                  "INVALID_SOURCE_VAULT",
                  "0x0D OpenDefiEscrow source AssetVault account data is malformed.",
                  { srcVault: plan.ticketSrcVault },
                );
              }
              if (parsedVault.epoch !== epoch) {
                throw new GatewayHttpError(
                  422,
                  "INVALID_SOURCE_VAULT",
                  `0x0D OpenDefiEscrow source AssetVault epoch (${parsedVault.epoch}) does not match gateway epoch (${epoch}).`,
                  { srcVault: plan.ticketSrcVault },
                );
              }
              if (plan.ticketSwapInAmount < parsedVault.minDeposit) {
                throw new GatewayHttpError(
                  422,
                  "SWAP_BELOW_VAULT_MINIMUM",
                  `0x0D OpenDefiEscrow swapInAmount (${plan.ticketSwapInAmount}) is below the source AssetVault minimum (${parsedVault.minDeposit}).`,
                  { swapInAmount: plan.ticketSwapInAmount.toString(), minDeposit: parsedVault.minDeposit.toString() },
                );
              }
            }
          }
          // Everything the settlement cannot succeed without is looked up once, here, and the answer
          // is the one the fee is priced from and the one the executor acts on.
          const probe = deps.executor.findMissingAccounts?.bind(deps.executor);
          const recipient = plan.pubAmount > 0n ? plan.recipient : undefined;
          const mustExist: string[] = [];
          if (recipient && recipient.isTokenAccount && !creatable.has(recipient.address)) mustExist.push(recipient.address);
          // A SOL payout below the rent of an empty account only reaches a wallet that exists.
          let newWalletMinimum: bigint | undefined;
          if (recipient && !recipient.isTokenAccount) {
            newWalletMinimum = await viaRpc("read the rent of an empty account", () => deps.policy.newWalletMinimumLamports());
            if (newWalletMinimum !== undefined && plan.pubAmount < newWalletMinimum) mustExist.push(recipient.address);
          }
          const toProbe = [...creatable.keys(), ...mustExist];
          // An executor that cannot look accounts up gets none of these checks: every creatable
          // account is then priced and created (idempotently) as if it were missing.
          const missing = new Set(
            !probe ? creatable.keys() : toProbe.length > 0 ? await viaRpc("inspect the settlement's accounts", () => probe(toProbe, "relay")) : [],
          );
          if (recipient && mustExist.includes(recipient.address) && missing.has(recipient.address)) {
            throw new GatewayHttpError(
              422,
              "RECIPIENT_ACCOUNT_MISSING",
              recipient.isTokenAccount
                ? "The recipient token account does not exist and is not the associated token account of an owner named in ensureAtas, so the settlement cannot pay it. Create it first, or name its owner in ensureAtas."
                : `The recipient account does not exist and the amount is below Solana's rent-exempt minimum (${newWalletMinimum} lamports), so the settlement cannot pay it. Send at least that much or pay an existing account.`,
              { recipient: recipient.address },
            );
          }
          const createAtas = [...creatable.entries()].filter(([ata]) => missing.has(ata)).map(([, spec]) => spec);
          const missingAtaCount = createAtas.length;
          if (missingAtaCount > 0 && !deps.policy.config.autoCreateAtas) {
            throw new GatewayHttpError(
              422,
              "ATA_REQUIRES_PRECREATION",
              "This settlement needs a token account that does not exist, and this gateway does not create token accounts (AUTO_CREATE_ATAS=false). Create it first or submit via Direct Self-Pay.",
            );
          }
          // An `ImtShard` no nullifier has been written to yet is created, and its rent paid, by the settlement.
          const shardsUsed = new Set(nullifiers.map((nf) => nf[0]));
          const imtShards = deps.sync.getImt().shards;
          const newShards = [...shardsUsed].filter((shard) => imtShards[shard].nextIdx() <= 1);
          // Ledger pages this settlement is the first to need are opened inside it.
          const ledgerOpens = ledgerOpensFor(
            programId,
            epoch,
            { nullifiers: nullifiers.length, notes: plan.nOut, compactMemos: plan.compactMemos, mails: plan.kemCount, newShards },
            snap,
          );
          const namedAccounts = new Set(settlementAccounts.map((a) => a.pubkey));
          for (const page of ledgerOpens.pages) {
            if (!namedAccounts.has(page.address)) {
              throw new GatewayHttpError(
                409,
                "STALE_LEDGER_ACCOUNTS",
                `The settlement can write up to ${plan.nOut} notes and ${plan.compactMemos} memos, so it needs ${page.kind === "leaf" ? "LeafPage" : page.kind === "memo" ? "CompactMemoPage" : "CiphertextPage"} #${page.pageId}, which it does not name. Refresh pool state (GET /v1/info) and rebuild the settlement instruction with that page.`,
              );
            }
          }

          const runProofVerify = async (): Promise<void> => {
            if (!verifyProof) {
              throw new GatewayHttpError(503, "PROOF_VERIFIER_UNAVAILABLE", "This gateway has no proof verifier wired and refuses Vault relays.");
            }
            const pv = plan.proofVerify;
            if (!pv) {
              throw new GatewayHttpError(
                400,
                "INVALID_SETTLEMENT_IX",
                "Settlement instruction is missing a verifiable proof context; refusing to upload.",
              );
            }
            const forestSnap = deps.sync.getForestSnapshotAt(pv.targetSeq, { useCheckpoint: pv.useCheckpoint });
            if (!forestSnap) {
              throw new GatewayHttpError(
                422,
                "INVALID_PROOF",
                `Target forest snapshot (targetSeq=${pv.targetSeq}) is not available on-chain; refresh pool state and re-prove.`,
              );
            }
            const verified = await verifyProof({
              suiteId: pv.suiteId,
              forestRoots: forestSnap.forestRoots,
              forestBasePos: forestSnap.forestBasePos,
              domainCtx: pv.domainCtx,
              nf1: pv.nf1,
              nf2: pv.nf2,
              cmChg: pv.cmChg,
              hasChg: pv.hasChg,
              cmBob: pv.cmBob,
              hasBob: pv.hasBob,
              pubTotal: pv.pubTotal,
              pubAsset: pv.pubAsset,
              proofBytes,
            });
            if (!verified) {
              throw new GatewayHttpError(
                422,
                "INVALID_PROOF",
                "SmallWood+GKR proof failed local verification against on-chain forest roots; refusing to upload or spend operator SOL.",
              );
            }
          };

          // The fee is checked first, so an underpaying request costs no verifier CPU; then the proof.
          // Nothing is locked, held or counted for a relay whose proof does not verify.
          const terms = await deps.policy.checkRelay({
            operation: plan.operation,
            suiteId: plan.suiteId,
            isResumable: kind === "resumable_spend",
            quoteId,
            quoteUse: `nf:${nullifierKeys.join("+")}`,
            feeMint: plan.feeMint,
            feeDest: plan.feeDest,
            feeTokenProgram: plan.feeTokenProgram,
            feeAmount: plan.feeAmount,
            nOut: plan.nOut,
            kemCount: plan.kemCount,
            missingAtaCount,
            assetMints: plan.visibleMints.map((m) => m.mint),
            proofBytes: proofBytes.length,
            ledgerOpens,
          });
          await runProofVerify();
          // The fee was priced to include the gateway's own fee token account when that was missing.
          const feeAccount = terms.createsFeeAccount ? plan.autoAtas.find((a) => a.role === "fee_ata") : undefined;
          if (feeAccount) createAtas.push({ owner: feeAccount.owner, mint: feeAccount.mint, tokenProgram: feeAccount.tokenProgram });

          const lease = deps.pool.acquire();
          if (!lease) {
            return json(
              {
                error: "SLOTS_BUSY",
                message: "All concurrent proof relay slots are busy; retry in a few seconds or increase MAX_CONCURRENT_PROOFS.",
              },
              503,
            );
          }
          try {
            return await runRelay({
              opId,
              requestHash,
              kind,
              subjects,
              terms,
              run: ({ balance, opens, onBroadcast }) =>
                deps.executor.relayVault({
                  onBroadcast,
                  kind,
                  suiteId: plan.suiteId,
                  bufNonce: lease.bufNonce,
                  bufferAddress: lease.bufferAddress,
                  bufferBump: lease.bufferBump,
                  sessionId: lease.sessionId,
                  proofBytes,
                  settlementIxBytes,
                  settlementAccounts,
                  startIxBytes,
                  startAccounts,
                  computeUnitLimit,
                  createAtas,
                  openPages: ledgerOpens.pages,
                  onRentLocked: (account) =>
                    keepBooks(async () => balance?.locked(account === "proof_buf" ? terms.proofBufRent : terms.proofStateRent)),
                  // Other spends can fill the active `NullifierPage` while this proof is uploaded.
                  onSettlementBuilt: async (nfCount) => {
                    const page = nullifierPageOpened(programId, epoch, nfCount, nullifiers.length);
                    if (page && !ledgerOpens.accounts.some((a) => a.address === page.address)) await opens(page);
                  },
                }),
            });
          } finally {
            deps.pool.release(lease.slotId, lease.sessionId);
          }
        } finally {
          await endOperation(opId, requestHash);
        }
      }

      if (req.method === "POST" && path === "/v1/relay/card") {
        const body = await parseJsonBody<Record<string, unknown>>(req);
        const hasIx = body.instructionBase64 !== undefined && body.instructionBase64 !== null && body.instructionBase64 !== "";
        const hasSer = body.serializedTxBase64 !== undefined && body.serializedTxBase64 !== null && body.serializedTxBase64 !== "";
        if (hasIx === hasSer) {
          return json(
            {
              error: "INVALID_REQUEST",
              message: "Provide exactly one of instructionBase64 (with accounts, for an operator-signed gateway) or serializedTxBase64 (a signed transaction, for a passthrough gateway).",
            },
            400,
          );
        }
        const opId = validOpId(body.operationId);
        const computeUnitLimit =
          body.computeUnitLimit === undefined || body.computeUnitLimit === null
            ? undefined
            : optionalIntInRange(body.computeUnitLimit, "computeUnitLimit", 1, MAX_COMPUTE_UNIT_LIMIT, MAX_COMPUTE_UNIT_LIMIT);
        if (body.quoteId !== undefined && (typeof body.quoteId !== "string" || body.quoteId.length > MAX_QUOTE_ID_CHARS)) {
          return json({ error: "INVALID_REQUEST", message: `quoteId must be a string of at most ${MAX_QUOTE_ID_CHARS} characters.` }, 400);
        }
        const quoteId = body.quoteId as string | undefined;

        // Passthrough gateway: forward a client-signed transaction that invokes only the Audren program.
        if (hasSer) {
          if (deps.executor.isOperatorSigned) {
            throw new GatewayHttpError(
              400,
              "INVALID_REQUEST",
              "This operator-signed gateway relays card instructions (instructionBase64 with accounts); it does not forward pre-signed transactions.",
            );
          }
          if (body.accounts !== undefined) {
            return json({ error: "INVALID_REQUEST", message: "serializedTxBase64 is a complete transaction and takes no accounts." }, 400);
          }
          const txBytes = decodeBase64Strict(body.serializedTxBase64, "serializedTxBase64", maxTxSize);
          assertAudrenOnlyTransaction(txBytes, deps.policy.config.programId);
          const requestHash = requestFingerprint(body);
          const early = await beginOperation(opId, requestHash);
          if (early) return early;
          try {
            if (!deps.pool.acquireCard()) {
              return json({ error: "SLOTS_BUSY", message: "All concurrent relay slots are busy; retry in a few seconds." }, 503);
            }
            try {
              return await runRelay({
                opId,
                requestHash,
                kind: "card",
                subjects: [],
                terms: null,
                run: ({ onBroadcast }) => deps.executor.relayCard({ serializedTxBytes: txBytes, onBroadcast }),
              });
            } finally {
              deps.pool.releaseCard();
            }
          } finally {
            await endOperation(opId, requestHash);
          }
        }

        if (!deps.executor.isOperatorSigned) {
          throw new GatewayHttpError(
            503,
            "RELAY_UNAVAILABLE",
            "This gateway holds no operator key; send a complete signed transaction as serializedTxBase64, or use an operator-signed gateway.",
          );
        }
        const accounts = parseAccountMetas(body.accounts, "accounts", maxAccounts);
        const ensureAtaHints = parseEnsureAtas(body.ensureAtas, 2);
        const cardBytes = decodeBase64Strict(body.instructionBase64, "instructionBase64", maxTxSize);
        if (cardBytes.length === 0 || !VALID_CARD_OPCODES.has(cardBytes[0])) {
          throw new GatewayHttpError(
            400,
            "INVALID_CARD_INSTRUCTION",
            "Card relay only signs Audren Spending Card instructions (0x0F CardPay, 0x11 CardReclaim, 0x12 CardSwap).",
          );
        }
        // The program accepts each card instruction at one exact length; anything else would be paid
        // for by the operator and then fail.
        const cardOpcode = cardBytes[0];
        const cardLengthOk =
          cardOpcode === IX_TAG.CardPay
            ? cardBytes.length === CARD_PAY_IX_LEN
            : cardOpcode === IX_TAG.CardReclaim
              ? (cardBytes[1] === 0 && cardBytes.length === 2 + CARD_RECLAIM_SIG_LEN) || (cardBytes[1] === 1 && cardBytes.length === 2)
              : cardBytes.length >= CARD_SWAP_HEADER_LEN &&
                cardBytes.length ===
                  CARD_SWAP_HEADER_LEN +
                    (cardBytes[28] | (cardBytes[29] << 8)) +
                    ((cardBytes[1] & CARD_FLAGS.RE_SHIELD) !== 0 ? CARD_RESHIELD_TAIL_LEN : 0);
        if (!cardLengthOk) {
          throw new GatewayHttpError(
            400,
            "INVALID_CARD_INSTRUCTION",
            `The card instruction is not the exact length the program accepts (0x0F: ${CARD_PAY_IX_LEN} B; 0x11: 2 B, or ${2 + CARD_RECLAIM_SIG_LEN} B with a cold signature; 0x12: ${CARD_SWAP_HEADER_LEN} B plus its router data, plus ${CARD_RESHIELD_TAIL_LEN} B when CARD_FLAG_RE_SHIELD is set).`,
          );
        }
        for (let i = 1; i < accounts.length; i++) {
          if (accounts[i].isSigner) {
            throw new GatewayHttpError(400, "INVALID_CARD_ACCOUNTS", "The operator fee payer is the only signer of a relayed card instruction.");
          }
        }
        if (accounts.length < 3) {
          throw new GatewayHttpError(400, "INVALID_CARD_ACCOUNTS", "A card instruction needs the payer, the CardAccount and at least one more account.");
        }

        const requestHash = requestFingerprint(body);
        const early = await beginOperation(opId, requestHash);
        if (early) return early;

        const subjects: RelaySubject[] = [{ kind: "card", id: accounts[1].pubkey }];
        try {
          await requireNoCooldown(subjects);
          // The on-chain CardAccount (accounts[1]) is the source of truth for the card's asset: its kind
          // (byte 72), mint (80..112) and token program (112..144) drive the allow-list, the exact
          // 0x0F account layout, and which single token account the operator may fund.
          const cardInfo = await viaRpc("inspect the CardAccount", () => readAccount(accounts[1].pubkey, CARD_ACCOUNT_SIZE));
          if (
            !cardInfo ||
            cardInfo.owner !== deps.policy.config.programId ||
            cardInfo.data.length !== CARD_ACCOUNT_SIZE ||
            new TextDecoder().decode(cardInfo.data.subarray(0, 8)) !== CARD_MAGIC
          ) {
            throw new GatewayHttpError(
              400,
              "INVALID_CARD_ACCOUNT",
              "CardAccount at index 1 is missing, closed, or not a valid active 288-byte Audren CardAccount.",
            );
          }
          const cardAssetKind = cardInfo.data[72];
          if (cardAssetKind !== 0 && cardAssetKind !== 1 && cardAssetKind !== 2) {
            throw new GatewayHttpError(400, "INVALID_CARD_ACCOUNT", `Unsupported CardAccount asset_kind ${cardAssetKind}.`);
          }
          const isNativeCard = cardAssetKind === 0;
          const cardMint = isNativeCard ? SYSTEM_PROGRAM_ID : base58Encode(cardInfo.data.subarray(80, 112));
          const cardTokenProgram = isNativeCard ? SYSTEM_PROGRAM_ID : base58Encode(cardInfo.data.subarray(112, 144));
          if (!isNativeCard && !isTokenProgram(cardTokenProgram)) {
            throw new GatewayHttpError(400, "INVALID_CARD_ACCOUNT", "CardAccount names a token program other than SPL Token or Token-2022.");
          }
          await viaRpc("inspect the card mint", () =>
            deps.policy.assertRelayableMint(cardMint, isNativeCard ? undefined : cardTokenProgram),
          );

          let cardFeeFromIx = 0n;
          let cardFeeMint: string | undefined;
          let cardFeeDest: string | undefined;
          let recipientAtaSpec: EnsureAtaSpec | null = null;
          let opFeeAtaSpec: EnsureAtaSpec | null = null;
          const isCardPay = cardBytes[0] === IX_TAG.CardPay;
          if (isCardPay) {
            cardFeeFromIx = new DataView(cardBytes.buffer, cardBytes.byteOffset, cardBytes.byteLength).getBigUint64(12, true);
            const expectedLen = isNativeCard ? (cardFeeFromIx > 0n ? 4 : 3) : (cardFeeFromIx > 0n ? 7 : 6);
            if (accounts.length !== expectedLen) {
              throw new GatewayHttpError(
                400,
                "INVALID_CARD_ACCOUNTS",
                `0x0F CardPay (${isNativeCard ? "Native SOL" : "SPL/Token-2022"}) requires exactly ${expectedLen} accounts; received ${accounts.length}.`,
              );
            }
            if (isNativeCard) {
              if (cardFeeFromIx > 0n) {
                cardFeeMint = SYSTEM_PROGRAM_ID;
                cardFeeDest = accounts[3].pubkey;
              }
            } else {
              if (accounts[3].pubkey !== cardMint || accounts[4].pubkey !== cardTokenProgram) {
                throw new GatewayHttpError(
                  400,
                  "INVALID_CARD_ACCOUNTS",
                  "0x0F CardPay accounts #3 and #4 must be the card's own mint and token program.",
                );
              }
              const recipientAccount = accounts[5].pubkey;
              if (cardFeeFromIx > 0n) {
                cardFeeMint = cardMint;
                cardFeeDest = accounts[6].pubkey;
                const opOwner = deps.policy.config.feeOwner;
                if (
                  deps.policy.config.autoCreateAtas &&
                  deriveAssociatedTokenAddress(opOwner, cardMint, cardTokenProgram) === cardFeeDest
                ) {
                  opFeeAtaSpec = { owner: opOwner, mint: cardMint, tokenProgram: cardTokenProgram };
                }
              }
              // Token accounts a card relay may create, both for the card's own mint and nothing else:
              // the recipient's associated token account in the recipient slot of this instruction,
              // and, in a relay whose fee pays for that account, the operator's own fee token account
              // for the mint when it does not exist yet.
              for (const spec of ensureAtaHints) {
                if (spec.mint !== cardMint || spec.tokenProgram !== cardTokenProgram) continue;
                const ata = deriveAssociatedTokenAddress(spec.owner, spec.mint, spec.tokenProgram);
                if (ata === recipientAccount && ata !== cardFeeDest) {
                  recipientAtaSpec = spec;
                  break;
                }
              }
            }
          }

          if (cardOpcode === IX_TAG.CardReclaim) {
            const expectedLen = isNativeCard ? 3 : 6;
            if (accounts.length < expectedLen) {
              throw new GatewayHttpError(
                400,
                "INVALID_CARD_ACCOUNTS",
                `0x11 CardReclaim (${isNativeCard ? "Native SOL" : "SPL/Token-2022"}) requires at least ${expectedLen} accounts; received ${accounts.length}.`,
              );
            }
            if (!isNativeCard && (accounts[3].pubkey !== cardMint || accounts[4].pubkey !== cardTokenProgram)) {
              throw new GatewayHttpError(
                400,
                "INVALID_CARD_ACCOUNTS",
                "0x11 CardReclaim accounts #3 and #4 must be the card's own mint and token program.",
              );
            }
          }

          if (cardOpcode === IX_TAG.CardSwap) {
            // 0x12 accounts: payer, card, card token account, destination token account, source mint,
            // source token program, destination mint, destination token program, router program, ...
            if (isNativeCard || accounts.length < 10) {
              throw new GatewayHttpError(400, "INVALID_CARD_ACCOUNTS", "0x12 CardSwap needs a token card, its 9 fixed accounts and at least one router account.");
            }
            if (accounts[4].pubkey !== cardMint || accounts[5].pubkey !== cardTokenProgram) {
              throw new GatewayHttpError(400, "INVALID_CARD_ACCOUNTS", "0x12 CardSwap accounts #4 and #5 must be the card's own mint and token program.");
            }
            if (!isTokenProgram(accounts[7].pubkey)) {
              throw new GatewayHttpError(400, "INVALID_CARD_ACCOUNTS", "0x12 CardSwap account #7 must be SPL Token or Token-2022.");
            }
            // The mint the card swaps into is relayed under the same mint policy as the one it holds.
            await viaRpc("inspect the destination mint", () => deps.policy.assertRelayableMint(accounts[6].pubkey, accounts[7].pubkey));
          }

          const card = parseCardState(cardInfo.data);
          if (card.tombstone) throw new GatewayHttpError(400, "INVALID_CARD_ACCOUNT", "This Card is closed.");
          await assertCardAccepts({
            card,
            ix: cardBytes,
            accounts,
            feePayer: deps.policy.config.feePayer,
            programId: deps.policy.config.programId,
            expectedEpoch: deps.policy.config.epoch,
            currentSlot: () => viaRpc("read the current slot", currentSlot),
          });

          // The recipient's account is looked up once, here; the gateway's own fee account is looked
          // up by the fee quote, and created exactly when the quote priced it.
          let recipientAtaMissing = recipientAtaSpec !== null;
          if (recipientAtaSpec && deps.executor.findMissingAccounts) {
            const probe = deps.executor.findMissingAccounts.bind(deps.executor);
            const recipientAta = accounts[5].pubkey;
            const missing = new Set(await viaRpc("inspect card token accounts", () => probe([recipientAta], "relay")));
            recipientAtaMissing = missing.has(recipientAta);
          }
          if (recipientAtaMissing && !deps.policy.config.autoCreateAtas) {
            throw new GatewayHttpError(
              422,
              "ATA_REQUIRES_PRECREATION",
              "The recipient's token account does not exist, and this gateway does not create token accounts (AUTO_CREATE_ATAS=false). Create it first, then tap again.",
            );
          }

          // On a cost-recovery gateway a missing recipient token account is only created when the tap
          // itself carries a fee that covers it; the operator's fee token account is created in that
          // same case, when missing, and never otherwise. A tap signed with a quoted fee stays a paid
          // one if somebody else creates the recipient's account first: it still pays the fee account.
          assertAccountLocks("The card instruction", accounts, deps.policy.config.feePayer, deps.policy.config.programId, maxAccountLocks);
          const paysFee = cardFeeFromIx > 0n && Boolean(cardFeeDest && cardFeeMint);
          const paysForAccount =
            deps.policy.config.pricingMode !== "subsidized" && (recipientAtaMissing || (paysFee && quoteId !== undefined && isCardPay));
          if (paysForAccount && !paysFee) {
            throw new GatewayHttpError(
              402,
              "CARD_ATA_SPONSORSHIP_DISABLED",
              "This cost-recovery gateway requires a quoted card_pay fee to cover missing ATA creation. Call POST /v1/quote with createRecipientAta=true and include its fee in 0x0F CardPay, or create the missing ATA directly.",
            );
          }
          // Any other tap is relayed at the operator's expense, out of the part of the daily budget kept
          // for that; one Card can only take so much of it.
          const terms = await deps.policy.checkRelay({
            operation: isCardPay ? "card_pay" : cardOpcode === IX_TAG.CardSwap ? "card_swap" : "card_reclaim",
            suiteId: SUITE_1IN_UNION,
            quoteId,
            quoteUse: `card:${accounts[1].pubkey}:${cardBytes[2] | (cardBytes[3] << 8)}`,
            feeMint: cardFeeMint,
            feeDest: cardFeeDest,
            feeTokenProgram: cardTokenProgram,
            feeAmount: cardFeeFromIx,
            kemCount: 0,
            nOut: 0,
            missingAtaCount: paysForAccount || recipientAtaMissing ? 1 : 0,
          });
          const createAtas: EnsureAtaSpec[] = [
            ...(recipientAtaSpec && recipientAtaMissing ? [recipientAtaSpec] : []),
            // The gateway's own fee account is created exactly when the fee was priced to include it.
            ...(opFeeAtaSpec && terms.createsFeeAccount ? [opFeeAtaSpec] : []),
          ];

          if (!deps.pool.acquireCard()) {
            return json({ error: "SLOTS_BUSY", message: "All concurrent relay slots are busy; retry in a few seconds." }, 503);
          }
          try {
            return await runRelay({
              opId,
              requestHash,
              kind: "card",
              subjects,
              terms,
              run: async ({ onBroadcast }) => {
                let sent = false;
                const relay = () =>
                  deps.executor.relayCard({
                    serializedTxBytes: cardBytes, accounts, computeUnitLimit, createAtas,
                    onBroadcast(signature, settles) {
                      sent = true;
                      onBroadcast(signature, settles);
                    },
                  });
                if (terms.part !== "card") return relay();
                // The Card's own lock is held here, so its taps are counted one at a time. A tap Solana
                // refused before it was sent cost nothing and does not count.
                const tapsKey = `taps|${accounts[1].pubkey}|${deps.policy.budgetDay()}`;
                if ((await state.get(tapsKey)) >= FREE_CARD_TAPS_PER_DAY) {
                  throw new GatewayHttpError(
                    429,
                    "CARD_DAILY_LIMIT",
                    `This gateway relays ${FREE_CARD_TAPS_PER_DAY} payments a day per Card for free. Send the payment from your own wallet or retry after UTC midnight.`,
                  );
                }
                const countTap = () => keepBooks(async () => state.add(tapsKey, 1, FREE_CARD_TAPS_PER_DAY, 48 * 3_600_000));
                try {
                  const res = await relay();
                  await countTap();
                  return res;
                } catch (err) {
                  if (sent) await countTap();
                  throw err;
                }
              },
            });
          } finally {
            deps.pool.releaseCard();
          }
        } finally {
          await endOperation(opId, requestHash);
        }
      }

      return json({ error: "NOT_FOUND", message: "Unknown route." }, 404);
    } catch (err) {
      const { status, body } = describeError(err, route);
      return json(startedOperation === undefined ? body : { ...body, details: { ...(body.details as object | undefined), operationId: startedOperation } }, status);
    }
  };
}
