/**
 * `ProofBuf` slot allocator, multi-asset fee quoter, and the rules that decide what the operator
 * pays for in `audren-gateway/v1`.
 */

import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  bytesToHex,
  DEFI_TICKET_SIZE,
  COMPACT_MEMO_CAP,
  COMPACT_MEMO_PAGE_SIZE,
  CT_PAGE_SIZE,
  LEAF_PAGE_CAP,
  LEAF_PAGE_SIZE,
  NF_PAGE_CAP,
  NF_PAGE_SIZE,
  PROOF_BUF_HDR,
  PROOF_STATE_SIZE,
  STEALTH_XWING_MAIL_LEN,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
} from "@audren-xyz/sdk";
import {
  computeToken2022TransferFee,
  grossUpForToken2022Fee,
  offlineFallbackMintInfo,
  verifiedUsdStablecoinsForCluster,
  type MintAndAccountInspector,
  type OnChainMintInfo,
  type PriceOracle,
} from "./mint-inspector.js";
import {
  deriveAssociatedTokenAddress,
  proofBufPda,
  randomPdaNonce,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  USDC_MINT_DEVNET,
  USDC_MINT_MAINNET,
  USDS_MINT_MAINNET,
  USDT_MINT_MAINNET,
  WSOL_MINT,
} from "./pda.js";
import { isPubkeyString, LruMap, MAX_PROOF_CHUNK_BYTES } from "./bounds.js";
import { claimKey, InMemoryCounterStore, type CounterStep, type GatewayCounterStore } from "./counter-store.js";
import { GatewayHttpError } from "./errors.js";
import type { LedgerAccount, LedgerOpens } from "./ledger-rent.js";
import { gatewayQuoteKey, openQuote, sealQuote, type OpenedQuote } from "./quote-token.js";

/** Largest token account the gateway ever funds (Token-2022 with TransferFeeAmount and TransferHookAccount). */
const MAX_SPONSORED_TOKEN_ACCOUNT_SPACE = 187;
const RATE_LIMIT_WINDOW_MS = 60_000;
/** A whole IPv6 /48 (65,536 /64 networks) may use this many times one client's per-minute units. */
const RATE_LIMIT_SITE_FACTOR = 8;
/** Units per minute shared by every client that arrives while the rate table is full. */
const RATE_LIMIT_OVERFLOW_FACTOR = 10;
/** How long a live price stays the reference that later prices of the same mint are compared with. */
const PRICE_REFERENCE_MS = 6 * 3_600_000;
/** The reference moves to a newer accepted price at most this often, so many small steps cannot walk it. */
const PRICE_REFERENCE_REFRESH_MS = 3_600_000;
const BUDGET_TTL_MS = 48 * 3_600_000;
/** Left in the operator's wallet after a relay has everything it needs: its fees and those of maintenance. */
const OPERATOR_BALANCE_FLOOR_LAMPORTS = 5_000_000n;
/**
 * Claims on the operator's balance are counted per period and read for the current and the previous
 * one: long enough for any relay, and a claim whose instance died stops counting within two periods.
 */
const BALANCE_CLAIM_PERIOD_MS = 900_000;
/** Added to the number of relays that need a ledger account once one of them has opened it: its rent is spent. */
const LEDGER_ACCOUNT_OPENED = 2 ** 49;
/** How often a change to the shared state is worked out again after another instance changed the same counters first. */
const STATE_CHANGE_ATTEMPTS = 5;
/**
 * Quotes promise free ledger accounts only while this much of the day's ledger budget is unused, in
 * quarters. The last quarter keeps the promises of quotes that were already given.
 */
const LEDGER_PROMISE_QUARTERS = 3n;
/** Free taps one Spending Card gets per UTC day; beyond them the Card's holder pays the network fee. */
export const FREE_CARD_TAPS_PER_DAY = 100;
/** Transactions held for beyond the ones a successful relay sends: account cleanup after a failure and one settlement retry. */
const DIRECT_RELAY_SPARE_TXS = 2;
const RESUMABLE_RELAY_SPARE_TXS = 3;

/**
 * Checks operator-supplied mint rates. A usable entry prices in exactly one way: by a positive finite number
 * (`usdPrice` or `tokensPerSol`), or by `flatFeeAtomic`, a positive u64 that is written as a string above
 * 2^53 - 1, where a JSON number has already lost digits. Anything else is dropped and reported by mint and
 * field name, never by value.
 */
export function validateMintRates(raw: unknown): { rates: Record<string, CustomMintRate>; problems: string[] } {
  const rates: Record<string, CustomMintRate> = {};
  const problems: string[] = [];
  if (raw === undefined || raw === null) return { rates, problems };
  if (typeof raw !== "object" || Array.isArray(raw)) return { rates, problems: ["Mint rates must be an object keyed by mint address."] };
  const positive = (v: unknown, max: number): v is number => typeof v === "number" && Number.isFinite(v) && v > 0 && v <= max;
  for (const [mint, entry] of Object.entries(raw as Record<string, unknown>)) {
    if (!isPubkeyString(mint)) {
      problems.push("A mint rate is keyed by something that is not a mint address.");
      continue;
    }
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      problems.push(`Mint rate for ${mint} must be an object.`);
      continue;
    }
    const e = entry as Record<string, unknown>;
    const out: CustomMintRate = {};
    let bad: string | null = null;
    for (const key of Object.keys(e)) {
      if (key !== "usdPrice" && key !== "tokensPerSol" && key !== "flatFeeAtomic") bad = key;
    }
    if (e.usdPrice !== undefined) {
      if (positive(e.usdPrice, 1e9)) out.usdPrice = e.usdPrice;
      else bad = "usdPrice";
    }
    if (e.tokensPerSol !== undefined) {
      if (positive(e.tokensPerSol, 1e15)) out.tokensPerSol = e.tokensPerSol;
      else bad = "tokensPerSol";
    }
    if (e.flatFeeAtomic !== undefined) {
      const flat = Number.isSafeInteger(e.flatFeeAtomic) ? String(e.flatFeeAtomic) : e.flatFeeAtomic;
      if (typeof flat === "string" && /^[1-9][0-9]{0,19}$/.test(flat) && BigInt(flat) <= 0xffff_ffff_ffff_ffffn) out.flatFeeAtomic = flat;
      else bad = "flatFeeAtomic";
    }
    if (bad !== null) {
      problems.push(`Mint rate for ${mint} has an invalid or unknown field: ${bad.slice(0, 32).replace(/[^A-Za-z0-9_]/g, "?")}.`);
      continue;
    }
    if (Object.keys(out).length !== 1) {
      problems.push(`Mint rate for ${mint} must set exactly one of usdPrice, tokensPerSol, flatFeeAtomic.`);
      continue;
    }
    rates[mint] = out;
  }
  return { rates, problems };
}

export interface ProofBufLease {
  slotId: number;
  bufNonce: bigint;
  bufferAddress: string;
  bufferBump: number;
  sessionId: number;
  expiresAtMs: number;
}

function randomSessionId(): number {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return (arr[0] | 1) >>> 0;
}

/**
 * Concurrency-bounded transient `ProofBuf` PDA nonce allocator (`["audren_pbuf", feePayer, nonce_u64]`).
 *
 * Because `0x09 WriteProofChunk` auto-creates the `ProofBuf` PDA on chunk 0 and `0x04`/`0x05`/`0x0D`
 * auto-closes it for a 100% rent refund in the same settlement transaction (with `0x0A CloseProofBuf`
 * cleanup on error), operators lock ZERO permanent buffer capital!
 */
export class ProofBufSlotAllocator {
  private readonly programId: string;
  private readonly feePayer: string;
  private readonly maxConcurrent: number;
  private readonly ttlMs: number;
  private readonly leases = new Map<number, ProofBufLease>();
  private readonly maxConcurrentCard: number;
  private cardInFlight = 0;

  constructor(opts: {
    programId: string;
    feePayer: string;
    maxConcurrent?: number;
    /** Concurrent single-transaction card relays (default `4 x maxConcurrent`, `1..128`). */
    maxConcurrentCard?: number;
    ttlMs?: number;
  }) {
    this.programId = opts.programId;
    this.feePayer = opts.feePayer;
    this.maxConcurrent = Math.max(1, Math.min(32, Math.floor(opts.maxConcurrent ?? 4)));
    this.maxConcurrentCard = Math.max(1, Math.min(128, Math.floor(opts.maxConcurrentCard ?? this.maxConcurrent * 4)));
    // A vault relay is at most 8 sequential transactions, each confirmed within 45 s, plus cleanup;
    // the lease outlives that so a slot is never handed out twice while a relay is still running.
    this.ttlMs = opts.ttlMs ?? 600_000;
  }

  /** Takes a card relay slot; `false` when `maxConcurrentCard` relays are already in flight. */
  acquireCard(): boolean {
    if (this.cardInFlight >= this.maxConcurrentCard) return false;
    this.cardInFlight += 1;
    return true;
  }

  releaseCard(): void {
    if (this.cardInFlight > 0) this.cardInFlight -= 1;
  }

  totalCount(): number {
    return this.maxConcurrent;
  }

  availableCount(nowMs = Date.now()): number {
    this.evictExpired(nowMs);
    return this.maxConcurrent - this.leases.size;
  }

  acquire(nowMs = Date.now()): ProofBufLease | null {
    this.evictExpired(nowMs);
    for (let slot = 0; slot < this.maxConcurrent; slot++) {
      if (!this.leases.has(slot)) {
        const bufNonce = randomPdaNonce();
        const pda = proofBufPda(this.programId, this.feePayer, bufNonce);
        const lease: ProofBufLease = {
          slotId: slot,
          bufNonce,
          bufferAddress: pda.address,
          bufferBump: pda.bump,
          sessionId: randomSessionId(),
          expiresAtMs: nowMs + this.ttlMs,
        };
        this.leases.set(slot, lease);
        return lease;
      }
    }
    return null;
  }

  renew(slotId: number, sessionId: number, nowMs = Date.now()): boolean {
    const cur = this.leases.get(slotId);
    if (!cur || cur.sessionId !== sessionId) return false;
    cur.expiresAtMs = nowMs + this.ttlMs;
    return true;
  }

  release(slotId: number, sessionId: number): void {
    const cur = this.leases.get(slotId);
    if (!cur || cur.sessionId !== sessionId) return;
    this.leases.delete(slotId);
  }

  private evictExpired(nowMs: number): void {
    for (const [k, v] of this.leases) {
      if (v.expiresAtMs <= nowMs) this.leases.delete(k);
    }
  }
}

export type GatewayOperation =
  | "spend"
  | "transact"
  | "swap"
  | "heavy_swap"
  | "exit"
  | "card_pay"
  | "card_swap"
  | "card_reclaim";

export type GatewayPricingMode = "cost-recovery" | "subsidized";
export type GatewayMintPolicy = "any" | "allowlist";

/**
 * The daily operator budget has three independent parts, so that using one up never stops the others:
 * `relay` for Vault relays and fee-paying card taps, `ledger` for the rent of shared ledger accounts
 * and checkpoint pins, `card` for card taps that pay no fee.
 */
export type BudgetPart = "relay" | "ledger" | "card";

export interface CustomMintRate {
  /** USD price per 1 whole token (e.g. `1.0` for a USD stablecoin, `0.00002` for BONK). */
  usdPrice?: number;
  /** Whole tokens per 1 SOL (e.g. `180` if 1 SOL = 180 tokens). */
  tokensPerSol?: number;
  /** Fixed fee in atomic units for this mint, at least 1. It pays for transactions, not for rent (`README.md`). */
  flatFeeAtomic?: string;
}

export interface GatewayPolicyConfig {
  cluster: "mainnet-beta" | "devnet" | "localnet";
  programId: string;
  epoch?: number;
  poolPda: string;
  poolConfigPda?: string;
  feePayer: string;
  /** Wallet receiving collected fees; defaults to `feePayer`. */
  feeOwner?: string;
  /** Explicit per-mint fee token account overrides (`mint -> ATA`). Derived automatically for every other mint! */
  feeAtas?: Record<string, string>;
  /** Advertised mint list (used as allowlist when `mintPolicy === "allowlist"`, or hint list when `mintPolicy === "any"`). */
  supportedMints?: string[];
  mintPolicy?: GatewayMintPolicy;
  pricingMode?: GatewayPricingMode;
  mintRates?: Record<string, CustomMintRate>;
  solPriceUsd?: number;
  /** Rent per byte for a policy without an `inspector` (default `2575`). With one, rent is what Solana RPC reports. */
  lamportsPerByte?: number;
  baseTxFeeLamports?: bigint;
  marginBps?: number;
  /** Rate-limit units per client per minute (a relay costs 10, a quote 4, a witness 2, any other request 1). */
  maxRequestsPerMinute?: number;
  quoteTtlMs?: number;
  /**
   * The most the operator can be out of pocket in one UTC day, whatever anyone sends: relays it
   * sponsors, fees of relays that failed, ledger rent and free card taps. Two fifths go to relays, two
   * fifths to ledger rent and one fifth to free card taps, unless `dailyBudgets` says otherwise.
   */
  maxDailySponsoredLamports?: bigint;
  /** Sets a part of the daily budget directly instead of deriving it from `maxDailySponsoredLamports`. */
  dailyBudgets?: Partial<Record<BudgetPart, bigint>>;
  /**
   * Mints whose relay fee may be priced by the live oracle. Without an entry here a fee is only
   * collected in SOL, a verified USD stablecoin, or a mint listed in `mintRates`.
   */
  livePriceMints?: string[];
  /** Largest accepted deviation, in basis points, of the live SOL/USD price from `solPriceUsd` when both are configured. */
  solPriceBandBps?: number;
  /**
   * Holds every limit that protects the operator's money: daily budgets, relay locks, quote use,
   * failure waits and price references. A deployment that runs in more than one instance at a time
   * must share it between them. Without it these live in this process's memory.
   */
  stateStore?: GatewayCounterStore;
  /**
   * Rate-limit buckets (in this process's memory by default). Kept apart from `stateStore` so that a
   * flood of clients can never crowd out a budget or a lock.
   */
  rateLimitStore?: GatewayCounterStore;
  /** Key that authenticates this gateway's quotes (the operator signer's `quoteKey`); random when absent. */
  quoteKey?: Uint8Array;
  corsOrigins?: string[];
  autoCreateAtas?: boolean;
  /** Maximum Solana transaction wire size in bytes (`4096` today; `8192` planned SIMD-0742; `12288` hypothetical). */
  maxTxSize?: number;
  txVersion?: 1 | 2;
  signerScheme?: "ed25519" | "ml-dsa-44";
  configBlockers?: string[];
  inspector?: MintAndAccountInspector;
  priceOracle?: PriceOracle;
}

export interface QuoteRequestParams {
  operation: GatewayOperation;
  mint: string;
  /** Explicitly mark a SOL quote as Native SOL (`ASSET_KIND.NATIVE_SOL`, `feeAta = feeOwner`) vs SPL WSOL (`feeAta = operator WSOL ATA`). `mint === "11111111111111111111111111111111"` is always Native SOL. */
  isNativeSol?: boolean;
  /** Explicitly price a 2-stage resumable relay (`0x13` + `0x14`) even when `suiteId === 1`. */
  isResumable?: boolean;
  /** Zero-conjecture proof suite (`1` = SUITE_1IN_UNION default, `3` = SUITE_2IN_UNION 2-stage resumable). */
  suiteId?: number;
  /** Number of 1,166 B X-Wing first-contact capsules (`0` for repeat Contact Channels / SelfBackup / exits; `1` for first-contact `@bob`). */
  kemCount?: number;
  /** Convenience boolean alias for `kemCount: 1`. */
  hasXwing?: boolean;
  /** Number of private output notes (`0..3`, e.g. `0` for full exit, `1` for self/1-out, `2` for change + recipient). */
  nOut?: 0 | 1 | 2 | 3;
  createRecipientAta?: boolean;
  createEscrowAta?: boolean;
  extraAtaCount?: number;
  /** Ledger accounts the settlement would be the first to need, as the router worked them out. */
  ledgerOpens?: LedgerOpens;
}

/** Whose RPC allowance a lookup uses: a public route's, or that of a relay the operator will pay for. */
export type LookupPriority = "public" | "relay";

export interface FeeQuoteResult {
  quoteId: string;
  /** This gateway's clock when it priced the quote. */
  issuedAtMs: number;
  expiresAtMs: number;
  operation: GatewayOperation;
  suiteId: number;
  estimatedTxCount: number;
  baseFeeLamports: string;
  amortizedLedgerRentLamports: string;
  amortizedKemRentLamports: string;
  ataCreationRentLamports: string;
  /** Rent of the `DefiTicket` a `heavy_swap` opens. It is refunded to whoever settles the ticket, so the opener charges it in full. */
  escrowTicketRentLamports: string;
  /**
   * Rent of the shared ledger accounts this relay opens and its fee pays for. `"0"` when it opens
   * none, or when the gateway's daily allowance for ledger rent covers them.
   */
  ledgerOpenRentLamports: string;
  quotedLamportsTotal: string;
  feeDenomination: "lamports" | "micro-usdc" | "atomic";
  totalFeeAtomic: string;
  feeMint: string;
  /** Where the fee goes: the gateway's token account for `feeMint`, or its wallet for a fee in native SOL. */
  feeAta: string;
  /**
   * Whether the fee token account exists on-chain, as read from Solana (a positive answer is reused
   * for 60 s). Absent when no token account was looked up: the quote collects no fee, the fee is paid
   * in native SOL to the operator's wallet, or the gateway has no account reader.
   */
  feeAtaExists?: boolean;
  mintDecimals: number;
  tokenProgram: string;
  pricingMode: GatewayPricingMode;
  pricingSource: "native-sol" | "stablecoin" | "operator-rate" | "jupiter-price" | "subsidized";
  priceTimestampMs?: number;
  transferFeeBps?: number;
}

export function defaultUsdcMintForCluster(cluster: "mainnet-beta" | "devnet" | "localnet"): string {
  return cluster === "mainnet-beta" ? USDC_MINT_MAINNET : USDC_MINT_DEVNET;
}

export function defaultKnownPricedMintsForCluster(cluster: "mainnet-beta" | "devnet" | "localnet"): string[] {
  if (cluster === "mainnet-beta") {
    return [WSOL_MINT, USDC_MINT_MAINNET, USDT_MINT_MAINNET, USDS_MINT_MAINNET];
  }
  return [WSOL_MINT, USDC_MINT_DEVNET];
}

function convertLamportsToTokenAtomic(totalLamports: bigint, tokensPerSol: number, decimals: number): bigint {
  if (totalLamports <= 0n) return 0n;
  if (!Number.isFinite(tokensPerSol) || tokensPerSol <= 0) {
    throw new GatewayHttpError(422, "UNPRICED_MINT", "Invalid positive exchange rate for token pricing.");
  }
  // Eighteen decimals keep the rate of a token that is worth many SOL.
  const SCALE = 10n ** 18n;
  const scaledRate = BigInt(Math.max(1, Math.round(tokensPerSol * 1e18)));
  const decScale = 10n ** BigInt(decimals);
  const numerator = totalLamports * scaledRate * decScale;
  const denominator = 1_000_000_000n * SCALE;
  const converted = (numerator + denominator - 1n) / denominator;
  return converted < 1n ? 1n : converted;
}

const VALID_OPERATIONS = new Set<GatewayOperation>([
  "spend",
  "transact",
  "swap",
  "heavy_swap",
  "exit",
  "card_pay",
  "card_swap",
  "card_reclaim",
]);

function canonicalOp(op: GatewayOperation): GatewayOperation {
  return op === "transact" ? "spend" : op;
}

function isCardOperation(op: GatewayOperation): boolean {
  return op === "card_pay" || op === "card_swap" || op === "card_reclaim";
}

function typicalProofBytesForSuite(suiteId: number): number {
  if (suiteId === SUITE_2IN_UNION) return 18_293;
  return 15_103; // SUITE_1IN_UNION (zero-conjecture default)
}

/** Operations in the order a quote id numbers them. */
const QUOTE_OPERATIONS: readonly GatewayOperation[] = ["spend", "swap", "heavy_swap", "exit", "card_pay", "card_swap", "card_reclaim"];

interface NormalizedQuoteScope {
  suiteId: number;
  kemCount: number;
  nOut: number;
  extraAtaCount: number;
}

/** What the fee of a relay was priced to cover. */
interface PricedRelay {
  quotedLamportsTotal: bigint;
  amortizedRent: bigint;
  ataRent: bigint;
  ticketRent: bigint;
  ledgerOpenRent: bigint;
  createsFeeAccount: boolean;
  /** Present when the relay named a quote: it is claimed for this relay's spend when the budget is reserved. */
  quote?: { id: string; use: string; expiresAtMs: number };
}

/** A ledger account a relay opens at the operator's expense. */
export interface LedgerRent {
  /** `null` for the `ImtShard` of a note a quote does not name. */
  address: string | null;
  lamports: bigint;
}

/** What something the operator pays for can cost, worked out without holding anything. */
export interface HoldTerms {
  /** The part of the daily budget that carries it. */
  part: BudgetPart;
  /** Fee of one transaction. */
  txFee: bigint;
  /** Most transactions it sends, retries and clean-up included. */
  maxTxs: number;
  /** Rent the operator pays when it succeeds, other than for `ledgerOpens`. A failure costs transaction fees only. */
  rent: bigint;
  /** What the relay's own fee pays back when it succeeds. */
  repaid: bigint;
  /** Ledger accounts opened on the `ledger` part of the budget: those the fee does not pay for. */
  ledgerOpens: LedgerRent[];
  /** Amortised page rent in the fee, returned to the `ledger` part on success. */
  ledgerCredit: bigint;
}

/** What a relay may cost the operator, and what it needs while it runs. */
export interface RelayTerms extends HoldTerms {
  /** Most lamports the relay takes out of the operator's wallet at one moment, refunded rent included. */
  peakLamports: bigint;
  /** Parts of the peak that leave the wallet before the settlement and come back with it. */
  proofBufRent: bigint;
  proofStateRent: bigint;
  /** Whether the fee was priced to include creating the gateway's own fee token account. */
  createsFeeAccount: boolean;
  quote?: { id: string; use: string; expiresAtMs: number };
}

/** Lamports held against the daily budget of `budgetDay` until the outcome is known. */
export interface BudgetHold extends HoldTerms {
  id: string;
  /** The most it can cost, whatever its outcome. */
  lamports: bigint;
  ledgerOpens: { address: string; lamports: bigint }[];
  /** UTC date of the budget everything about this hold is counted in. */
  budgetDay: string;
}

/** `1 +` the number of a hold's ledger accounts that are counted; the first ones in its list are. */
const holdKey = (id: string): string => `hold|${id}`;
/** How many holds need a ledger account, plus `LEDGER_ACCOUNT_OPENED` once it is open. Its rent counts while this is above zero. */
const opensKey = (budgetDay: string, address: string): string => `opens|${budgetDay}|${address}`;
/** The rent the ledger budget holds for that account: what the first hold on it added. */
const opensRentKey = (budgetDay: string, address: string): string => `ledger-open-rent|${budgetDay}|${address}`;
const sumRent = (rents: readonly LedgerRent[]): bigint => rents.reduce((sum, o) => sum + o.lamports, 0n);
/** The accounts in `opens` that `fee` pays for: of all choices it covers, the one with the most rent that is still `due`, then the most rent. */
function accountsPaidFor(opens: readonly LedgerRent[], due: ReadonlySet<LedgerRent>, fee: bigint): Set<LedgerRent> {
  let best = { rents: [] as LedgerRent[], due: 0n, all: 0n };
  for (let choice = 1; fee > 0n && choice < 1 << opens.length; choice++) {
    const rents = opens.filter((_, i) => choice & (1 << i));
    const c = { rents, due: sumRent(rents.filter((o) => due.has(o))), all: sumRent(rents) };
    if (c.all <= fee && (c.due > best.due || (c.due === best.due && c.all > best.all))) best = c;
  }
  return new Set(best.rents);
}
const costIfFailed = (t: Pick<HoldTerms, "maxTxs" | "txFee">): bigint => BigInt(t.maxTxs) * t.txFee;
function costIfConfirmed(t: Pick<HoldTerms, "txFee" | "rent" | "repaid">, txs: number): bigint {
  const spent = BigInt(txs) * t.txFee + t.rent;
  return spent > t.repaid ? spent - t.repaid : 0n;
}
/** The most something can cost, whatever its outcome. */
function costAtMost(t: Omit<HoldTerms, "part" | "ledgerOpens" | "ledgerCredit">): bigint {
  const failed = costIfFailed(t);
  const confirmed = costIfConfirmed(t, t.maxTxs);
  return failed > confirmed ? failed : confirmed;
}

/** A claim on the operator's balance until what it stands for has left the wallet. */
export interface WorkingBalanceClaim {
  /** `lamports` of the claim have left the wallet, so its balance now shows them. */
  locked(lamports: bigint): Promise<void>;
  /** The relay needs `lamports` more than was claimed. */
  extend(lamports: bigint): Promise<void>;
  release(): Promise<void>;
}

export interface ResolvedGatewayPolicyConfig {
  cluster: "mainnet-beta" | "devnet" | "localnet";
  programId: string;
  epoch: number;
  poolPda: string;
  poolConfigPda?: string;
  feePayer: string;
  feeOwner: string;
  feeAtas: Record<string, string>;
  supportedMints: string[];
  mintPolicy: GatewayMintPolicy;
  pricingMode: GatewayPricingMode;
  mintRates: Record<string, CustomMintRate>;
  solPriceUsd?: number;
  lamportsPerByte: number;
  baseTxFeeLamports: bigint;
  marginBps: number;
  maxRequestsPerMinute: number;
  quoteTtlMs: number;
  maxDailySponsoredLamports: bigint;
  dailyBudgets: Record<BudgetPart, bigint>;
  livePriceMints: string[];
  solPriceBandBps: number;
  corsOrigins: string[];
  autoCreateAtas: boolean;
  maxTxSize: number;
  txVersion: 1 | 2;
  signerScheme: "ed25519" | "ml-dsa-44";
  configBlockers: string[];
}

export class GatewayPolicyEngine {
  readonly config: ResolvedGatewayPolicyConfig;
  private readonly explicitFeeAtas: Record<string, string>;
  private readonly inspector?: MintAndAccountInspector;
  private readonly priceOracle?: PriceOracle;
  private readonly rateCounters: GatewayCounterStore;
  /** Budgets, locks, quote use, failure waits and price references. */
  readonly state: GatewayCounterStore;
  private readonly quoteKey: Uint8Array;
  /** Units used this minute by clients that arrived while the rate table was full. */
  private rateOverflow = { window: -1, used: 0 };
  /** Accounts seen to exist, by address, with the time of the lookup (existence is re-read after 60 s). */
  private readonly seenAccounts = new LruMap<string, number>(256);

  constructor(cfg: GatewayPolicyConfig) {
    const feeOwner = cfg.feeOwner?.trim() || cfg.feePayer;
    const mintPolicy: GatewayMintPolicy =
      cfg.mintPolicy ?? (cfg.supportedMints && cfg.supportedMints.length > 0 ? "allowlist" : "any");
    const pricingMode: GatewayPricingMode = cfg.pricingMode ?? "cost-recovery";
    const mintRates = validateMintRates(cfg.mintRates);
    const advertisedMints =
      cfg.supportedMints && cfg.supportedMints.length > 0
        ? [...cfg.supportedMints]
        : [
            ...defaultKnownPricedMintsForCluster(cfg.cluster),
            ...Object.keys(mintRates.rates),
          ].filter((v, i, a) => a.indexOf(v) === i);

    const explicitFeeAtas: Record<string, string> = { ...(cfg.feeAtas ?? {}) };
    const feeAtas: Record<string, string> = { ...explicitFeeAtas };
    for (const mint of defaultKnownPricedMintsForCluster(cfg.cluster)) {
      if (!feeAtas[mint]) {
        try {
          feeAtas[mint] = deriveAssociatedTokenAddress(feeOwner, mint, SPL_TOKEN_PROGRAM_ID);
        } catch {
          // Derived dynamically once a valid feeOwner key is supplied
        }
      }
    }

    this.explicitFeeAtas = explicitFeeAtas;
    this.rateCounters = cfg.rateLimitStore ?? new InMemoryCounterStore({ maxKeys: 50_000 });
    this.state = cfg.stateStore ?? new InMemoryCounterStore({ maxKeys: 100_000 });
    const dailyTotal = cfg.maxDailySponsoredLamports ?? 250_000_000n;
    const fifth = dailyTotal / 5n;
    this.inspector = cfg.inspector;
    this.priceOracle = cfg.priceOracle;
    // Quotes are good only at a gateway that prices the same way for the same pool, even when two
    // gateways share an operator key.
    this.quoteKey = gatewayQuoteKey(cfg.quoteKey ?? crypto.getRandomValues(new Uint8Array(32)), [
      cfg.cluster,
      cfg.programId,
      String(cfg.epoch ?? 0),
      pricingMode,
      feeOwner,
    ]);
    this.config = {
      cluster: cfg.cluster,
      programId: cfg.programId,
      epoch: cfg.epoch ?? 0,
      poolPda: cfg.poolPda,
      poolConfigPda: cfg.poolConfigPda,
      feePayer: cfg.feePayer,
      feeOwner,
      feeAtas,
      supportedMints: advertisedMints,
      mintPolicy,
      pricingMode,
      mintRates: mintRates.rates,
      solPriceUsd: cfg.solPriceUsd,
      lamportsPerByte: cfg.lamportsPerByte ?? 2_575,
      baseTxFeeLamports: cfg.baseTxFeeLamports ?? 6_000n,
      marginBps: cfg.marginBps ?? 500,
      maxRequestsPerMinute: cfg.maxRequestsPerMinute ?? 120,
      quoteTtlMs: cfg.quoteTtlMs ?? 60_000,
      maxDailySponsoredLamports: dailyTotal,
      dailyBudgets: { relay: dailyTotal - 3n * fifth, ledger: 2n * fifth, card: fifth, ...cfg.dailyBudgets },
      livePriceMints: (cfg.livePriceMints ?? []).filter((m) => isPubkeyString(m)),
      solPriceBandBps: Math.max(0, Math.min(10_000, Math.floor(cfg.solPriceBandBps ?? 2_500))),
      corsOrigins: cfg.corsOrigins && cfg.corsOrigins.length > 0 ? [...cfg.corsOrigins] : ["*"],
      autoCreateAtas: cfg.autoCreateAtas ?? true,
      maxTxSize: cfg.maxTxSize ?? 4_096,
      signerScheme: cfg.signerScheme ?? "ed25519",
      txVersion: cfg.txVersion ?? (cfg.signerScheme === "ml-dsa-44" ? 2 : 1),
      configBlockers: [...(cfg.configBlockers ?? []), ...mintRates.problems],
    };
  }

  /**
   * Charges `cost` units to the client for the current minute. An IPv4 address has one bucket. An
   * IPv6 client is charged twice: to its /64 and to its /48, which may use `RATE_LIMIT_SITE_FACTOR`
   * times one client's units, so rotating through the /64s of one allocation is bounded. When the
   * table cannot take another key, the client is charged to one overflow bucket shared by all such
   * clients: a full table costs latecomers their own budget, never their access.
   */
  async checkRateLimit(clientKey: string, cost = 1, nowMs = Date.now()): Promise<boolean> {
    const window = Math.floor(nowMs / RATE_LIMIT_WINDOW_MS);
    const units = Math.max(1, Math.floor(cost));
    const perClient = this.config.maxRequestsPerMinute;
    const charge = async (key: string, limit: number): Promise<"ok" | "over" | "full"> => {
      if (await this.rateCounters.add(key, units, limit, RATE_LIMIT_WINDOW_MS)) return "ok";
      // A refusal with room left under the limit means the table itself could not take the key.
      return (await this.rateCounters.get(key)) + units > limit ? "over" : "full";
    };
    const site = /^v6:[0-9a-f]+:[0-9a-f]+:[0-9a-f]+(?=:)/.exec(clientKey)?.[0];
    if (site) {
      const siteKey = `rate48|${site}|${window}`;
      const siteResult = await charge(siteKey, perClient * RATE_LIMIT_SITE_FACTOR);
      if (siteResult === "over") return false;
      const own = await charge(`rate|${clientKey}|${window}`, perClient);
      if (own === "ok") return true;
      if (siteResult === "ok") await this.rateCounters.subtract(siteKey, units);
      return own === "full" ? this.chargeRateOverflow(units, window) : false;
    }
    const own = await charge(`rate|${clientKey}|${window}`, perClient);
    if (own === "ok") return true;
    return own === "full" ? this.chargeRateOverflow(units, window) : false;
  }

  private chargeRateOverflow(units: number, window: number): boolean {
    if (this.rateOverflow.window !== window) this.rateOverflow = { window, used: 0 };
    if (this.rateOverflow.used + units > this.config.maxRequestsPerMinute * RATE_LIMIT_OVERFLOW_FACTOR) return false;
    this.rateOverflow.used += units;
    return true;
  }

  /** Derives or returns the exact fee settlement ATA for any mint (Classic SPL or Token-2022). */
  resolveFeeAta(mint: string, tokenProgram = SPL_TOKEN_PROGRAM_ID): string {
    return this.explicitFeeAtas[mint] ?? deriveAssociatedTokenAddress(this.config.feeOwner, mint, tokenProgram);
  }

  /** Rent-exempt minimum for an account of `space` bytes (live from RPC when an inspector is attached). */
  private async rentFor(space: number, priority: LookupPriority = "relay"): Promise<bigint> {
    return this.inspector
      ? this.inspector.getMinimumBalanceForRentExemption(space, priority)
      : BigInt(space + 128) * BigInt(this.config.lamportsPerByte);
  }

  /** Rent of one byte. An account without data pays for its 128 bytes of metadata. */
  private async rentPerByte(priority: LookupPriority = "relay"): Promise<bigint> {
    return (await this.rentFor(0, priority)) / 128n;
  }

  /**
   * The least a payout must leave in a wallet that does not exist yet, or `undefined` for a policy
   * without an `inspector` to read it with.
   */
  async newWalletMinimumLamports(): Promise<bigint | undefined> {
    return this.inspector ? this.rentFor(0) : undefined;
  }

  /** Computes exact lamport cost components (adaptive 4/8/12 kB TX count + amortized Leaf/NF/Memo/CT page rent). */
  private computeLamportComponents(params: {
    operation: GatewayOperation;
    suiteId: number;
    isResumable?: boolean;
    kemCount: number;
    nOut: number;
    rentPerByte: bigint;
    ataCreationRentLamports: bigint;
    ticketRentLamports: bigint;
    /** Rent of ledger accounts the fee pays to open; passed on at cost, without the margin. */
    ledgerOpenRentLamports?: bigint;
  }): {
    estimatedTxCount: number;
    baseFee: bigint;
    ledgerAmort: bigint;
    kemAmort: bigint;
    ataRent: bigint;
    ticketRent: bigint;
    totalLamports: bigint;
  } {
    const lpb = params.rentPerByte;
    const leafPageRent = BigInt(LEAF_PAGE_SIZE + 128) * lpb;
    const nfPageRent = BigInt(NF_PAGE_SIZE + 128) * lpb;
    const memoPageRent = BigInt(COMPACT_MEMO_PAGE_SIZE + 128) * lpb;
    const ctPageRent = BigInt(CT_PAGE_SIZE + 128) * lpb;

    const perLeafRent = (leafPageRent + BigInt(LEAF_PAGE_CAP - 1)) / BigInt(LEAF_PAGE_CAP);
    const perNfRent = (nfPageRent + BigInt(NF_PAGE_CAP - 1)) / BigInt(NF_PAGE_CAP);
    const perMemoRent = (memoPageRent + BigInt(COMPACT_MEMO_CAP - 1)) / BigInt(COMPACT_MEMO_CAP);
    const perCtRent = (ctPageRent + 7n) / 8n; // 8 × 1,166 B X-Wing mails per 9,600 B CiphertextPage

    if (isCardOperation(params.operation)) {
      const baseFee = this.config.baseTxFeeLamports; // 1 TX today even with ML-DSA-44!
      const ataRent = params.ataCreationRentLamports;
      const sub = baseFee + ataRent;
      const totalLamports = (sub * BigInt(10_000 + this.config.marginBps)) / 10_000n;
      return { estimatedTxCount: 1, baseFee, ledgerAmort: 0n, kemAmort: 0n, ataRent, ticketRent: 0n, totalLamports };
    }

    const sigBytes = this.config.signerScheme === "ml-dsa-44" ? 3_734 : this.config.txVersion === 2 ? 65 : 64;
    const proofBytes = typicalProofBytesForSuite(params.suiteId);
    const is2InResumable = params.suiteId === SUITE_2IN_UNION;
    const usesResumablePath = is2InResumable || Boolean(params.isResumable);
    const nIn = is2InResumable ? 2 : 1;
    const chunkPayload = Math.min(MAX_PROOF_CHUNK_BYTES, Math.max(512, this.config.maxTxSize - sigBytes - 200));
    let uploadTxs: number;
    let extraSettleTx = 0;
    if (usesResumablePath) {
      // 2-stage zero-conjecture resumable verification: full proof uploaded to ProofBuf -> TX A (0x13) -> TX B (0x14)!
      uploadTxs = Math.ceil(proofBytes / chunkPayload);
      extraSettleTx = 1;
    } else {
      const settleOverhead =
        (params.operation === "swap" ? 1_250 : 620) +
        params.kemCount * STEALTH_XWING_MAIL_LEN +
        nIn * 140;
      const tailBudget = Math.max(0, this.config.maxTxSize - sigBytes - settleOverhead);
      uploadTxs = proofBytes <= tailBudget ? 0 : Math.ceil((proofBytes - tailBudget) / chunkPayload);
      extraSettleTx = params.operation === "heavy_swap" ? 1 : 0;
    }
    const estimatedTxCount = uploadTxs + 1 + extraSettleTx;

    const baseFee = BigInt(estimatedTxCount) * this.config.baseTxFeeLamports;
    const nOutputs = params.operation === "exit" ? 0 : Math.max(1, params.nOut);
    const nCompactMemos = params.operation === "exit" ? 0 : Math.max(0, nOutputs - params.kemCount);
    const ledgerAmort =
      BigInt(nIn) * perNfRent + BigInt(nOutputs) * perLeafRent + BigInt(nCompactMemos) * perMemoRent;
    const kemAmort = BigInt(params.kemCount) * perCtRent;
    const ataRent = params.ataCreationRentLamports;
    // A heavy swap opens a `DefiTicket` funded by the relay's fee payer. The program refunds that rent
    // to whichever payer settles the ticket, so it is charged here and never assumed to come back.
    const ticketRent = params.operation === "heavy_swap" ? params.ticketRentLamports : 0n;
    const sub = baseFee + ledgerAmort + kemAmort + ataRent + ticketRent;
    const totalLamports = (sub * BigInt(10_000 + this.config.marginBps)) / 10_000n + (params.ledgerOpenRentLamports ?? 0n);
    return { estimatedTxCount, baseFee, ledgerAmort, kemAmort, ataRent, ticketRent, totalLamports };
  }

  /** Throws `422 MINT_NOT_ALLOWED` unless `mint` may be relayed under this gateway's `mintPolicy`. */
  assertMintAllowed(mint: string): void {
    if (this.config.mintPolicy === "allowlist") {
      const allowed =
        this.config.supportedMints.includes(mint) ||
        (mint === SYSTEM_PROGRAM_ID && this.config.supportedMints.includes(WSOL_MINT));
      if (!allowed) {
        throw new GatewayHttpError(
          422,
          "MINT_NOT_ALLOWED",
          `Mint ${mint} is not enabled by this gateway's allowlist (${this.config.supportedMints.join(", ")}). Submit directly on Solana (Direct Self-Pay) or choose an open-mint gateway.`,
          { mint, supportedMints: this.config.supportedMints },
        );
      }
    }
  }

  /**
   * Throws unless `mint` may be relayed by this gateway: allowed by `mintPolicy`, accepted by the
   * on-chain Vault (no PermanentDelegate, TransferHook, NonTransferable, ...), and owned by
   * `tokenProgram` when one is given.
   */
  async assertRelayableMint(mint: string, tokenProgram?: string): Promise<OnChainMintInfo | undefined> {
    this.assertMintAllowed(mint);
    if (mint === SYSTEM_PROGRAM_ID || !this.inspector) return undefined;
    const info = await this.inspector.inspectMint(mint, "relay");
    if (info.unsupportedReason) {
      throw new GatewayHttpError(422, "UNSUPPORTED_MINT", info.unsupportedReason, { mint, tokenProgram: info.tokenProgram });
    }
    if (tokenProgram !== undefined && tokenProgram !== info.tokenProgram) {
      throw new GatewayHttpError(
        400,
        "INVALID_TOKEN_PROGRAM",
        `Mint ${mint} is owned by token program ${info.tokenProgram}, not ${tokenProgram}.`,
        { mint, tokenProgram: info.tokenProgram },
      );
    }
    return info;
  }

  /** UTC date (`YYYY-MM-DD`) whose daily operator budget a reservation taken at `nowMs` belongs to. */
  budgetDay(nowMs = Date.now()): string {
    return new Date(nowMs).toISOString().slice(0, 10);
  }

  private dailyBudgetReached(part: BudgetPart): GatewayHttpError {
    const what = part === "ledger" ? "budget for new ledger pages" : part === "card" ? "budget for free card taps" : "operator budget";
    return new GatewayHttpError(
      429,
      "DAILY_BUDGET_REACHED",
      `This gateway has committed its daily ${what} (${Number(this.config.dailyBudgets[part]) / 1e9} SOL/day). Submit directly on Solana (Direct Self-Pay) or retry after UTC midnight.`,
      { budget: part },
    );
  }

  private async hasBudget(part: BudgetPart, lamports: bigint, budgetDay = this.budgetDay(), limit = this.config.dailyBudgets[part]): Promise<boolean> {
    return lamports === 0n || BigInt(Math.trunc(await this.state.get(`budget|${part}|${budgetDay}`))) + lamports <= limit;
  }

  /**
   * Whether a day's ledger budget has room for `lamports` and the rent of those of `opens` it does not
   * count yet. Other relays may count or release an account between the two reads, so a "no" is given only
   * when the budget stood still meanwhile.
   */
  private async ledgerBudgetCovers(opens: readonly LedgerRent[], lamports = 0n, day = this.budgetDay()): Promise<boolean> {
    const key = `budget|ledger|${day}`;
    for (let attempt = 0; attempt < STATE_CHANGE_ATTEMPTS; attempt++) {
      const counted = await this.state.get(key);
      if (await this.hasBudget("ledger", lamports + sumRent(await this.notCountedYet(opens, day)), day)) return true;
      if ((await this.state.get(key)) === counted) return false;
    }
    return true;
  }

  private addToBudget(part: BudgetPart, lamports: bigint, budgetDay: string, limit = Number(this.config.dailyBudgets[part])): CounterStep {
    return { op: "add", key: `budget|${part}|${budgetDay}`, amount: Number(lamports), limit, ttlMs: BUDGET_TTL_MS };
  }

  /**
   * Holds the most `terms` can cost against today's budget, and with it the rent of every ledger
   * account it opens that no other hold counts yet. All of it is held in one step or none is: a part
   * of the budget without room throws `429 DAILY_BUDGET_REACHED`.
   */
  async hold(id: string, terms: HoldTerms): Promise<BudgetHold> {
    const { part, txFee, maxTxs, rent, repaid, ledgerCredit } = terms;
    const budgetDay = this.budgetDay();
    const held: BudgetHold = {
      id, part, txFee, maxTxs, rent, repaid, ledgerCredit, budgetDay,
      lamports: costAtMost(terms),
      ledgerOpens: terms.ledgerOpens.map(({ address, lamports }) => {
        if (address === null) throw new Error("A hold names every ledger account it opens.");
        return { address, lamports };
      }),
    };
    const key = holdKey(id);
    const counted = 1 + held.ledgerOpens.length;
    try {
      for (let attempt = 0; attempt < STATE_CHANGE_ATTEMPTS; attempt++) {
        const applied = await this.state.apply([
          { op: "expect", key, value: 0 },
          { op: "add", key, amount: counted, limit: counted, ttlMs: BUDGET_TTL_MS },
          this.addToBudget(part, held.lamports, budgetDay),
          ...(await this.joinLedgerAccounts(held.ledgerOpens, budgetDay)),
        ]);
        // A hold that is there already was taken by this very step, whose first answer was lost.
        if (applied || (await this.state.get(key)) !== 0) return held;
        if (!(await this.hasBudget(part, held.lamports, budgetDay))) throw this.dailyBudgetReached(part);
        if (!(await this.ledgerBudgetCovers(held.ledgerOpens, part === "ledger" ? held.lamports : 0n, budgetDay))) throw this.dailyBudgetReached("ledger");
      }
    } catch (err) {
      // Without an answer from the store the hold may have been taken after all.
      if (!(err instanceof GatewayHttpError && err.code === "DAILY_BUDGET_REACHED")) await this.settleHold(held, "not_broadcast").catch(() => {});
      throw err;
    }
    throw stateUnavailable();
  }

  /** The steps that count one more hold for each of `accounts`, and with it the rent of those nobody needed so far. */
  private async joinLedgerAccounts(accounts: BudgetHold["ledgerOpens"], budgetDay: string): Promise<CounterStep[]> {
    const steps: CounterStep[] = [];
    for (const { address, lamports } of accounts) {
      const key = opensKey(budgetDay, address);
      if ((await this.state.get(key)) === 0) {
        steps.push(
          { op: "expect", key, value: 0 },
          this.addToBudget("ledger", lamports, budgetDay),
          { op: "add", key: opensRentKey(budgetDay, address), amount: Number(lamports), limit: Number.MAX_SAFE_INTEGER, ttlMs: BUDGET_TTL_MS },
        );
      } else {
        steps.push({ op: "atLeast", key, value: 1 });
      }
      steps.push({ op: "add", key, amount: 1, limit: Number.MAX_SAFE_INTEGER, ttlMs: BUDGET_TTL_MS });
    }
    return steps;
  }

  /**
   * The steps that count one hold fewer for a ledger account. The last one to leave an account that nobody
   * opened takes back the rent the first one added, which need not be the rent this hold read.
   */
  private async leaveLedgerAccount(address: string, opened: boolean, budgetDay: string): Promise<CounterStep[]> {
    const key = opensKey(budgetDay, address);
    const holds = await this.state.get(key);
    if (holds === 0) return [];
    const leave: CounterStep = { op: "subtract", key, amount: 1 };
    if (opened && holds < LEDGER_ACCOUNT_OPENED) {
      return [{ op: "add", key, amount: LEDGER_ACCOUNT_OPENED, limit: 2 * LEDGER_ACCOUNT_OPENED - 1, ttlMs: BUDGET_TTL_MS }, leave];
    }
    if (holds > 1) return [{ op: "atLeast", key, value: 2 }, leave];
    const rentKey = opensRentKey(budgetDay, address);
    const rent = await this.state.get(rentKey);
    return [
      { op: "expect", key, value: 1 },
      leave,
      { op: "expect", key: rentKey, value: rent },
      { op: "subtract", key: rentKey, amount: rent },
      { op: "subtract", key: `budget|ledger|${budgetDay}`, amount: rent },
    ];
  }

  /**
   * Adds to a hold a ledger account that its settlement turned out to be the first to need, and
   * answers with the rent that adds. Throws when the ledger budget has no room for it, so that
   * nothing is spent beyond that budget.
   */
  async extendHold(h: BudgetHold, account: LedgerAccount): Promise<bigint> {
    const { address } = account;
    if (address === null || h.ledgerOpens.some((o) => o.address === address)) return 0n;
    const [{ lamports }] = await this.ledgerRents([account]);
    const key = holdKey(h.id);
    const counted = 1 + h.ledgerOpens.length;
    // Listed before it is counted: should the answer be lost, the hold itself tells whether it was.
    h.ledgerOpens.push({ address, lamports });
    for (let attempt = 0; attempt < STATE_CHANGE_ATTEMPTS; attempt++) {
      const applied = await this.state.apply([
        { op: "expect", key, value: counted },
        { op: "add", key, amount: 1, limit: counted + 1, ttlMs: BUDGET_TTL_MS },
        ...(await this.joinLedgerAccounts([{ address, lamports }], h.budgetDay)),
      ]);
      if (applied || (await this.state.get(key)) > counted) return lamports;
      if (!(await this.ledgerBudgetCovers([{ address, lamports }], 0n, h.budgetDay))) {
        h.ledgerOpens.pop();
        throw this.ledgerAllowanceSpent();
      }
    }
    throw stateUnavailable();
  }

  /**
   * Ends a hold: what its outcome shows it did not cost goes back to the budget it came from. `txs`
   * is how many transactions a success took. The rent of a ledger account stays counted, once, while
   * any hold still needs the account and for the rest of the day once one of them has opened it. A
   * hold ends once: settling it again changes nothing.
   */
  async settleHold(h: BudgetHold, outcome: "confirmed" | "failed" | "not_broadcast", txs = h.maxTxs): Promise<void> {
    const cost = outcome === "confirmed" ? costIfConfirmed(h, txs) : outcome === "failed" ? costIfFailed(h) : 0n;
    const key = holdKey(h.id);
    for (let attempt = 1; ; attempt++) {
      try {
        const counted = await this.state.get(key);
        if (counted === 0) return;
        const steps: CounterStep[] = [
          { op: "expect", key, value: counted },
          { op: "subtract", key, amount: counted },
          { op: "subtract", key: `budget|${h.part}|${h.budgetDay}`, amount: Number(cost < h.lamports ? h.lamports - cost : 0n) },
        ];
        for (const o of h.ledgerOpens.slice(0, counted - 1)) steps.push(...(await this.leaveLedgerAccount(o.address, outcome === "confirmed", h.budgetDay)));
        if (outcome === "confirmed") steps.push({ op: "subtract", key: `budget|ledger|${h.budgetDay}`, amount: Number(h.ledgerCredit) });
        if (await this.state.apply(steps)) return;
        if (attempt === STATE_CHANGE_ATTEMPTS) throw stateUnavailable();
      } catch (err) {
        if (attempt === STATE_CHANGE_ATTEMPTS) throw err;
        await new Promise((resolve) => setTimeout(resolve, 25 * 2 ** attempt));
      }
    }
  }

  /** Whether something that is running now is going to open this ledger account. */
  async isOpening(address: string): Promise<boolean> {
    return (await this.state.get(opensKey(this.budgetDay(), address))) % LEDGER_ACCOUNT_OPENED > 0;
  }

  /** Lamports counted against one part of a day's budget so far. */
  async getDailySponsoredLamports(part: BudgetPart = "relay", nowMs = Date.now()): Promise<bigint> {
    return BigInt(Math.trunc(await this.state.get(`budget|${part}|${this.budgetDay(nowMs)}`)));
  }

  /** The rent of each of `accounts`. */
  async ledgerRents(accounts: readonly LedgerAccount[], priority: LookupPriority = "relay"): Promise<LedgerRent[]> {
    const rents: LedgerRent[] = [];
    for (const { address, space } of accounts) rents.push({ address, lamports: await this.rentFor(space, priority) });
    return rents;
  }

  /** Those of `opens` whose rent today's ledger budget does not count yet. */
  private async notCountedYet(opens: readonly LedgerRent[], day = this.budgetDay()): Promise<LedgerRent[]> {
    const due: LedgerRent[] = [];
    for (const o of opens) if (o.address === null || (await this.state.get(opensKey(day, o.address))) === 0) due.push(o);
    return due;
  }

  /** Reads whether an account exists; a positive answer is reused for 60 s. `undefined` without an account reader. */
  private async lookupAccountExists(address: string, nowMs: number, priority: LookupPriority): Promise<boolean | undefined> {
    if (!this.inspector) return undefined;
    const seenAt = this.seenAccounts.get(address);
    if (seenAt !== undefined && nowMs - seenAt < 60_000) return true;
    const exists = await this.inspector.accountExists(address, priority);
    if (exists) this.seenAccounts.set(address, nowMs);
    return exists;
  }

  private normalizeQuoteParams(params: QuoteRequestParams): NormalizedQuoteScope {
    if (!VALID_OPERATIONS.has(params.operation)) {
      throw new GatewayHttpError(
        400,
        "INVALID_REQUEST",
        `Unsupported operation "${String(params.operation)}". Expected: spend, transact, swap, heavy_swap, exit, card_pay, card_swap, card_reclaim.`,
      );
    }
    if (!isPubkeyString(params.mint)) {
      throw new GatewayHttpError(400, "INVALID_PUBKEY", "mint must be a base58 Solana address (32 bytes).");
    }
    for (const flag of [params.isNativeSol, params.isResumable, params.hasXwing, params.createRecipientAta, params.createEscrowAta]) {
      if (flag !== undefined && typeof flag !== "boolean") {
        throw new GatewayHttpError(400, "INVALID_REQUEST", "isNativeSol, isResumable, hasXwing, createRecipientAta and createEscrowAta must be booleans.");
      }
    }
    const suiteId = params.suiteId ?? SUITE_1IN_UNION;
    if (suiteId !== SUITE_1IN_UNION && suiteId !== SUITE_2IN_UNION) {
      throw new GatewayHttpError(
        400,
        "INVALID_REQUEST",
        `Unsupported suiteId ${String(suiteId)}. Expected 1 (SUITE_1IN_UNION) or 3 (SUITE_2IN_UNION).`,
      );
    }
    if ((params.operation === "swap" || params.operation === "heavy_swap") && suiteId !== SUITE_1IN_UNION) {
      throw new GatewayHttpError(
        400,
        "INVALID_SUITE",
        `DeFi operation "${params.operation}" only supports SUITE_1IN_UNION (${SUITE_1IN_UNION}); received suiteId=${suiteId}.`,
      );
    }
    const rawKem = params.kemCount ?? (params.hasXwing ? 1 : 0);
    if (params.hasXwing !== undefined && params.hasXwing !== (rawKem === 1)) {
      throw new GatewayHttpError(400, "INVALID_REQUEST", "hasXwing and kemCount contradict each other; send one of them.");
    }
    if (typeof rawKem !== "number" || !Number.isInteger(rawKem) || rawKem < 0 || rawKem > 1) {
      throw new GatewayHttpError(400, "INVALID_REQUEST", "kemCount must be 0 or 1.");
    }
    const defaultNOut = params.operation === "exit" || isCardOperation(params.operation) ? 0 : 2;
    const rawNOut = params.nOut ?? defaultNOut;
    if (typeof rawNOut !== "number" || !Number.isInteger(rawNOut) || rawNOut < 0 || rawNOut > 3) {
      throw new GatewayHttpError(400, "INVALID_REQUEST", "nOut must be an integer between 0 and 3.");
    }
    if (params.operation === "exit" && (rawNOut > 0 || rawKem > 0)) {
      throw new GatewayHttpError(400, "INVALID_REQUEST", 'An exit creates no private notes, so it takes neither nOut nor kemCount / hasXwing. Quote a payout that leaves private change as operation "spend".');
    }
    const rawExtra = params.extraAtaCount ?? 0;
    if (typeof rawExtra !== "number" || !Number.isInteger(rawExtra) || rawExtra < 0 || rawExtra > 4) {
      throw new GatewayHttpError(400, "INVALID_REQUEST", "extraAtaCount must be an integer between 0 and 4.");
    }
    const extraAtaCount = (params.createRecipientAta ? 1 : 0) + (params.createEscrowAta ? 1 : 0) + rawExtra;
    if (extraAtaCount > 4) {
      throw new GatewayHttpError(400, "INVALID_REQUEST", "At most 4 token accounts can be created per relay.");
    }
    if (extraAtaCount > 0 && !this.config.autoCreateAtas) {
      throw new GatewayHttpError(
        400,
        "INVALID_REQUEST",
        "This gateway does not create token accounts (AUTO_CREATE_ATAS=false). Create the token account first, then quote without createRecipientAta / createEscrowAta / extraAtaCount.",
      );
    }
    if (extraAtaCount > 0 && (params.mint === SYSTEM_PROGRAM_ID || params.isNativeSol === true)) {
      throw new GatewayHttpError(
        400,
        "INVALID_REQUEST",
        "Native SOL has no token account to create; request token-account creation with the SPL mint the account belongs to.",
      );
    }
    return { suiteId, kemCount: rawKem, nOut: rawNOut, extraAtaCount };
  }

  /**
   * Multi-asset quote with on-chain mint inspection (Classic SPL & Token-2022 for both Vault & Card),
   * PermanentDelegate/NonTransferable rejection, missing-ATA rent, `DefiTicket` rent and oracle pricing.
   */
  async quoteAsync(params: QuoteRequestParams, nowMs = Date.now(), priority: LookupPriority = "public"): Promise<FeeQuoteResult> {
    const norm = this.normalizeQuoteParams(params);
    this.assertMintAllowed(params.mint);

    const mintInfo: OnChainMintInfo = this.inspector
      ? await this.inspector.inspectMint(params.mint, priority)
      : offlineFallbackMintInfo(params.mint);

    if (mintInfo.unsupportedReason) {
      throw new GatewayHttpError(422, "UNSUPPORTED_MINT", mintInfo.unsupportedReason, {
        mint: params.mint,
        tokenProgram: mintInfo.tokenProgram,
        hasPermanentDelegate: mintInfo.hasPermanentDelegate,
        isNonTransferable: mintInfo.isNonTransferable,
      });
    }

    const isNativeSol = params.mint === SYSTEM_PROGRAM_ID || Boolean(params.isNativeSol);
    const feeAta = isNativeSol ? this.config.feeOwner : this.resolveFeeAta(params.mint, mintInfo.tokenProgram);
    const isCardOp = isCardOperation(params.operation);
    const collectsTokenFee = this.chargesFee(params.operation, norm.extraAtaCount);

    // A fee token account's existence is only ever reported from a lookup on Solana (a positive answer
    // is reused for 60 s). A quote that collects no fee, or collects it in native SOL to the operator's
    // wallet, has no token account to look up and reports nothing.
    let feeAtaExists: boolean | undefined;
    let missingAtaCount = norm.extraAtaCount;
    const feeAccountMissing = (why: string) =>
      new GatewayHttpError(
        503,
        "FEE_ACCOUNT_MISSING",
        `This gateway's fee account for ${isNativeSol ? "SOL" : params.mint} does not exist${why}. Pay the fee in another asset or submit directly on Solana (Direct Self-Pay).`,
        { mint: params.mint, feeAta },
      );
    if (collectsTokenFee && !isNativeSol) {
      feeAtaExists = await this.lookupAccountExists(feeAta, nowMs, priority);
      if (feeAtaExists === false) {
        if (!this.config.autoCreateAtas) throw feeAccountMissing(" and it does not create token accounts (AUTO_CREATE_ATAS=false)");
        // Only an associated token account can be created at a given address.
        if (feeAta !== deriveAssociatedTokenAddress(this.config.feeOwner, params.mint, mintInfo.tokenProgram)) throw feeAccountMissing("");
        missingAtaCount += 1;
      }
    } else if (collectsTokenFee && this.config.feeOwner !== this.config.feePayer) {
      // A fee below the rent of an empty account cannot open the fee owner's wallet.
      if ((await this.lookupAccountExists(feeAta, nowMs, priority)) === false) throw feeAccountMissing("");
    }

    let ataRentLamports = 0n;
    if (missingAtaCount > 0) {
      if (mintInfo.ataSpace < 165) {
        throw new GatewayHttpError(400, "INVALID_REQUEST", "Token-account creation cannot be quoted for an asset without token accounts.");
      }
      // The accounts a swap needs created can belong to its other mint, which a quote does not name,
      // so those are priced at the largest token account the gateway funds.
      const isSwap = params.operation === "swap" || params.operation === "heavy_swap";
      const extraSpace = isSwap ? Math.max(mintInfo.ataSpace, MAX_SPONSORED_TOKEN_ACCOUNT_SPACE) : mintInfo.ataSpace;
      const feeAccounts = missingAtaCount - norm.extraAtaCount;
      ataRentLamports =
        (norm.extraAtaCount > 0 ? (await this.rentFor(extraSpace, priority)) * BigInt(norm.extraAtaCount) : 0n) +
        (feeAccounts > 0 ? await this.rentFor(mintInfo.ataSpace, priority) : 0n);
    }
    const ticketRentLamports = params.operation === "heavy_swap" ? await this.rentFor(DEFI_TICKET_SIZE, priority) : 0n;

    // Ledger accounts the settlement is the first to need are opened on the gateway's daily allowance
    // while it lasts. After that the relay that needs them pays for them, or is refused where the fee
    // does not follow the cost.
    const dueRent = sumRent(await this.notCountedYet(await this.ledgerRents(params.ledgerOpens?.accounts ?? [], priority)));
    const promised = (this.config.dailyBudgets.ledger * LEDGER_PROMISE_QUARTERS) / 4n;
    const ledgerOpenRent = (await this.hasBudget("ledger", dueRent, this.budgetDay(), promised)) ? 0n : dueRent;
    if (ledgerOpenRent > 0n && !this.feeCoversLedgerRent(params.mint)) throw this.ledgerAllowanceSpent();

    let livePrices: Record<string, { priceUsd: number; timestampMs: number }> | null = null;
    const stableSet = verifiedUsdStablecoinsForCluster(this.config.cluster);
    const customRate = this.config.mintRates[params.mint];
    const customNeedsSolUsd =
      Boolean(customRate) &&
      customRate.flatFeeAtomic === undefined &&
      customRate.tokensPerSol === undefined &&
      customRate.usdPrice !== undefined;
    const stableNeedsSolUsd = !customRate && stableSet.has(params.mint);
    const livePricedMint = !customRate && !stableSet.has(params.mint) && this.config.livePriceMints.includes(params.mint);
    const needsLivePrice =
      collectsTokenFee &&
      !isNativeSol &&
      params.mint !== WSOL_MINT &&
      this.priceOracle !== undefined &&
      (customNeedsSolUsd || stableNeedsSolUsd || livePricedMint);

    if (needsLivePrice && this.priceOracle) {
      const lookupMints = livePricedMint ? [WSOL_MINT, params.mint] : [WSOL_MINT];
      livePrices = await this.priceOracle.getUsdPrices(lookupMints);
    }

    const quote = await this.buildFinalQuote(params, mintInfo, feeAtaExists, { perByte: isCardOp ? 0n : await this.rentPerByte(priority), ataRentLamports, ticketRentLamports, ledgerOpenRent }, livePrices, nowMs, norm);
    // Nobody is quoted, and left to prove, for a relay that today's budget no longer takes.
    const part: BudgetPart = isCardOp && !collectsTokenFee ? "card" : "relay";
    const { relayTxs, maxTxs } = this.relayTxCounts(params.operation, norm.suiteId, params.isResumable, typicalProofBytesForSuite(norm.suiteId));
    const ataRent = collectsTokenFee || norm.extraAtaCount === 0 ? BigInt(quote.ataCreationRentLamports) : await this.unpaidAtaRent(norm.extraAtaCount, priority);
    const lockedRent = ataRent + BigInt(quote.escrowTicketRentLamports);
    const repaid = collectsTokenFee
      ? this.repaidByFee(params.isNativeSol ? SYSTEM_PROGRAM_ID : params.mint, relayTxs, lockedRent, BigInt(quote.quotedLamportsTotal) - BigInt(quote.amortizedLedgerRentLamports) - BigInt(quote.amortizedKemRentLamports))
      : 0n;
    const cost = costAtMost({ txFee: this.config.baseTxFeeLamports, maxTxs, rent: lockedRent + ledgerOpenRent, repaid });
    if (!(await this.hasBudget(part, cost))) throw this.dailyBudgetReached(part);
    return quote;
  }

  /** Transactions a relay takes when all goes well, and the most it sends, retries and clean-up included. */
  private relayTxCounts(operation: GatewayOperation, suiteId: number, isResumable: boolean | undefined, proofBytes: number): { relayTxs: number; maxTxs: number; resumable: boolean } {
    if (isCardOperation(operation)) return { relayTxs: 1, maxTxs: 1, resumable: false };
    const sigBytes = this.config.signerScheme === "ml-dsa-44" ? 3_734 : this.config.txVersion === 2 ? 65 : 64;
    const smallestChunk = Math.min(MAX_PROOF_CHUNK_BYTES, Math.max(512, this.config.maxTxSize - sigBytes - 300));
    const resumable = suiteId === SUITE_2IN_UNION || Boolean(isResumable);
    const relayTxs = Math.ceil(proofBytes / smallestChunk) + (resumable ? 2 : 1);
    return { relayTxs, maxTxs: relayTxs + (resumable ? RESUMABLE_RELAY_SPARE_TXS : DIRECT_RELAY_SPARE_TXS), resumable };
  }

  /** Rent of token accounts no fee pays for, at the largest size the gateway creates. */
  private async unpaidAtaRent(count: number, priority: LookupPriority = "relay"): Promise<bigint> {
    return count > 0 ? BigInt(count) * (await this.rentFor(MAX_SPONSORED_TOKEN_ACCOUNT_SPACE, priority)) : 0n;
  }

  /**
   * What a relay's fee gives back when it confirms: the quoted cost less the share kept for ledger
   * rent (`quotedCost`) on a cost-recovery gateway, the refundable rent on a subsidized one. A flat
   * fee is the operator's price for the transactions; it does not follow the rent a relay needs, so
   * that rent counts against the budget.
   */
  private repaidByFee(feeMint: string, relayTxs: number, lockedRent: bigint, quotedCost: bigint): bigint {
    const subsidized = this.config.pricingMode === "subsidized";
    if (this.isFlatPriced(feeMint)) return subsidized ? 0n : BigInt(relayTxs) * this.config.baseTxFeeLamports;
    return subsidized ? lockedRent : quotedCost;
  }

  /** Whether a fee in `mint` is worked out from what the relay costs. A subsidized relay and a flat fee do not pay for ledger rent. */
  private feeCoversLedgerRent(mint: string): boolean {
    return this.config.pricingMode !== "subsidized" && !this.isFlatPriced(mint);
  }

  private isFlatPriced(mint: string): boolean {
    return this.config.mintRates[mint]?.flatFeeAtomic !== undefined;
  }

  private ledgerAllowanceSpent(): GatewayHttpError {
    return new GatewayHttpError(
      429,
      "DAILY_BUDGET_REACHED",
      `This relay is the first to need a new ledger page, and this gateway has committed its daily budget for new ledger pages (${Number(this.config.dailyBudgets.ledger) / 1e9} SOL/day). Submit directly on Solana (Direct Self-Pay) or retry after UTC midnight.`,
      { budget: "ledger" },
    );
  }

  /**
   * SOL/USD used to convert a lamport cost into a USD-priced fee. The live oracle price is used when
   * available; when the operator also configured `solPriceUsd`, a live price further than
   * `solPriceBandBps` from it is refused, and `solPriceUsd` alone is used when the oracle has no answer.
   * Without `solPriceUsd` the band is applied against the gateway's own reference (`acceptLivePrice`).
   */
  private async resolveSolUsd(livePrices: Record<string, { priceUsd: number; timestampMs: number }> | null): Promise<{
    solUsd: number;
    timestampMs?: number;
  }> {
    const live = livePrices?.[WSOL_MINT];
    const reference = this.config.solPriceUsd;
    if (live && Number.isFinite(live.priceUsd) && live.priceUsd > 0) {
      if (reference !== undefined && reference > 0) {
        const deviationBps = (Math.abs(live.priceUsd - reference) / reference) * 10_000;
        if (deviationBps > this.config.solPriceBandBps) {
          throw new GatewayHttpError(
            503,
            "SOL_PRICE_OUT_OF_BAND",
            "The live SOL/USD price is outside this gateway's configured reference band, so fees in this mint are paused. Pay the fee in SOL, submit directly on Solana (Direct Self-Pay), or retry later.",
          );
        }
      } else {
        await this.acceptLivePrice(WSOL_MINT, live.priceUsd, "SOL_PRICE_OUT_OF_BAND");
      }
      return { solUsd: live.priceUsd, timestampMs: live.timestampMs };
    }
    if (reference !== undefined && Number.isFinite(reference) && reference > 0) return { solUsd: reference };
    throw new GatewayHttpError(
      503,
      "SOL_PRICE_UNAVAILABLE",
      "The SOL/USD price is unavailable, so fees in this mint cannot be quoted right now. Pay the fee in SOL, submit directly on Solana (Direct Self-Pay), or retry shortly.",
    );
  }

  /**
   * Whether a relay of this kind pays a fee. A cost-recovery gateway charges every Vault relay and
   * any card tap it creates a token account for. A subsidized gateway charges one thing only: the
   * rent a heavy swap's `DefiTicket` and escrow token accounts lock, because the program refunds that
   * rent to whoever settles the ticket, which need not be this gateway.
   */
  private chargesFee(operation: GatewayOperation, extraAtaCount: number): boolean {
    if (this.config.pricingMode === "subsidized") return operation === "heavy_swap";
    return !isCardOperation(operation) || extraAtaCount > 0;
  }

  /**
   * Accepts or refuses a live USD price. With no operator reference, a price is compared with one this
   * gateway accepted earlier for the same mint and refused when it is further than `solPriceBandBps`
   * from it. That reference moves to a newer accepted price at most once an hour, so a feed can move
   * the fee by one band an hour at most, however many quotes are asked for; it lapses six hours after
   * it was set. The first price is taken as it is (the oracle client bounds it to a positive value
   * below 10,000,000 USD).
   */
  private async acceptLivePrice(mint: string, priceUsd: number, code: string): Promise<void> {
    const reference = await this.state.get(`price|${mint}`);
    if (reference > 0) {
      const deviationBps = (Math.abs(priceUsd - reference) / reference) * 10_000;
      if (deviationBps > this.config.solPriceBandBps) {
        throw new GatewayHttpError(
          503,
          code,
          "A live price is further from this gateway's reference than its band allows, so fees in this mint are paused. Pay the fee in SOL, submit directly on Solana (Direct Self-Pay), or retry later.",
        );
      }
    }
    if (await this.state.add(`price-set|${mint}`, 1, 1, PRICE_REFERENCE_REFRESH_MS)) {
      await this.state.set(`price|${mint}`, priceUsd, PRICE_REFERENCE_MS);
    }
  }

  private async buildFinalQuote(
    params: QuoteRequestParams,
    mintInfo: OnChainMintInfo,
    feeAtaExists: boolean | undefined,
    rent: { perByte: bigint; ataRentLamports: bigint; ticketRentLamports: bigint; ledgerOpenRent: bigint },
    livePrices: Record<string, { priceUsd: number; timestampMs: number }> | null,
    nowMs: number,
    norm: NormalizedQuoteScope,
  ): Promise<FeeQuoteResult> {
    const { estimatedTxCount, baseFee, ledgerAmort, kemAmort, ataRent, ticketRent, totalLamports } = this.computeLamportComponents({
      operation: params.operation,
      suiteId: norm.suiteId,
      isResumable: params.isResumable,
      kemCount: norm.kemCount,
      nOut: norm.nOut,
      rentPerByte: rent.perByte,
      ataCreationRentLamports: rent.ataRentLamports,
      ticketRentLamports: rent.ticketRentLamports,
      ledgerOpenRentLamports: rent.ledgerOpenRent,
    });

    const isUsdc = params.mint === USDC_MINT_MAINNET || params.mint === USDC_MINT_DEVNET;
    const isNativeSolFee = params.mint === SYSTEM_PROGRAM_ID || Boolean(params.isNativeSol);
    const isLamportDenom = isNativeSolFee || params.mint === WSOL_MINT;
    const feeAta = isNativeSolFee ? this.config.feeOwner : this.resolveFeeAta(params.mint, mintInfo.tokenProgram);
    const feeMint = isNativeSolFee ? SYSTEM_PROGRAM_ID : params.mint;
    const expiresAtSec = Math.ceil((nowMs + this.config.quoteTtlMs) / 1_000);

    /** The quote's public form, under an id that carries and authenticates its terms. */
    const issue = (
      totalFeeAtomic: bigint,
      feeDenomination: FeeQuoteResult["feeDenomination"],
      pricingSource: FeeQuoteResult["pricingSource"],
      priceTimestampMs?: number,
    ): FeeQuoteResult => ({
      quoteId: sealQuote(this.quoteKey, {
        operation: QUOTE_OPERATIONS.indexOf(canonicalOp(params.operation)),
        suiteId: norm.suiteId,
        kemCount: norm.kemCount,
        nOut: norm.nOut,
        extraAtaCount: norm.extraAtaCount,
        resumable: params.isResumable === true || norm.suiteId === SUITE_2IN_UNION,
        createsFeeAccount: feeAtaExists === false,
        expiresAtSec,
        totalFeeAtomic,
        quotedLamportsTotal: totalLamports,
        amortizedRentLamports: ledgerAmort + kemAmort,
        ataCreationRentLamports: ataRent,
        escrowTicketRentLamports: ticketRent,
        ledgerOpenRentLamports: rent.ledgerOpenRent,
        feeMint,
      }),
      issuedAtMs: nowMs,
      expiresAtMs: expiresAtSec * 1_000,
      operation: params.operation,
      suiteId: norm.suiteId,
      estimatedTxCount,
      baseFeeLamports: baseFee.toString(),
      amortizedLedgerRentLamports: ledgerAmort.toString(),
      amortizedKemRentLamports: kemAmort.toString(),
      ataCreationRentLamports: ataRent.toString(),
      escrowTicketRentLamports: ticketRent.toString(),
      ledgerOpenRentLamports: rent.ledgerOpenRent.toString(),
      quotedLamportsTotal: totalLamports.toString(),
      feeDenomination,
      totalFeeAtomic: totalFeeAtomic.toString(),
      feeMint,
      feeAta,
      ...(feeAtaExists !== undefined ? { feeAtaExists } : {}),
      mintDecimals: mintInfo.decimals,
      tokenProgram: isNativeSolFee ? SYSTEM_PROGRAM_ID : mintInfo.tokenProgram,
      pricingMode: this.config.pricingMode,
      pricingSource,
      ...(priceTimestampMs !== undefined ? { priceTimestampMs } : {}),
      ...(mintInfo.transferFeeBps > 0 ? { transferFeeBps: mintInfo.transferFeeBps } : {}),
    });

    // What the fee has to cover. On a subsidized gateway that is only the rent a heavy swap locks and
    // the program later refunds to whoever settles (ticket, escrow and fee token accounts), unmarked-up.
    const subsidized = this.config.pricingMode === "subsidized";
    const chargedLamports = subsidized ? ticketRent + ataRent : totalLamports;
    if (!this.chargesFee(params.operation, norm.extraAtaCount)) {
      return issue(0n, isLamportDenom ? "lamports" : isUsdc ? "micro-usdc" : "atomic", "subsidized");
    }

    let netFeeAtomic: bigint;
    let feeDenomination: "lamports" | "micro-usdc" | "atomic";
    let pricingSource: FeeQuoteResult["pricingSource"];
    let priceTimestampMs: number | undefined;

    const stableSet = verifiedUsdStablecoinsForCluster(this.config.cluster);
    const customRate = this.config.mintRates[params.mint];

    if (isLamportDenom) {
      netFeeAtomic = chargedLamports;
      feeDenomination = "lamports";
      pricingSource = "native-sol";
      priceTimestampMs = nowMs;
    } else if (customRate) {
      feeDenomination = isUsdc ? "micro-usdc" : "atomic";
      pricingSource = "operator-rate";
      priceTimestampMs = nowMs;
      if (customRate.flatFeeAtomic !== undefined) {
        netFeeAtomic = BigInt(customRate.flatFeeAtomic);
      } else if (customRate.tokensPerSol !== undefined) {
        netFeeAtomic = convertLamportsToTokenAtomic(chargedLamports, customRate.tokensPerSol, mintInfo.decimals);
      } else if (customRate.usdPrice !== undefined && customRate.usdPrice > 0) {
        const { solUsd } = await this.resolveSolUsd(livePrices);
        netFeeAtomic = convertLamportsToTokenAtomic(chargedLamports, solUsd / customRate.usdPrice, mintInfo.decimals);
      } else {
        throw new GatewayHttpError(422, "UNPRICED_MINT", `Invalid operator rate entry for mint ${params.mint}.`);
      }
    } else if (stableSet.has(params.mint)) {
      const { solUsd, timestampMs } = await this.resolveSolUsd(livePrices);
      feeDenomination = isUsdc ? "micro-usdc" : "atomic";
      pricingSource = "stablecoin";
      priceTimestampMs = timestampMs ?? nowMs;
      const converted = convertLamportsToTokenAtomic(chargedLamports, solUsd, mintInfo.decimals);
      const minFloor = mintInfo.decimals === 6 ? 100n : 1n;
      netFeeAtomic = converted < minFloor ? minFloor : converted;
    } else if (this.config.livePriceMints.includes(params.mint) && livePrices?.[params.mint]) {
      const { solUsd, timestampMs } = await this.resolveSolUsd(livePrices);
      const tokUsd = livePrices[params.mint].priceUsd;
      await this.acceptLivePrice(params.mint, tokUsd, "TOKEN_PRICE_OUT_OF_BAND");
      feeDenomination = "atomic";
      pricingSource = "jupiter-price";
      priceTimestampMs = Math.min(timestampMs ?? nowMs, livePrices[params.mint].timestampMs);
      netFeeAtomic = convertLamportsToTokenAtomic(chargedLamports, solUsd / tokUsd, mintInfo.decimals);
    } else {
      throw new GatewayHttpError(
        422,
        "UNPRICED_MINT",
        `This gateway does not collect relay fees in ${params.mint}. Fees are accepted in SOL, verified USD stablecoins, and mints the operator has priced (MINT_RATES_JSON) or opted into live pricing (LIVE_PRICE_MINTS). Submit directly on Solana (Direct Self-Pay, zero gateway needed) or use a subsidized gateway.`,
        { mint: params.mint, pricingMode: this.config.pricingMode },
      );
    }

    const totalFeeAtomic =
      mintInfo.transferFeeBps > 0
        ? grossUpForToken2022Fee(netFeeAtomic, mintInfo.transferFeeBps, mintInfo.transferFeeMax)
        : netFeeAtomic;

    if (totalFeeAtomic > 0xffff_ffff_ffff_ffffn) {
      throw new GatewayHttpError(422, "UNPRICED_MINT", `At its current price, the fee in ${params.mint} is more than a token account can hold. Pay the fee in another token, or submit directly on Solana.`);
    }

    if (mintInfo.transferFeeBps > 0) {
      const t22Fee = computeToken2022TransferFee(totalFeeAtomic, mintInfo.transferFeeBps, mintInfo.transferFeeMax);
      if (totalFeeAtomic - t22Fee < netFeeAtomic) {
        throw new GatewayHttpError(422, "UNSUPPORTED_MINT", `Transfer fee on ${params.mint} prevents net fee recovery.`);
      }
    }

    return issue(totalFeeAtomic, feeDenomination, pricingSource, priceTimestampMs);
  }

  /**
   * Checks one relay against this gateway's policy (mint allow-list, fee amount and fee account) and
   * works out what it can cost the operator. Nothing is reserved here: the router verifies the proof
   * between this and `reserveRelay`, so a junk proof can neither hold budget nor use up a quote.
   *
   * A relay's cost has two outcomes. If it fails after broadcasting, the operator is out the
   * transaction fees and nothing else: token accounts, the `DefiTicket` and ledger accounts are
   * created by the settlement transaction itself, and proof-account rent is refunded. If it confirms,
   * the operator is out whatever its fee does not repay. The budget holds the larger of the two while
   * the relay runs.
   *
   * A `quoteId` must name a quote of this gateway that has not expired: any other value is an error,
   * never ignored. Without a `quoteId` the fee must meet a quote computed now in full.
   */
  async checkRelay(params: {
    operation: "spend" | "swap" | "heavy_swap" | "exit" | "card_pay" | "card_swap" | "card_reclaim";
    suiteId: number;
    isResumable?: boolean;
    quoteId?: string;
    /** What the quote is being used for (a spend's nullifier, a card tap); it cannot be used for anything else. */
    quoteUse?: string;
    feeMint?: string;
    feeDest?: string;
    feeTokenProgram?: string;
    feeAmount: bigint;
    nOut?: number;
    kemCount?: number;
    missingAtaCount?: number;
    /** Every mint the relay visibly moves (fee asset, swap source and destination). */
    assetMints?: string[];
    /** Length of the proof this relay uploads (0 for a card instruction). */
    proofBytes?: number;
    /** Ledger accounts the settlement creates. */
    ledgerOpens?: LedgerOpens;
  }): Promise<RelayTerms> {
    const scope = {
      kem: Math.max(0, Math.min(1, params.kemCount ?? 0)),
      nOut: Math.max(0, Math.min(3, params.nOut ?? 1)),
      extraAtas: Math.max(0, Math.min(4, params.missingAtaCount ?? 0)),
    };
    const isCard = isCardOperation(params.operation);

    for (const mint of new Set([...(params.assetMints ?? []), ...(params.feeMint ? [params.feeMint] : [])])) {
      this.assertMintAllowed(mint);
    }

    const subsidized = this.config.pricingMode === "subsidized";
    const charged = this.chargesFee(params.operation, scope.extraAtas);
    let priced: PricedRelay | null = null;
    if (charged) {
      if (!params.feeMint || !params.feeDest || params.feeAmount <= 0n) {
        throw new GatewayHttpError(
          402,
          "FEE_REQUIRED",
          subsidized
            ? "A heavy swap pays the rent its ticket and escrow accounts lock, because the program refunds that rent to whoever settles the ticket. Call POST /v1/quote first and include its feeMint, feeAta and totalFeeAtomic."
            : "This cost-recovery gateway requires a relayer fee in the settlement instruction. Call POST /v1/quote first and include its feeMint, feeAta, and totalFeeAtomic (or submit via Direct Self-Pay).",
        );
      }
      priced = await this.priceRelay(params, scope);
    } else if (params.quoteId !== undefined) {
      // A fee-free relay still names a live quote when it names one at all.
      this.requireQuote(params.quoteId);
    }

    const baseFee = this.config.baseTxFeeLamports;
    const proofBytes = Math.max(0, Math.floor(params.proofBytes ?? 0));
    const { relayTxs, maxTxs, resumable } = this.relayTxCounts(params.operation, params.suiteId, params.isResumable, proofBytes);
    const ataRent = priced?.ataRent ?? (await this.unpaidAtaRent(scope.extraAtas));
    const ticketRent = params.operation === "heavy_swap" ? await this.rentFor(DEFI_TICKET_SIZE) : 0n;
    const feeCoversRent = params.feeMint !== undefined && this.feeCoversLedgerRent(params.feeMint);
    // The rent in the fee pays for the accounts that leave the allowance the least to open.
    const opens = await this.ledgerRents(params.ledgerOpens?.accounts ?? []);
    const due = new Set(await this.notCountedYet(opens));
    const paidByFee = accountsPaidFor(opens, due, priced && feeCoversRent ? priced.ledgerOpenRent : 0n);
    const openRentPaid = sumRent([...paidByFee]);
    const ledgerOpens = opens.filter((o) => !paidByFee.has(o));
    if (!(await this.ledgerBudgetCovers(ledgerOpens))) throw this.ledgerRentNotCovered(feeCoversRent);
    const repaid = priced ? this.repaidByFee(params.feeMint!, relayTxs, ticketRent + ataRent, priced.quotedLamportsTotal - priced.amortizedRent) : 0n;

    const proofBufRent = proofBytes > 0 && !isCard ? await this.rentFor(PROOF_BUF_HDR + proofBytes) : 0n;
    const proofStateRent = resumable ? await this.rentFor(PROOF_STATE_SIZE) : 0n;
    return {
      part: isCard && !charged ? "card" : "relay",
      txFee: baseFee,
      maxTxs,
      rent: ataRent + ticketRent + openRentPaid,
      repaid,
      ledgerOpens,
      ledgerCredit: priced && feeCoversRent ? priced.amortizedRent : 0n,
      peakLamports:
        proofBufRent + proofStateRent + ataRent + ticketRent + sumRent(opens) + BigInt(maxTxs) * baseFee,
      proofBufRent,
      proofStateRent,
      createsFeeAccount: priced?.createsFeeAccount ?? false,
      ...(priced?.quote ? { quote: priced.quote } : {}),
    };
  }

  /**
   * Terms of a `0x0E SettleDefiEscrow` relay. It is one transaction with no fee of its own: the open's
   * fee paid for it, and the program refunds the ticket and escrow rent to this payer. A ledger page
   * it is the first to need comes out of the daily allowance.
   */
  async checkTicketSettlement(opens: LedgerOpens): Promise<RelayTerms> {
    const fee = this.config.baseTxFeeLamports;
    const ledgerOpens = await this.ledgerRents(opens.accounts);
    if (!(await this.ledgerBudgetCovers(ledgerOpens))) throw this.ledgerAllowanceSpent();
    return {
      part: "relay",
      txFee: fee,
      maxTxs: 1,
      rent: 0n,
      repaid: fee,
      ledgerOpens,
      ledgerCredit: 0n,
      peakLamports: fee + sumRent(ledgerOpens),
      proofBufRent: 0n,
      proofStateRent: 0n,
      createsFeeAccount: false,
    };
  }

  private ledgerRentNotCovered(feeCoversRent: boolean): GatewayHttpError {
    return !feeCoversRent
      ? this.ledgerAllowanceSpent()
      : new GatewayHttpError(
          422,
          "QUOTE_SCOPE_MISMATCH",
          "This relay is the first to need a new ledger page, and its quote does not include that page's rent. Request a fresh quote and rebuild the settlement from it.",
        );
  }

  /**
   * Takes a checked relay's hold on the daily budget, and claims the quote it names. A quote is used
   * for one payment: the same payment may retry on it until it expires, another one may not.
   */
  async reserveRelay(terms: RelayTerms, id: string): Promise<BudgetHold> {
    if (terms.quote) {
      const { id, use, expiresAtMs } = terms.quote;
      const claim = await claimKey(this.state, `quote|${id}`, use, Math.max(1_000, expiresAtMs - Date.now() + 60_000));
      if (claim === "other") {
        throw new GatewayHttpError(
          409,
          "QUOTE_ALREADY_USED",
          "This quote was already used for another payment. Request a fresh quote for this one.",
        );
      }
      if (claim === "unavailable") throw stateUnavailable();
    }
    try {
      return await this.hold(id, terms);
    } catch (err) {
      const ledgerSpent = err instanceof GatewayHttpError && err.code === "DAILY_BUDGET_REACHED" && err.details?.budget === "ledger";
      throw ledgerSpent ? this.ledgerRentNotCovered(terms.ledgerCredit > 0n) : err;
    }
  }

  /** The least the operator's wallet needs to run one relay of the largest usual kind (two inputs). */
  async workingBalanceLamports(priority: LookupPriority = "relay"): Promise<bigint> {
    const proof =
      (await this.rentFor(PROOF_BUF_HDR + typicalProofBytesForSuite(SUITE_2IN_UNION), priority)) + (await this.rentFor(PROOF_STATE_SIZE, priority));
    return proof + 10n * this.config.baseTxFeeLamports + OPERATOR_BALANCE_FLOOR_LAMPORTS;
  }

  /**
   * Refuses what the operator's wallet cannot carry to the end, before its first transaction. The
   * balance must cover `peakLamports`, everything else that has started but not yet left the wallet,
   * and `spare` on top; rent that is locked already is missing from the balance itself.
   */
  async claimWorkingBalance(
    peakLamports: bigint,
    readBalance: () => Promise<bigint | undefined>,
    spare = OPERATOR_BALANCE_FLOOR_LAMPORTS,
  ): Promise<WorkingBalanceClaim> {
    const period = Math.floor(Date.now() / BALANCE_CLAIM_PERIOD_MS);
    const total = `balance-claims|${period}`;
    const own = `balance-claim|${bytesToHex(crypto.getRandomValues(new Uint8Array(8)))}`;
    const ttlMs = 2 * BALANCE_CLAIM_PERIOD_MS;
    // The claim's own counter reads 1 + what is left of the claim, and changes together with the total.
    // It tells whether a change whose answer was lost was made, so none is made twice or left undone.
    let counted: number | null = 0;
    let left = 0n;
    const claim = async (lamports: bigint | null): Promise<void> => {
      const target = lamports === null ? 0 : 1 + Number(lamports);
      const move = (key: string, by: number): CounterStep =>
        by < 0 ? { op: "subtract", key, amount: -by } : { op: "add", key, amount: by, limit: Number.MAX_SAFE_INTEGER, ttlMs };
      for (let attempt = 1; ; attempt++) {
        try {
          const now: number = counted ?? (await this.state.get(own));
          // Reached, or lapsed with nothing left to give back.
          if (now === target || (now === 0 && left > 0n)) {
            counted = now;
            break;
          }
          counted = null;
          const moved = await this.state.apply([
            { op: "expect", key: own, value: now },
            move(own, target - now),
            move(total, Math.max(0, target - 1) - Math.max(0, now - 1)),
          ]);
          if (moved) counted = target;
          else if (attempt >= STATE_CHANGE_ATTEMPTS) throw stateUnavailable();
        } catch (err) {
          if (attempt >= STATE_CHANGE_ATTEMPTS) throw err;
          await new Promise((resolve) => setTimeout(resolve, 25 * 2 ** attempt));
        }
      }
      left = lamports ?? 0n;
    };
    try {
      await claim(peakLamports);
      // Read in this order, rent that another relay locks in between is missing from the balance or counted twice, never overlooked.
      const claimed = await this.claimedBalanceLamports(period);
      const balance = await readBalance();
      if (balance !== undefined) {
        if (balance < peakLamports + spare) {
          throw new GatewayHttpError(
            503,
            "OPERATOR_BALANCE_LOW",
            "This gateway's operator wallet does not hold enough SOL to carry this relay right now. Retry shortly, use another gateway, or submit directly on Solana (Direct Self-Pay).",
          );
        }
        if (balance < claimed + spare) {
          throw new GatewayHttpError(503, "SLOTS_BUSY", "Other relays are using this gateway's working balance; retry in a few seconds.");
        }
      }
    } catch (err) {
      await claim(null).catch(() => {});
      throw err;
    }
    return {
      locked: (lamports) => claim(lamports < left ? left - lamports : 0n),
      extend: (lamports) => claim(left + lamports),
      release: () => claim(null),
    };
  }

  /** What running relays and upkeep still have to take out of the operator's wallet. */
  async claimedBalanceLamports(period = Math.floor(Date.now() / BALANCE_CLAIM_PERIOD_MS)): Promise<bigint> {
    const claimed = (await this.state.get(`balance-claims|${period}`)) + (await this.state.get(`balance-claims|${period - 1}`));
    return BigInt(Math.trunc(claimed));
  }

  /** A stable name for `value` that only this gateway can connect to it, for keys in shared state. */
  pseudonym(value: string): string {
    return bytesToHex(hmac(sha256, this.quoteKey, new TextEncoder().encode(`client|${value}`)).slice(0, 16));
  }

  /** The terms of a quote this gateway issued and that is still valid, or `422 QUOTE_EXPIRED`. */
  private requireQuote(quoteId: string): OpenedQuote {
    const terms = openQuote(this.quoteKey, quoteId);
    if (!terms || terms.expiresAtSec * 1_000 <= Date.now()) {
      throw new GatewayHttpError(
        422,
        "QUOTE_EXPIRED",
        "This quoteId is unknown or has expired. Request a fresh quote with POST /v1/quote and build the settlement from it.",
      );
    }
    return terms;
  }

  /** Checks a fee-paying relay against its quote (named by `quoteId`, or computed now). */
  private async priceRelay(
    params: {
      operation: GatewayOperation;
      suiteId: number;
      isResumable?: boolean;
      quoteId?: string;
      quoteUse?: string;
      feeMint?: string;
      feeDest?: string;
      feeTokenProgram?: string;
      feeAmount: bigint;
      ledgerOpens?: LedgerOpens;
    },
    scope: { kem: number; nOut: number; extraAtas: number },
  ): Promise<PricedRelay> {
    const feeMint = params.feeMint!;
    const feeDest = params.feeDest!;
    const isNativeSolFee = feeMint === SYSTEM_PROGRAM_ID;
    const wrongFeeAccount = (expected: string) =>
      new GatewayHttpError(
        422,
        "INVALID_FEE_ACCOUNT",
        `Fee destination ${feeDest} does not match this gateway's fee account ${expected} for ${feeMint}.`,
      );

    if (params.quoteId !== undefined) {
      const terms = this.requireQuote(params.quoteId);
      const quotedOp = QUOTE_OPERATIONS[terms.operation];
      const op = canonicalOp(params.operation);
      if (quotedOp !== op && !(quotedOp === "spend" && op === "exit")) {
        throw new GatewayHttpError(
          422,
          "QUOTE_OPERATION_MISMATCH",
          `This quote was issued for "${quotedOp}", not "${params.operation}". Request a fresh quote.`,
        );
      }
      if (terms.suiteId !== params.suiteId) {
        throw new GatewayHttpError(
          422,
          "QUOTE_SCOPE_MISMATCH",
          `This quote was issued for suiteId=${terms.suiteId}, not suiteId=${params.suiteId}. Request a fresh quote.`,
        );
      }
      if (!terms.isForMint(feeMint)) {
        throw new GatewayHttpError(422, "QUOTE_MINT_MISMATCH", `This quote was not issued for a fee in ${feeMint}. Request a fresh quote.`);
      }
      if (terms.kemCount < scope.kem || terms.nOut < scope.nOut || terms.extraAtaCount < scope.extraAtas) {
        throw new GatewayHttpError(
          422,
          "QUOTE_SCOPE_MISMATCH",
          `This quote does not cover the relay's scope (kem=${scope.kem}, nOut=${scope.nOut}, extraAtas=${scope.extraAtas}).`,
        );
      }
      if (params.isResumable && !terms.resumable) {
        throw new GatewayHttpError(
          422,
          "QUOTE_SCOPE_MISMATCH",
          "This quote did not include 2-stage resumable verification overhead. Re-quote with isResumable=true.",
        );
      }
      const expectedFeeDest = isNativeSolFee ? this.config.feeOwner : this.resolveFeeAta(feeMint, params.feeTokenProgram);
      if (feeDest !== expectedFeeDest) throw wrongFeeAccount(expectedFeeDest);
      if (params.feeAmount < terms.totalFeeAtomic) {
        throw new GatewayHttpError(
          402,
          "INSUFFICIENT_FEE",
          `Settlement fee ${params.feeAmount} is below quoted minimum ${terms.totalFeeAtomic} for ${feeMint}.`,
        );
      }
      return {
        quotedLamportsTotal: terms.quotedLamportsTotal,
        amortizedRent: terms.amortizedRentLamports,
        ataRent: terms.ataCreationRentLamports,
        ticketRent: terms.escrowTicketRentLamports,
        ledgerOpenRent: terms.ledgerOpenRentLamports,
        createsFeeAccount: terms.createsFeeAccount,
        ...(params.quoteUse !== undefined
          ? { quote: { id: params.quoteId, use: params.quoteUse, expiresAtMs: terms.expiresAtSec * 1_000 } }
          : {}),
      };
    }

    const live = await this.quoteAsync(
      {
        operation: params.operation,
        mint: feeMint,
        isNativeSol: isNativeSolFee,
        isResumable: params.isResumable,
        suiteId: params.suiteId,
        kemCount: scope.kem,
        nOut: scope.nOut as 0 | 1 | 2 | 3,
        extraAtaCount: scope.extraAtas,
        ledgerOpens: params.ledgerOpens,
      },
      Date.now(),
      "relay",
    );
    if (feeDest !== live.feeAta) throw wrongFeeAccount(live.feeAta);
    const minRequired = BigInt(live.totalFeeAtomic);
    if (params.feeAmount < minRequired) {
      throw new GatewayHttpError(
        402,
        "INSUFFICIENT_FEE",
        `Settlement fee ${params.feeAmount} is below the required ${minRequired} atomic units of ${feeMint}. Call POST /v1/quote and send its quoteId with the relay, so the price you built the settlement from is the one that is checked.`,
      );
    }
    return {
      quotedLamportsTotal: BigInt(live.quotedLamportsTotal),
      amortizedRent: BigInt(live.amortizedLedgerRentLamports) + BigInt(live.amortizedKemRentLamports),
      ataRent: BigInt(live.ataCreationRentLamports),
      ticketRent: BigInt(live.escrowTicketRentLamports),
      ledgerOpenRent: BigInt(live.ledgerOpenRentLamports),
      createsFeeAccount: live.feeAtaExists === false,
    };
  }
}

/** The shared store cannot hold another key: nothing is relayed without its lock or its budget. */
export function stateUnavailable(): GatewayHttpError {
  return new GatewayHttpError(503, "GATEWAY_BUSY", "This gateway is tracking as many relays as it can hold; retry shortly or submit directly on Solana (Direct Self-Pay).");
}
