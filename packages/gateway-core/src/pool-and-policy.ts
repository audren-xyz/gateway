/**
 * `ProofBuf` slot allocator, multi-asset fee quoter, and the rules that decide what the operator
 * pays for in `audren-gateway/v1`.
 */

import { hmac } from "@noble/hashes/hmac.js";
import { sha256 } from "@noble/hashes/sha2.js";
import {
  bytesToHex,
  DEFI_TICKET_SIZE,
  IMT_SHARD_SIZE,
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
  netAtLanding,
  netOfToken2022Fee,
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
import { clientNetworks, isPubkeyString, LruMap, MAX_PROOF_CHUNK_BYTES } from "./bounds.js";
import { claimKey, InMemoryCounterStore, readCounters, type CounterStep, type GatewayCounterStore } from "./counter-store.js";
import { GatewayHttpError } from "./errors.js";
import { tokenAccountRefusal } from "./instruction-auth.js";
import type { LedgerAccount, LedgerOpens } from "./ledger-rent.js";
import { gatewayQuoteKey, openQuote, sealQuote, type OpenedQuote } from "./quote-token.js";
import { renewWhileRunning, SLOT_LEASE_MS } from "./leases.js";
import { feeAccountUnusable } from "./settlement-accounts.js";
import { SharedReads } from "./shared-reads.js";

/** Largest token account the gateway ever funds (Token-2022 with TransferFeeAmount and TransferHookAccount). */
const MAX_SPONSORED_TOKEN_ACCOUNT_SPACE = 187;
const RATE_LIMIT_WINDOW_MS = 60_000;
/** A whole IPv6 /48 (65,536 /64 networks) may use this many times one client's per-minute units. */
const RATE_LIMIT_SITE_FACTOR = 8;
/** Buckets the /64 networks of one /48 are spread over, so that one allocation cannot fill the rate table. */
const RATE_LIMIT_SITE_BUCKETS = 32;
/** Buckets for clients that arrive while the rate table is full, shared by the networks that fall in the same one. */
const RATE_LIMIT_OVERFLOW_BUCKETS = 4_096;
/**
 * Mints a public quote may name that the gateway knows nothing about cost it Solana RPC calls. This is
 * how many of them it looks up in a minute, for everyone and for one client network (narrowest first).
 */
const UNKNOWN_MINT_LOOKUPS_PER_MINUTE = 100;
const UNKNOWN_MINT_LOOKUPS_PER_CLIENT = [20, 30, 40];
const MINT_LOOKUP_BUCKETS = 1_024;
/** How long a public quote reuses a mint it has just read, and an answer that a fee account does not exist. */
const PUBLIC_READ_REUSE_MS = 5_000;
/** How long a live price stays the reference that later prices of the same mint are compared with. */
const PRICE_REFERENCE_MS = 6 * 3_600_000;
/** The reference moves to a newer accepted price at most this often, so many small steps cannot walk it. */
const PRICE_REFERENCE_REFRESH_MS = 3_600_000;
const BUDGET_TTL_MS = 48 * 3_600_000;
/** Left in the operator's wallet after a relay has everything it needs: its fees and those of maintenance. */
const OPERATOR_BALANCE_FLOOR_LAMPORTS = 5_000_000n;
/**
 * Claims on the operator's balance are counted by the window of time in which they run out. A running relay
 * keeps moving its claim on; that of one that was cut off is gone after one to two windows.
 */
const BALANCE_WINDOW_MS = 30_000;
/** Windows after the current one in which a renewed claim runs out, and one of a payment that was sent and may still land. */
const BALANCE_LEASE_WINDOWS = 1;
const BALANCE_SENT_WINDOWS = 5;
const BALANCE_CLAIMS = "balance-claims";
/** Longer than any claim lasts without being renewed. */
const BALANCE_CLAIM_TTL_MS = (BALANCE_SENT_WINDOWS + 5) * BALANCE_WINDOW_MS;
/** A claim's own counter holds its amount and, in this many values, its window. */
const BALANCE_WINDOW_TAGS = 64;
/** What a look at one of the gateway's fee accounts finds, unless it is a reason why the account cannot be paid. */
const FEE_ACCOUNT_USABLE = "usable";
const FEE_ACCOUNT_ABSENT = "does not exist";
/** Set when a relay was refused because rent the operator fronted is still locked on Solana. */
const SWEEP_WANTED = "sweep-wanted";
/** Added to the number of relays that need a ledger account once one of them has opened it: its rent is spent. */
const LEDGER_ACCOUNT_OPENED = 2 ** 49;
/** How often a change to the shared state is worked out again after another instance changed the same counters first. */
const STATE_CHANGE_ATTEMPTS = 5;
/** And how much more often one that counts failures is: as many as one network can have open relays. */
const FAILURE_COUNT_ATTEMPTS = 24;
const SHARE_ADVICE = "Submit directly on Solana (Direct Self-Pay) or retry after UTC midnight.";
/**
 * Quotes promise free ledger accounts only up to this much, in quarters, of what relays may use of the day's
 * ledger budget (`ledgerBudgetFor`). The last quarter of it keeps the promises of quotes that were already given.
 */
const LEDGER_PROMISE_QUARTERS = 3n;
/** Free taps one Spending Card gets per UTC day; beyond them the Card's holder pays the network fee. */
export const FREE_CARD_TAPS_PER_DAY = 100;
/** After a relay fails with operator fees already spent, its note, ticket or Card waits this long. */
export const FAILED_RELAY_COOLDOWN_MS = 60_000;
/** Longest wait after repeated paid-for failures of one note, ticket, Card or client. */
export const MAX_FAILURE_COOLDOWN_MS = 3_600_000;
/** Failures are forgotten together, once this long passed without another one: somebody who keeps failing now and then keeps waiting. */
const FAILURE_MEMORY_MS = 6 * 3_600_000;
/**
 * Open relays are counted by the window of time they began in, and those of the last three windows are open. So
 * one the gateway never learns the end of counts for 10 to 15 minutes: longer than a relay runs, or than its
 * transactions stay valid.
 */
const OPEN_RELAY_WINDOW_MS = 300_000;
const OPEN_RELAY_WINDOWS = 3;
/**
 * What the holder of one network may take of what everyone shares, narrowest network first (an IPv4
 * address or an IPv6 /64, then its /56 and its /48). A wider network may belong to one customer or to many,
 * so it gets more, but never everything.
 */
const NETWORK_LIMITS = [
  /** `budgetShare`: divisor of each part of the daily budget. `openRelays`: relays running, or ended without the gateway learning how. */
  { freeFailures: 2, budgetShare: 4n, openRelays: 8 },
  { freeFailures: 6, budgetShare: 3n, openRelays: 12 },
  { freeFailures: 16, budgetShare: 2n, openRelays: 24 },
] as const;
/**
 * A sponsored token account can be closed by its owner, who keeps the rent. So the rent the operator gives
 * away is held to this share of a part of the daily budget, and one client or Card to a share of that.
 */
const SPONSORED_RENT_SHARE = 4n;
const SPONSORED_RENT_SHARE_PER_CARD = 4n;
/** Transactions held for beyond the ones a successful relay sends: account cleanup after a failure, one settlement retry, and one fold of pending nullifiers. */
const DIRECT_RELAY_SPARE_TXS = 3;
const RESUMABLE_RELAY_SPARE_TXS = 4;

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
  /** Whom the slot is lent to, when the gateway knows. */
  client?: string;
}

/** A card relay's slot, to be given back with `releaseCard`. */
export interface CardLease {
  expiresAtMs: number;
  client?: string;
}

/** Of several slots one client may hold three quarters, so that at least one is always left for others. */
const slotsPerClient = (slots: number): number => Math.max(1, Math.floor((slots * 3) / 4));

const heldBy = (leases: Iterable<{ client?: string }>, client: string): number => {
  let held = 0;
  for (const lease of leases) if (lease.client === client) held += 1;
  return held;
};

function randomSessionId(): number {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return (arr[0] | 1) >>> 0;
}

/**
 * Concurrency-bounded transient `ProofBuf` PDA nonce allocator (`["audren2_pbuf", feePayer, nonce_u64]`).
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
  private readonly cardLeases = new Set<CardLease>();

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
    // A running relay renews its slot, so a slot is never handed out twice, and one that was cut off gives it back soon.
    this.ttlMs = opts.ttlMs ?? SLOT_LEASE_MS;
  }

  /**
   * Lends a card relay slot, or answers `null` when all of them, or all that `client` may hold, are in
   * use. Like a proof slot it comes back by itself unless it is renewed.
   */
  leaseCard(client?: string, nowMs = Date.now()): CardLease | null {
    for (const lease of this.cardLeases) if (lease.expiresAtMs <= nowMs) this.cardLeases.delete(lease);
    if (this.cardLeases.size >= this.maxConcurrentCard) return null;
    if (client !== undefined && heldBy(this.cardLeases, client) >= slotsPerClient(this.maxConcurrentCard)) return null;
    const lease: CardLease = { expiresAtMs: nowMs + this.ttlMs, ...(client !== undefined ? { client } : {}) };
    this.cardLeases.add(lease);
    return lease;
  }

  /** Lends a card slot for as long again, unless it was given back. */
  renewCard(lease: CardLease, nowMs = Date.now()): void {
    lease.expiresAtMs = nowMs + this.ttlMs;
  }

  /** Takes a card relay slot; `false` when `maxConcurrentCard` relays are already in flight. */
  acquireCard(): boolean {
    return this.leaseCard() !== null;
  }

  /** Gives back a card relay slot: the one of `lease`, or the one lent first. */
  releaseCard(lease?: CardLease): void {
    const [first] = this.cardLeases;
    const ended = lease ?? first;
    if (ended) this.cardLeases.delete(ended);
  }

  totalCount(): number {
    return this.maxConcurrent;
  }

  availableCount(nowMs = Date.now()): number {
    this.evictExpired(nowMs);
    return this.maxConcurrent - this.leases.size;
  }

  acquire(nowMs = Date.now(), client?: string): ProofBufLease | null {
    this.evictExpired(nowMs);
    if (client !== undefined && heldBy(this.leases.values(), client) >= slotsPerClient(this.maxConcurrent)) return null;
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
          ...(client !== undefined ? { client } : {}),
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
  /** Rent of the `DefiTicket` a `heavy_swap` opens. It is paid to whoever settles or cancels the ticket, so the opener charges it in full. */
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
  /** What of the fee reaches the operator when the relay settles, and what of it did at the transfer fee the quote was worked out with. */
  netFee: ReturnType<typeof netAtLanding>;
  quotedNetFeeAtomic: bigint;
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
  /**
   * Set when the fee's token starts to keep another transfer fee about now: `repaid` and `ledgerCredit`, in
   * lamports, of a payment that lands before the slot where that happens, and of one that lands from it on.
   * The two above are what is certain either way.
   */
  feeChange?: { slot: number; before: FeeCredit; after: FeeCredit };
}

/** What a relay's fee brings in, in lamports. */
export interface FeeCredit {
  repaid: number;
  ledgerCredit: number;
}

/** For whom a relay runs, as far as what it takes from everyone is counted. */
export interface RelayedFor {
  client?: RelayClient;
  /** The route it came in by: failures and open relays of a client are counted for each. */
  route: string;
  /** Address of the Card that pays. */
  card?: string;
  /** The note, ticket or Card that has to wait if it fails. */
  subjects: readonly string[];
}

/** What a relay may cost the operator, and what it needs while it runs. */
export interface RelayTerms extends HoldTerms {
  /** The part of `rent` the operator gives away: that of token accounts whose owner can close them and keep it. */
  sponsoredRent?: bigint;
  /**
   * Rent of the ledger space this relay takes up and no fee pays for: its share of the pages it writes to, and
   * all of `newShards`. The pages serve everyone, whoever has to open one; this is what the client itself uses
   * of them.
   */
  ledgerUse?: bigint;
  /** The shards among it that nobody has opened yet, and that this relay opens unless another one gets there first. */
  newShards?: LedgerRent[];
  /** Most lamports the relay takes out of the operator's wallet at one moment, refunded rent included. */
  peakLamports: bigint;
  /** Parts of the peak that leave the wallet before the settlement and come back with it. */
  proofBufRent: bigint;
  proofStateRent: bigint;
  /** Whether the fee was priced to include creating the gateway's own fee token account. */
  createsFeeAccount: boolean;
  quote?: { id: string; use: string; expiresAtMs: number };
}

/** How much of a counter that went up with a hold stays counted once the hold has ended. */
type ChargeKept =
  /** What the relay cost in the end. */
  | "cost"
  /** All of it if the relay confirmed, nothing otherwise. */
  | "if_confirmed"
  /** All of it unless nothing was sent. */
  | "if_sent"
  /** Nothing: it counts what is running. */
  | "nothing";

/** A counter that goes up and down with a hold, in the same step. */
export interface HoldCharge {
  key: string;
  amount: number;
  kept: ChargeKept;
  /** The part of `amount` that is rent of ledger accounts, by address: it is only kept for those the relay itself opened. */
  opens?: Record<string, number>;
}

/** A share of something that everyone uses, which one client or one Card may not exceed. */
export interface HoldLimit extends HoldCharge {
  /** How high the counter may go. When other counters decide that, it is worked out from what `given` reads. */
  limit: number | ((given: readonly number[]) => number);
  /** Those counters. None of them can go up between the look at them and the hold. */
  given?: readonly string[];
  ttlMs: number;
  refusal: () => GatewayHttpError;
}

/** Who has to wait when a relay fails after the operator paid for it, and after how many failures. */
export interface FailureWait {
  key: string;
  free: number;
}

/** A client's networks as the shared state knows them: by pseudonym, narrowest first. */
export interface RelayClient {
  networks: string[];
}

/** Lamports held against the daily budget of `budgetDay` until the outcome is known. */
export interface BudgetHold extends HoldTerms {
  id: string;
  /** The most it can cost, whatever its outcome. */
  lamports: bigint;
  ledgerOpens: { address: string; lamports: bigint }[];
  /** The ones among them that the settlement which confirmed opened itself, once that is known: only their rent was spent. Absent when nobody can tell. */
  opened?: string[];
  /** UTC date of the budget everything about this hold is counted in. */
  budgetDay: string;
  /** What else was counted with this hold and ends with it. */
  charges?: HoldCharge[];
  /** Who waits if the relay fails. */
  waits?: FailureWait[];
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
/**
 * Whether the token accounts a relay creates cost nothing: `0x05 ExecViaEscrowMasp` closes both escrow
 * accounts in the transaction that opens them and pays their rent back to its payer, and if it fails they
 * were never opened. The escrow and the ticket of a two-step swap are different: that rent goes to whoever
 * settles the ticket or cancels it, so the fee of the `0x0D` that opens it pays for it.
 */
const returnsEscrowRent = (operation: GatewayOperation): boolean => operation === "swap";

/**
 * Whether the fee of a two-step swap still pays the `lockedRent` when only `least` of it arrives, as after a token's transfer
 * fee went up. It is worth `lamports` when `quotedNet` arrives. The swap's owner can take that rent by cancelling the swap.
 */
const paysLockedRent = (least: bigint, quotedNet: bigint, lamports: bigint, lockedRent: bigint): boolean => lamports * least >= lockedRent * quotedNet;

const balanceWindow = (nowMs = Date.now()): number => Math.floor(nowMs / BALANCE_WINDOW_MS);
/**
 * The counters of `count` windows of time from `first` on, and of the one after them: the clock can move on
 * by one before a shared store carries out what was worked out here. Everything that looks at several
 * windows reads these, all in one call.
 */
const windowKeys = (prefix: string, first: number, count: number): string[] => Array.from({ length: count + 1 }, (_, i) => `${prefix}|${first + i}`);
const balanceClaimsKey = (window: number): string => `${BALANCE_CLAIMS}|${window}`;
const balanceClaimKey = (id: string): string => `balance-claim|${id}`;
/** Replaces what a counter reads, and starts its lifetime again. */
const replaceCounter = (key: string, from: number, to: number, ttlMs: number): CounterStep[] => [
  { op: "expect", key, value: from },
  { op: "subtract", key, amount: from },
  { op: "add", key, amount: to, limit: to, ttlMs },
];
/** Holds only while a counter reads `value` or less. */
const atMost = (key: string, value: number): CounterStep => ({ op: "add", key, amount: 0, limit: value, ttlMs: 1 });
const waitKey = (key: string): string => `wait|${key}`;
const failuresKey = (key: string): string => `fails|${key}`;
const costIfFailed = (t: Pick<HoldTerms, "maxTxs" | "txFee">): bigint => BigInt(t.maxTxs) * t.txFee;
function costIfConfirmed(t: Pick<HoldTerms, "txFee" | "rent" | "repaid">, txs: number): bigint {
  const spent = BigInt(txs) * t.txFee + t.rent;
  return spent > t.repaid ? spent - t.repaid : 0n;
}
/** The most something can cost, whatever its outcome. */
function costAtMost(t: Pick<HoldTerms, "txFee" | "maxTxs" | "rent" | "repaid">): bigint {
  const failed = costIfFailed(t);
  const confirmed = costIfConfirmed(t, t.maxTxs);
  return failed > confirmed ? failed : confirmed;
}

/** `limits` with those that depend on other counters worked out from what these read now, in the same order. */
function withLimits(limits: readonly HoldLimit[], given: readonly number[]): (HoldLimit & { limit: number })[] {
  let at = 0;
  return limits.map((l) => {
    const own = given.slice(at, (at += l.given?.length ?? 0));
    return { ...l, limit: typeof l.limit === "number" ? l.limit : l.limit(own) };
  });
}

/** The hold of a payment that has confirmed, with what only that tells: the slot it landed in, and the ledger accounts it opened itself. */
export function landedHold(h: BudgetHold, landed: { slot?: number; opens?: string[] }): BudgetHold {
  const { slot, opens } = landed;
  const credit = h.feeChange && slot !== undefined ? (slot < h.feeChange.slot ? h.feeChange.before : h.feeChange.after) : undefined;
  return {
    ...h,
    ...(credit ? { repaid: BigInt(credit.repaid), ledgerCredit: BigInt(credit.ledgerCredit) } : {}),
    ...(opens ? { opened: opens } : {}),
  };
}

/** A claim on the operator's balance until what it stands for has left the wallet. */
export interface WorkingBalanceClaim {
  /** `lamports` of the claim have left the wallet, so its balance now shows them. */
  locked(lamports: bigint): Promise<void>;
  /** The relay needs `lamports` more than was claimed. Throws, like the claim itself, when the wallet cannot carry it. */
  extend(lamports: bigint): Promise<void>;
  /** The payment was sent and its outcome is not known: what is left stays claimed until it can no longer land. */
  leave(): Promise<void>;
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
  /** Units used this minute, by bucket, by clients that arrived while the rate table was full. */
  private readonly rateOverflow = { window: -1, used: new Float64Array(RATE_LIMIT_OVERFLOW_BUCKETS) };
  /** Fee accounts that were found usable, by address, with the time of the lookup (they are read again after 60 s). */
  private readonly seenAccounts = new LruMap<string, number>(256);
  /** Lookups of mints the gateway does not know, this minute. Its keys are few, so nobody can fill it. */
  private readonly mintLookups = new InMemoryCounterStore({ maxKeys: 8 * MINT_LOOKUP_BUCKETS });
  /** Reads for public quotes. A relay the operator pays for makes its own. */
  private readonly publicAccounts = new SharedReads<string>({ capacity: 256, freshMs: (state) => (state === FEE_ACCOUNT_USABLE ? 0 : PUBLIC_READ_REUSE_MS), failureMs: 1_000 });
  private readonly publicMints = new SharedReads<OnChainMintInfo>({ capacity: 512, freshMs: () => PUBLIC_READ_REUSE_MS, failureMs: 1_000 });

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
      corsOrigins: [...(cfg.corsOrigins ?? ["*"])],
      autoCreateAtas: cfg.autoCreateAtas ?? true,
      maxTxSize: cfg.maxTxSize ?? 4_096,
      signerScheme: cfg.signerScheme ?? "ed25519",
      txVersion: cfg.txVersion ?? (cfg.signerScheme === "ml-dsa-44" ? 2 : 1),
      configBlockers: [
        ...(cfg.configBlockers ?? []),
        ...mintRates.problems,
        ...(cfg.corsOrigins?.length === 0 ? ["CORS_ORIGINS names no origin, so every browser is refused. List the origins to allow, or use * for all."] : []),
      ],
    };
  }

  /**
   * Charges `cost` units to the client for the current minute. An IPv4 address has one bucket. An
   * IPv6 client is charged twice: to its /48, which may use `RATE_LIMIT_SITE_FACTOR` times one
   * client's units, and to one of `RATE_LIMIT_SITE_BUCKETS` buckets its /64 falls in, so that neither the
   * units nor the table entries of one allocation grow with the number of /64s it rotates through.
   *
   * When the table cannot take another key, the client is charged to a bucket picked by a keyed hash of its
   * /48 or IPv4 /24 from a fixed number of them. A full table costs latecomers the room they would have had
   * for themselves, never their access: one network can use up only its own bucket.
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
      const own = siteResult === "ok" ? await charge(`rate|${site}|${this.bucketOf(clientKey, RATE_LIMIT_SITE_BUCKETS)}|${window}`, perClient) : "full";
      if (own === "ok") return true;
      if (siteResult === "ok") await this.rateCounters.subtract(siteKey, units);
      return own === "full" ? this.chargeRateOverflow(site, units, window) : false;
    }
    const own = await charge(`rate|${clientKey}|${window}`, perClient);
    if (own === "ok") return true;
    return own === "full" ? this.chargeRateOverflow(clientKey.replace(/^(v4:\d+\.\d+\.\d+)\.\d+$/, "$1"), units, window) : false;
  }

  private chargeRateOverflow(network: string, units: number, window: number): boolean {
    const { rateOverflow } = this;
    if (rateOverflow.window !== window) {
      rateOverflow.window = window;
      rateOverflow.used.fill(0);
    }
    const bucket = this.bucketOf(network, RATE_LIMIT_OVERFLOW_BUCKETS);
    if (rateOverflow.used[bucket] + units > this.config.maxRequestsPerMinute) return false;
    rateOverflow.used[bucket] += units;
    return true;
  }

  /** One of `buckets`, always the same for `value`, and which one only this gateway can tell. */
  private bucketOf(value: string, buckets: number): number {
    return Number.parseInt(this.pseudonym(value).slice(0, 8), 16) % buckets;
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
    // A heavy swap opens a `DefiTicket` funded by the relay's fee payer. The program pays that rent to whoever
    // settles or cancels the ticket, which its owner can do at any time, so it is charged here and never assumed to come back.
    const ticketRent = params.operation === "heavy_swap" ? params.ticketRentLamports : 0n;
    const sub = baseFee + ledgerAmort + kemAmort + ataRent + ticketRent;
    const withMargin = (sub * BigInt(10_000 + this.config.marginBps)) / 10_000n;
    // No discount goes into rent that others can take.
    const lockedRent = ataRent + ticketRent;
    const totalLamports = (withMargin < lockedRent ? lockedRent : withMargin) + (params.ledgerOpenRentLamports ?? 0n);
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
  private async ledgerBudgetCovers(opens: readonly LedgerRent[], lamports = 0n, day = this.budgetDay(), part: BudgetPart = "relay"): Promise<boolean> {
    const key = `budget|ledger|${day}`;
    for (let attempt = 0; attempt < STATE_CHANGE_ATTEMPTS; attempt++) {
      const counted = await this.state.get(key);
      if (await this.hasBudget("ledger", lamports + sumRent((await this.ledgerStanding(opens, day)).due), day, this.ledgerBudgetFor(part))) return true;
      if ((await this.state.get(key)) === counted) return false;
    }
    return true;
  }

  /**
   * How much of the day's ledger budget may be used by the accounts that a relay, or upkeep (whose holds are
   * part of that budget themselves), needs opened. Relays leave the rent of one page: without it the refund
   * of an expired swap would have to wait for the next day when the page it writes to does not exist.
   */
  private ledgerBudgetFor(part: BudgetPart): bigint {
    const budget = this.config.dailyBudgets.ledger;
    const quarter = budget / 4n;
    return part === "ledger" || quarter < BigInt(LEAF_PAGE_SIZE + 128) * BigInt(this.config.lamportsPerByte) ? budget : budget - quarter;
  }

  private addToBudget(part: BudgetPart, lamports: bigint, budgetDay: string, limit = Number(this.config.dailyBudgets[part])): CounterStep {
    return { op: "add", key: `budget|${part}|${budgetDay}`, amount: Number(lamports), limit, ttlMs: BUDGET_TTL_MS };
  }

  /**
   * Holds the most `terms` can cost against today's budget, and with it the rent of every ledger
   * account it opens that no other hold counts yet, and what `counted.limits` say. All of it is held in
   * one step or none is: a part of the budget without room throws `429 DAILY_BUDGET_REACHED`, a limit
   * without room its own refusal. If the hold ends as `failed`, each of `counted.waits` has to wait.
   * `counted.day` is the UTC date that `counted.limits` were worked out for. `counted.listed` is called with
   * the hold before any of it is counted: whoever keeps a copy stores it then, because what is counted and
   * recorded nowhere could never be given back.
   */
  async hold(
    id: string,
    terms: HoldTerms,
    counted: { limits?: readonly HoldLimit[]; waits?: readonly FailureWait[]; day?: string; listed?: (held: BudgetHold) => Promise<void> } = {},
  ): Promise<BudgetHold> {
    const { part, txFee, maxTxs, rent, repaid, ledgerCredit, feeChange } = terms;
    const limits = (counted.limits ?? []).filter((l) => l.amount > 0);
    const budgetDay = counted.day ?? this.budgetDay();
    const held: BudgetHold = {
      id, part, txFee, maxTxs, rent, repaid, ledgerCredit, budgetDay,
      lamports: costAtMost(terms),
      ledgerOpens: terms.ledgerOpens.map(({ address, lamports }) => {
        if (address === null) throw new Error("A hold names every ledger account it opens.");
        return { address, lamports };
      }),
      ...(limits.length > 0 ? { charges: limits.map(({ key, amount, kept, opens }) => ({ key, amount, kept, ...(opens ? { opens } : {}) })) } : {}),
      ...(counted.waits?.length ? { waits: [...counted.waits] } : {}),
      ...(feeChange ? { feeChange } : {}),
    };
    const key = holdKey(id);
    const opens = 1 + held.ledgerOpens.length;
    const given = limits.flatMap((l) => l.given ?? []);
    await counted.listed?.(held);
    try {
      for (let attempt = 0; attempt < STATE_CHANGE_ATTEMPTS; attempt++) {
        const read = await readCounters(this.state, [...held.ledgerOpens.map((o) => opensKey(budgetDay, o.address)), ...given]);
        const givenNow = read.slice(held.ledgerOpens.length);
        const applied = await this.state.apply([
          { op: "expect", key, value: 0 },
          { op: "add", key, amount: opens, limit: opens, ttlMs: BUDGET_TTL_MS },
          this.addToBudget(part, held.lamports, budgetDay),
          ...given.map((other, i) => atMost(other, givenNow[i])),
          ...withLimits(limits, givenNow).map((l): CounterStep => ({ op: "add", key: l.key, amount: l.amount, limit: l.limit, ttlMs: l.ttlMs })),
          ...this.joinLedgerAccounts(held.ledgerOpens, read, budgetDay, part),
        ]);
        // A hold that is there already was taken by this very step, whose first answer was lost.
        if (applied || (await this.state.get(key)) !== 0) return held;
        if (!(await this.hasBudget(part, held.lamports, budgetDay))) throw this.dailyBudgetReached(part);
        if (!(await this.ledgerBudgetCovers(held.ledgerOpens, part === "ledger" ? held.lamports : 0n, budgetDay, part))) throw this.dailyBudgetReached("ledger");
        const refusal = await this.refusalOf(withLimits(limits, givenNow));
        if (refusal) throw refusal;
      }
    } catch (err) {
      // Without an answer from the store the hold may have been taken after all.
      if (!(err instanceof GatewayHttpError && err.status === 429)) await this.settleHold(held, "not_broadcast").catch(() => {});
      throw err;
    }
    throw stateUnavailable();
  }

  /** Why one of `limits` has no room, or `undefined` when all have. */
  private async refusalOf(limits: readonly (Pick<HoldLimit, "key" | "amount" | "refusal"> & { limit: number })[]): Promise<GatewayHttpError | undefined> {
    const asked = limits.filter((l) => l.amount > 0);
    const used = await readCounters(this.state, asked.map((l) => l.key));
    return asked.find((l, i) => used[i] + l.amount > l.limit)?.refusal();
  }

  /** The steps that count one more hold for each of `accounts`, and with it the rent of those nobody needed so far. `needed` is what their counters read now. */
  private joinLedgerAccounts(accounts: BudgetHold["ledgerOpens"], needed: readonly number[], budgetDay: string, part: BudgetPart): CounterStep[] {
    const steps: CounterStep[] = [];
    for (const [i, { address, lamports }] of accounts.entries()) {
      const key = opensKey(budgetDay, address);
      if (needed[i] === 0) {
        steps.push(
          { op: "expect", key, value: 0 },
          this.addToBudget("ledger", lamports, budgetDay, Number(this.ledgerBudgetFor(part))),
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
   * opened takes back the rent the first one added, which need not be the rent this hold read. `holds` and
   * `rent` are what the account's two counters read now.
   */
  private leaveLedgerAccount(address: string, opened: boolean, budgetDay: string, holds: number, rent: number): CounterStep[] {
    const key = opensKey(budgetDay, address);
    if (holds === 0) return [];
    const leave: CounterStep = { op: "subtract", key, amount: 1 };
    if (opened && holds < LEDGER_ACCOUNT_OPENED) {
      return [{ op: "add", key, amount: LEDGER_ACCOUNT_OPENED, limit: 2 * LEDGER_ACCOUNT_OPENED - 1, ttlMs: BUDGET_TTL_MS }, leave];
    }
    if (holds > 1) return [{ op: "atLeast", key, value: 2 }, leave];
    const rentKey = opensRentKey(budgetDay, address);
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
   * nothing is spent beyond that budget. `listed` is called once the account is in the hold's list and
   * before it is counted: whoever keeps a copy of the hold stores it then. A list may name an account that is not
   * counted, but one that is counted and not listed could never be given back.
   */
  async extendHold(h: BudgetHold, account: LedgerAccount, listed?: () => Promise<void>): Promise<bigint> {
    const { address } = account;
    if (address === null || h.ledgerOpens.some((o) => o.address === address)) return 0n;
    const [{ lamports }] = await this.ledgerRents([account]);
    const key = holdKey(h.id);
    const counted = 1 + h.ledgerOpens.length;
    // Listed before it is counted: should the answer be lost, the hold itself tells whether it was.
    h.ledgerOpens.push({ address, lamports });
    await listed?.();
    for (let attempt = 0; attempt < STATE_CHANGE_ATTEMPTS; attempt++) {
      const needed = await this.state.get(opensKey(h.budgetDay, address));
      const applied = await this.state.apply([
        { op: "expect", key, value: counted },
        { op: "add", key, amount: 1, limit: counted + 1, ttlMs: BUDGET_TTL_MS },
        ...this.joinLedgerAccounts([{ address, lamports }], [needed], h.budgetDay, h.part),
      ]);
      if (applied || (await this.state.get(key)) > counted) return lamports;
      if (!(await this.ledgerBudgetCovers([{ address, lamports }], 0n, h.budgetDay, h.part))) {
        h.ledgerOpens.pop();
        throw this.ledgerRentNotCovered(h.ledgerCredit > 0n);
      }
    }
    throw stateUnavailable();
  }

  /**
   * Ends a hold: what its outcome shows it did not cost goes back to the budget it came from. `txs`
   * is how many transactions a success took. The rent of a ledger account stays counted, once, while
   * any hold still needs the account and for the rest of the day once one of them has opened it
   * (`BudgetHold.opened`). A failure is counted against whoever the hold says has to wait for it, in the same step. A hold ends
   * once: settling it again changes nothing.
   */
  async settleHold(h: BudgetHold, outcome: "confirmed" | "failed" | "not_broadcast", txs = h.maxTxs): Promise<void> {
    const cost = outcome === "confirmed" ? costIfConfirmed(h, txs) : outcome === "failed" ? costIfFailed(h) : 0n;
    const key = holdKey(h.id);
    const waits = outcome === "failed" ? (h.waits ?? []) : [];
    // Relays of one client that fail together count on the same counters, and each try lets one of them through.
    const attempts = STATE_CHANGE_ATTEMPTS + (waits.length > 0 ? FAILURE_COUNT_ATTEMPTS : 0);
    for (let attempt = 1; ; attempt++) {
      try {
        const accounts = h.ledgerOpens.map((o) => o.address);
        const [counted, ...state] = await readCounters(this.state, [
          key,
          ...accounts.map((address) => opensKey(h.budgetDay, address)),
          ...accounts.map((address) => opensRentKey(h.budgetDay, address)),
          ...waits.flatMap((w) => [failuresKey(w.key), waitKey(w.key)]),
        ]);
        if (counted === 0) return;
        const steps: CounterStep[] = [
          { op: "expect", key, value: counted },
          { op: "subtract", key, amount: counted },
          { op: "subtract", key: `budget|${h.part}|${h.budgetDay}`, amount: Number(cost < h.lamports ? h.lamports - cost : 0n) },
        ];
        accounts.slice(0, counted - 1).forEach((address, i) => {
          const opened = outcome === "confirmed" && (h.opened === undefined || h.opened.includes(address));
          steps.push(...this.leaveLedgerAccount(address, opened, h.budgetDay, state[i], state[accounts.length + i]));
        });
        if (outcome === "confirmed") steps.push({ op: "subtract", key: `budget|ledger|${h.budgetDay}`, amount: Number(h.ledgerCredit) });
        for (const c of h.charges ?? []) {
          const openedByOthers = Object.entries(c.opens ?? {}).reduce((sum, [address, rent]) => (h.opened && !h.opened.includes(address) ? sum + rent : sum), 0);
          const kept =
            c.kept === "cost" ? Math.min(c.amount, Number(cost))
            : c.kept === "if_confirmed" ? (outcome === "confirmed" ? c.amount - openedByOthers : 0)
            : c.kept === "if_sent" ? (outcome === "not_broadcast" ? 0 : c.amount)
            : 0;
          steps.push({ op: "subtract", key: c.key, amount: c.amount - kept });
        }
        steps.push(...this.failureSteps(waits, state.slice(2 * accounts.length)));
        if (await this.state.apply(steps)) return;
        if (attempt === attempts) throw stateUnavailable();
        if (attempt >= STATE_CHANGE_ATTEMPTS) await new Promise((resolve) => setTimeout(resolve, Math.random() * 25 * attempt));
      } catch (err) {
        if (attempt >= STATE_CHANGE_ATTEMPTS) throw err;
        await new Promise((resolve) => setTimeout(resolve, 25 * 2 ** attempt));
      }
    }
  }

  /**
   * The steps that count one more failure for each of `waits`. From the first one past its `free` failures
   * on, the wait doubles each time, up to an hour. They hold only while nobody else changed a count in
   * between, so none is lost, and a wait that is there already is only ever made longer. `state` holds, for each
   * of `waits`, its count and when its wait ends.
   */
  private failureSteps(waits: readonly FailureWait[], state: readonly number[]): CounterStep[] {
    const now = Date.now();
    return waits.flatMap(({ key, free }, i) => {
      const [before, until] = [state[2 * i], state[2 * i + 1]];
      const counted = replaceCounter(failuresKey(key), before, before + 1, FAILURE_MEMORY_MS);
      if (before + 1 <= free) return counted;
      const waitMs = Math.min(MAX_FAILURE_COOLDOWN_MS, FAILED_RELAY_COOLDOWN_MS * 2 ** Math.min(before - free, 10));
      return until >= now + waitMs ? counted : [...counted, ...replaceCounter(waitKey(key), until, now + waitMs, waitMs)];
    });
  }

  /** Counts a failure that no hold was taken for. */
  async countFailure(waits: readonly FailureWait[]): Promise<void> {
    for (let attempt = 1; attempt <= STATE_CHANGE_ATTEMPTS + FAILURE_COUNT_ATTEMPTS; attempt++) {
      const state = await readCounters(this.state, waits.flatMap((w) => [failuresKey(w.key), waitKey(w.key)]));
      if (await this.state.apply(this.failureSteps(waits, state))) return;
      await new Promise((resolve) => setTimeout(resolve, Math.random() * 25 * attempt));
    }
    throw stateUnavailable();
  }

  /** How much longer whoever is counted under any of `keys` has to wait after a failure, in milliseconds. */
  async waitLeftMs(...keys: string[]): Promise<number> {
    const until = await readCounters(this.state, keys.map(waitKey));
    return Math.max(0, ...until.map((ms) => ms - Date.now()));
  }

  /** The condition under which nothing is waiting under `key`, for a look at several keys in one call. */
  notWaiting(key: string): CounterStep {
    return { op: "expect", key: waitKey(key), value: 0 };
  }

  /** The client a rate-limit key stands for, under names that only this gateway can connect to its address. */
  clientOf(clientKey: string): RelayClient {
    return { networks: clientNetworks(clientKey).map((network) => this.pseudonym(network)) };
  }

  /** Who waits when a client's relay by `route` fails: a wider network only after more failures, since others may share it. */
  clientWaits(client: RelayClient | undefined, route: string): FailureWait[] {
    return (client?.networks ?? []).map((network, width) => ({ key: `client|${route}|${network}`, free: NETWORK_LIMITS[width].freeFailures }));
  }

  /**
   * What one client, and one Card, may take of a part of the daily budget, of the rent the operator gives
   * away in it, and of the ledger space the operator pays for (`RelayTerms.ledgerUse`). A single relay
   * always fits, however small the operator made the budget.
   */
  private shares(
    part: BudgetPart,
    terms: { lamports: bigint; sponsoredRent?: bigint; ledgerUse?: bigint; newShards?: readonly LedgerRent[]; feeCoversRent: boolean },
    who: Partial<RelayedFor>,
    day: string,
  ): (HoldLimit & { limit: number })[] {
    const { lamports, sponsoredRent = 0n, ledgerUse = 0n, newShards = [], feeCoversRent } = terms;
    const budget = this.config.dailyBudgets[part];
    const limits: (HoldLimit & { limit: number })[] = [];
    const share = (key: string, amount: bigint, most: bigint, kept: ChargeKept, refusal: () => GatewayHttpError, opens?: Record<string, number>) =>
      limits.push({ key, amount: Number(amount), limit: Number(amount > most ? amount : most), ttlMs: BUDGET_TTL_MS, kept, refusal, ...(opens ? { opens } : {}) });
    const networks = who.client?.networks ?? [];
    const usedUp = (code: string, whose: string, what: string) => () =>
      new GatewayHttpError(429, code, `${whose} used today's share of ${what}. ${SHARE_ADVICE}`, { budget: part });
    networks.forEach((network, width) =>
      share(`share|${part}|${day}|${network}`, lamports, budget / NETWORK_LIMITS[width].budgetShare, "cost",
        usedUp("CLIENT_DAILY_LIMIT", "Relays from your network address have", "what this gateway spends on relays")),
    );
    if (ledgerUse > 0n) {
      const ledger = this.config.dailyBudgets.ledger;
      const opens = newShards.length > 0 ? Object.fromEntries(newShards.flatMap((o) => (o.address === null ? [] : [[o.address, Number(o.lamports)]]))) : undefined;
      networks.forEach((network, width) =>
        share(`share|ledger|${day}|${network}`, ledgerUse, ledger / NETWORK_LIMITS[width].budgetShare, "if_confirmed", () =>
          feeCoversRent
            ? this.ledgerRentNotCovered(true)
            : new GatewayHttpError(429, "CLIENT_DAILY_LIMIT", `Relays from your network address have used today's share of the ledger space this gateway pays for. ${SHARE_ADVICE}`, { budget: "ledger" }), opens),
      );
    }
    if (sponsoredRent > 0n) {
      const allowance = budget / SPONSORED_RENT_SHARE;
      const rentFor = "the rent this gateway pays for other people's token accounts";
      share(`rent|${part}|${day}`, sponsoredRent, allowance, "if_confirmed", () =>
        new GatewayHttpError(
          429,
          "DAILY_BUDGET_REACHED",
          "This gateway has used its daily allowance for opening token accounts. Payments to a token account that exists are still relayed: open the recipient's account first, or retry after UTC midnight.",
          { budget: part, allowance: "token_accounts" },
        ));
      networks.forEach((network, width) =>
        share(`rent|${part}|${day}|${network}`, sponsoredRent, allowance / NETWORK_LIMITS[width].budgetShare, "if_confirmed",
          usedUp("CLIENT_DAILY_LIMIT", "Relays from your network address have", rentFor)),
      );
      if (who.card) share(`rent|card|${day}|${who.card}`, sponsoredRent, allowance / SPONSORED_RENT_SHARE_PER_CARD, "if_confirmed", usedUp("CARD_DAILY_LIMIT", "This Card has", rentFor));
    }
    return limits;
  }

  /**
   * How many relays of one client may be open at a time: running, or ended without the gateway learning how
   * because their request was dropped or Solana gave no answer. Failures leave room for fewer, so that a
   * batch sent before the first of them fails is bounded too.
   */
  private openRelayLimits(client: RelayClient | undefined, route: string): HoldLimit[] {
    // Each relay counts under the time it began in, so that one which ends late only takes back what it added itself.
    const window = Math.floor(Date.now() / OPEN_RELAY_WINDOW_MS);
    return this.clientWaits(client, route).map(({ key }, width) => {
      const own = `open|${key}|${window}`;
      return {
        key: own,
        amount: 1,
        given: [failuresKey(key), ...windowKeys(`open|${key}`, window - OPEN_RELAY_WINDOWS + 1, OPEN_RELAY_WINDOWS).filter((other) => other !== own)],
        limit: ([failures, ...open]) =>
          Math.max(0, open.reduce((left, n) => left - n, Math.max(1, NETWORK_LIMITS[width].openRelays - failures))),
        ttlMs: (OPEN_RELAY_WINDOWS + 1) * OPEN_RELAY_WINDOW_MS,
        kept: "nothing" as const,
        refusal: () =>
          new GatewayHttpError(
            429,
            "TOO_MANY_OPEN_RELAYS",
            "Other relays from your network address have not finished yet, and this gateway runs only so many at a time for one address. Look them up with GET /v1/operations/:operationId and retry when they have ended, or submit directly on Solana (Direct Self-Pay).",
          ),
      };
    });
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

  /** Those of `opens` whose rent the day's ledger budget does not count yet (`due`), and those that no relay of this gateway has opened today (`unopened`). */
  private async ledgerStanding(opens: readonly LedgerRent[], day = this.budgetDay()): Promise<{ due: LedgerRent[]; unopened: LedgerRent[] }> {
    const named = opens.flatMap((o) => (o.address === null ? [] : [o.address]));
    const read = await readCounters(this.state, named.map((address) => opensKey(day, address)));
    const holds = (o: LedgerRent): number => (o.address === null ? 0 : read[named.indexOf(o.address)]);
    return { due: opens.filter((o) => holds(o) === 0), unopened: opens.filter((o) => holds(o) < LEDGER_ACCOUNT_OPENED) };
  }

  /**
   * Whether a fee can be paid into `address`: `FEE_ACCOUNT_USABLE`, or what is wrong with it. That it can is
   * reused for 60 s. For a token account `asset` says which token it has to hold; a wallet only has to exist.
   * `undefined` without an account reader.
   */
  private async feeAccountState(address: string, asset: { mint: string; tokenProgram: string } | null, nowMs: number, priority: LookupPriority): Promise<string | undefined> {
    if (!this.inspector) return undefined;
    const { inspector } = this;
    const seenAt = this.seenAccounts.get(address);
    if (seenAt !== undefined && nowMs - seenAt < 60_000) return FEE_ACCOUNT_USABLE;
    const read = async (): Promise<string> => {
      let state: string;
      if (asset && inspector.readTokenAccount) {
        const account = await inspector.readTokenAccount(address, priority);
        state = account === null ? FEE_ACCOUNT_ABSENT : (tokenAccountRefusal(account, asset) ?? FEE_ACCOUNT_USABLE);
      } else {
        state = (await inspector.accountExists(address, priority)) ? FEE_ACCOUNT_USABLE : FEE_ACCOUNT_ABSENT;
      }
      if (state === FEE_ACCOUNT_USABLE) this.seenAccounts.set(address, nowMs);
      return state;
    };
    return priority === "public" ? this.publicAccounts.get(address, read) : read();
  }

  /** Whether a relay fee can be worked out in `mint`; known without asking Solana anything. */
  private canPriceFeeIn(mint: string): boolean {
    return (
      mint === WSOL_MINT ||
      this.config.mintRates[mint] !== undefined ||
      this.config.livePriceMints.includes(mint) ||
      verifiedUsdStablecoinsForCluster(this.config.cluster).has(mint)
    );
  }

  /**
   * Reads a mint for a quote. A public quote shares its read with others for a few seconds, and a mint
   * that means nothing to this gateway is read only so often: whoever asks about made-up mints uses up that
   * allowance, not the Solana RPC calls that everyone's quotes, witnesses and ledger pages depend on.
   */
  private async inspectForQuote(mint: string, priority: LookupPriority, client: RelayClient | undefined): Promise<OnChainMintInfo> {
    const { inspector } = this;
    if (!inspector) return offlineFallbackMintInfo(mint);
    if (priority === "relay") return inspector.inspectMint(mint, priority);
    const known = mint === SYSTEM_PROGRAM_ID || this.config.supportedMints.includes(mint) || this.canPriceFeeIn(mint);
    if (!known && !this.publicMints.has(mint)) {
      const minute = Math.floor(Date.now() / RATE_LIMIT_WINDOW_MS);
      const mayLookUp = (key: string, limit: number) => this.mintLookups.add(`${key}|${minute}`, 1, limit, RATE_LIMIT_WINDOW_MS);
      for (const [width, network] of (client?.networks ?? []).entries()) {
        if (!mayLookUp(`${width}|${this.bucketOf(network, MINT_LOOKUP_BUCKETS)}`, UNKNOWN_MINT_LOOKUPS_PER_CLIENT[width])) {
          throw new GatewayHttpError(429, "RATE_LIMITED", "Too many quotes for different tokens from your network address in the last minute; retry shortly.", {
            retryAfterMs: (minute + 1) * RATE_LIMIT_WINDOW_MS - Date.now(),
          });
        }
      }
      if (!mayLookUp("all", UNKNOWN_MINT_LOOKUPS_PER_MINUTE)) {
        throw new GatewayHttpError(
          503,
          "UPSTREAM_BUSY",
          "This gateway has looked up as many tokens it does not list as it does in a minute. Retry shortly, or quote one of the supportedMints in GET /v1/info.",
        );
      }
    }
    return this.publicMints.get(mint, () => inspector.inspectMint(mint, priority));
  }

  private unpricedMint(mint: string): GatewayHttpError {
    return new GatewayHttpError(
      422,
      "UNPRICED_MINT",
      `This gateway does not collect relay fees in ${mint}. Fees are accepted in SOL, verified USD stablecoins, and mints the operator has priced (MINT_RATES_JSON) or opted into live pricing (LIVE_PRICE_MINTS). Submit directly on Solana (Direct Self-Pay, zero gateway needed) or use a subsidized gateway.`,
      { mint, pricingMode: this.config.pricingMode },
    );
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
   * A mint no fee can be taken in is refused before anything about it is read from Solana.
   */
  async quoteAsync(params: QuoteRequestParams, nowMs = Date.now(), priority: LookupPriority = "public", client?: RelayClient): Promise<FeeQuoteResult> {
    const norm = this.normalizeQuoteParams(params);
    this.assertMintAllowed(params.mint);
    const isNativeSol = params.mint === SYSTEM_PROGRAM_ID || Boolean(params.isNativeSol);
    const collectsTokenFee = this.chargesFee(params.operation, norm.extraAtaCount);
    if (collectsTokenFee && !isNativeSol && !this.canPriceFeeIn(params.mint)) throw this.unpricedMint(params.mint);

    const mintInfo = await this.inspectForQuote(params.mint, priority, client);

    if (mintInfo.unsupportedReason) {
      throw new GatewayHttpError(422, "UNSUPPORTED_MINT", mintInfo.unsupportedReason, {
        mint: params.mint,
        tokenProgram: mintInfo.tokenProgram,
        hasPermanentDelegate: mintInfo.hasPermanentDelegate,
        isNonTransferable: mintInfo.isNonTransferable,
      });
    }

    const feeAta = isNativeSol ? this.config.feeOwner : this.resolveFeeAta(params.mint, mintInfo.tokenProgram);
    const isCardOp = isCardOperation(params.operation);

    // A fee token account's existence is only ever reported from a lookup on Solana (a positive answer
    // is reused for 60 s). A quote that collects no fee, or collects it in native SOL to the operator's
    // wallet, has no token account to look up and reports nothing.
    let feeAtaExists: boolean | undefined;
    let missingAtaCount = norm.extraAtaCount;
    const unusable = (why: string) => feeAccountUnusable({ mint: isNativeSol ? SYSTEM_PROGRAM_ID : params.mint, feeAccount: feeAta, why });
    if (collectsTokenFee && !isNativeSol) {
      const state = await this.feeAccountState(feeAta, { mint: params.mint, tokenProgram: mintInfo.tokenProgram }, nowMs, priority);
      if (state !== undefined) feeAtaExists = state !== FEE_ACCOUNT_ABSENT;
      if (state === FEE_ACCOUNT_ABSENT) {
        if (!this.config.autoCreateAtas) throw unusable("does not exist and it does not create token accounts (AUTO_CREATE_ATAS=false)");
        // Only an associated token account can be created at a given address.
        if (feeAta !== deriveAssociatedTokenAddress(this.config.feeOwner, params.mint, mintInfo.tokenProgram)) throw unusable(state);
        missingAtaCount += 1;
      } else if (state !== undefined && state !== FEE_ACCOUNT_USABLE) {
        throw unusable(state);
      }
    } else if (collectsTokenFee && this.config.feeOwner !== this.config.feePayer) {
      // A fee below the rent of an empty account cannot open the fee owner's wallet.
      if ((await this.feeAccountState(feeAta, null, nowMs, priority)) === FEE_ACCOUNT_ABSENT) throw unusable(FEE_ACCOUNT_ABSENT);
    }

    let ataRentLamports = 0n;
    if (missingAtaCount > 0) {
      if (mintInfo.ataSpace < 165) {
        throw new GatewayHttpError(400, "INVALID_REQUEST", "Token-account creation cannot be quoted for an asset without token accounts.");
      }
      // The accounts a two-step swap needs created can belong to its other mint, which a quote does not name,
      // so those are priced at the largest token account the gateway funds.
      const extraSpace = params.operation === "heavy_swap" ? Math.max(mintInfo.ataSpace, MAX_SPONSORED_TOKEN_ACCOUNT_SPACE) : mintInfo.ataSpace;
      const feeAccounts = missingAtaCount - norm.extraAtaCount;
      ataRentLamports =
        (norm.extraAtaCount > 0 && !returnsEscrowRent(params.operation) ? (await this.rentFor(extraSpace, priority)) * BigInt(norm.extraAtaCount) : 0n) +
        (feeAccounts > 0 ? await this.rentFor(mintInfo.ataSpace, priority) : 0n);
    }
    const ticketRentLamports = params.operation === "heavy_swap" ? await this.rentFor(DEFI_TICKET_SIZE, priority) : 0n;

    // Everything below is about one day's budgets, also when midnight passes meanwhile.
    const day = this.budgetDay(nowMs);
    const who = { client };
    const feeMint = isNativeSol ? SYSTEM_PROGRAM_ID : params.mint;
    const feeCoversRent = this.feeCoversLedgerRent(feeMint);
    // Ledger accounts the settlement is the first to need are opened on the gateway's daily allowance
    // while it lasts, and while the client has not used up its share of it. After that the relay that needs
    // them pays for them, or is refused where the fee does not follow the cost. A shard that another relay is
    // about to open counts for the client too, until it is open: either of the two may be first.
    const opens = await this.ledgerRents(params.ledgerOpens?.accounts ?? [], priority);
    const { due, unopened } = await this.ledgerStanding(opens, day);
    const newShards = this.shardsAmong(unopened, params.ledgerOpens, opens);
    const shardRent = sumRent(newShards);
    const promised = (this.ledgerBudgetFor("relay") * LEDGER_PROMISE_QUARTERS) / 4n;
    const free =
      (await this.hasBudget("ledger", sumRent(due), day, promised)) &&
      (!feeCoversRent || !(await this.refusalOf(this.shares("relay", { lamports: 0n, ledgerUse: shardRent, feeCoversRent }, who, day))));
    const ledgerOpenRent = free ? 0n : sumRent(opens.filter((o) => due.includes(o) || newShards.includes(o)));
    if (ledgerOpenRent > 0n && !feeCoversRent) throw this.ledgerAllowanceSpent();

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
    const ataRent =
      collectsTokenFee || norm.extraAtaCount === 0 || returnsEscrowRent(params.operation)
        ? BigInt(quote.ataCreationRentLamports)
        : await this.unpaidAtaRent(norm.extraAtaCount, priority);
    const lockedRent = ataRent + BigInt(quote.escrowTicketRentLamports);
    const amortized = BigInt(quote.amortizedLedgerRentLamports) + BigInt(quote.amortizedKemRentLamports);
    const repaid = collectsTokenFee
      ? this.repaidByFee(feeMint, relayTxs, lockedRent, BigInt(quote.quotedLamportsTotal) - amortized)
      : 0n;
    const cost = costAtMost({ txFee: this.config.baseTxFeeLamports, maxTxs, rent: lockedRent + ledgerOpenRent, repaid });
    const sponsoredRent = this.sponsoredRent(params.operation, ataRent, collectsTokenFee, feeMint);
    const ledgerUse = (feeCoversRent ? 0n : amortized) + (ledgerOpenRent > 0n ? 0n : shardRent);
    // Nor by a client whose share of it is used up.
    const refusal = await this.refusalOf([
      { key: `budget|${part}|${day}`, amount: Number(cost), limit: Number(this.config.dailyBudgets[part]), refusal: () => this.dailyBudgetReached(part) },
      ...this.shares(part, { lamports: cost, sponsoredRent, ledgerUse, feeCoversRent }, who, day),
    ]);
    if (refusal) throw refusal;
    return quote;
  }

  /** The `ImtShard`s in `some` of `opens`, which are the rents of `accounts`, in the same order. */
  private shardsAmong(some: readonly LedgerRent[], accounts: LedgerOpens | undefined, opens: readonly LedgerRent[]): LedgerRent[] {
    return opens.filter((o, i) => accounts?.accounts[i].space === IMT_SHARD_SIZE && some.includes(o));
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

  /**
   * The rent in `ataRent` that no fee pays back and that its recipient can take: whoever owns a token
   * account may close it. The fee of a two-step swap always pays for the accounts it opens.
   */
  private sponsoredRent(operation: GatewayOperation, ataRent: bigint, paysFee: boolean, feeMint: string | undefined): bigint {
    if (operation === "heavy_swap") return 0n;
    return paysFee && !(feeMint !== undefined && this.isFlatPriced(feeMint)) ? 0n : ataRent;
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
      `This relay is the first to need a new ledger page, and this gateway has committed its daily budget for new ledger pages (${Number(this.config.dailyBudgets.ledger) / 1e9} SOL/day). It was not sent, and your funds are safe. Submit directly on Solana (Direct Self-Pay) or retry after UTC midnight.`,
      { budget: "ledger" },
    );
  }

  /**
   * SOL/USD used to convert a lamport cost into a USD-priced fee. The live oracle price is used when
   * available; when the operator also configured `solPriceUsd`, a live price further than
   * `solPriceBandBps` from it is refused, and `solPriceUsd` alone is used when the oracle has no answer.
   * Without `solPriceUsd` the band is applied against the gateway's own reference (`acceptLivePrice`), and
   * with one that is not a positive number nothing is priced.
   */
  private async resolveSolUsd(livePrices: Record<string, { priceUsd: number; timestampMs: number }> | null): Promise<{
    solUsd: number;
    timestampMs?: number;
  }> {
    const live = livePrices?.[WSOL_MINT];
    const reference = this.config.solPriceUsd;
    if (reference !== undefined && !(Number.isFinite(reference) && reference > 0)) {
      throw new GatewayHttpError(
        503,
        "SOL_PRICE_UNAVAILABLE",
        "This gateway's SOL/USD reference price is misconfigured, so fees in this mint are paused until its operator corrects it. Pay the fee in SOL, use another gateway, or submit directly on Solana (Direct Self-Pay).",
      );
    }
    if (live && Number.isFinite(live.priceUsd) && live.priceUsd > 0) {
      if (reference !== undefined) {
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
    if (reference !== undefined) return { solUsd: reference };
    throw new GatewayHttpError(
      503,
      "SOL_PRICE_UNAVAILABLE",
      "The SOL/USD price is unavailable, so fees in this mint cannot be quoted right now. Pay the fee in SOL, submit directly on Solana (Direct Self-Pay), or retry shortly.",
    );
  }

  /**
   * Whether a relay of this kind pays a fee. A cost-recovery gateway charges every Vault relay and
   * any card tap it creates a token account for. A subsidized gateway charges one thing only: the
   * rent a heavy swap's `DefiTicket` and escrow token accounts lock, because the program pays that rent
   * to whoever settles the ticket or cancels it, which its owner can do at any time.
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
        netFeeAtomic: netOfToken2022Fee(totalFeeAtomic, mintInfo.transferFeeBps, mintInfo.transferFeeMax),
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
        if (params.operation === "heavy_swap") {
          throw new GatewayHttpError(
            422,
            "UNPRICED_MINT",
            `This gateway takes a fixed fee in ${params.mint}, which does not follow the rent that a two-step swap locks and its owner gets back. Pay the fee in another token, use a one-step swap, or submit directly on Solana.`,
          );
        }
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
      throw this.unpricedMint(params.mint);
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

    if (params.operation === "heavy_swap" && !paysLockedRent(netAtLanding(totalFeeAtomic, mintInfo).least, netFeeAtomic, chargedLamports, ticketRent + ataRent)) {
      throw new GatewayHttpError(
        422,
        "UNPRICED_MINT",
        `The transfer fee of ${params.mint} is about to rise, and what would then arrive of the relay fee does not pay the rent that a two-step swap locks. Ask again when the next Solana epoch has begun, pay the fee in another token, use a one-step swap, or submit directly on Solana.`,
      );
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
    /** The fee's mint as just read from Solana; read here when a token fee needs it and it is not given. */
    feeMintInfo?: OnChainMintInfo;
    /** Who sends it: without a `quoteId` it is priced as a quote for this client would be. */
    client?: RelayClient;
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
            ? "A heavy swap pays the rent its ticket and escrow accounts lock, because the program pays that rent to whoever settles the ticket or cancels it. Call POST /v1/quote first and include its feeMint, feeAta and totalFeeAtomic."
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
    // An atomic swap needs this in the wallet while its transaction runs, and has it back at the end.
    const returnedRent = returnsEscrowRent(params.operation) ? await this.unpaidAtaRent(scope.extraAtas) : 0n;
    const ataRent = priced?.ataRent ?? (returnedRent > 0n ? 0n : await this.unpaidAtaRent(scope.extraAtas));
    const ticketRent = params.operation === "heavy_swap" ? await this.rentFor(DEFI_TICKET_SIZE) : 0n;
    if (params.operation === "heavy_swap" && priced) {
      const locked = ticketRent + ataRent;
      if (!paysLockedRent(priced.netFee.least, priced.quotedNetFeeAtomic, subsidized ? locked : priced.quotedLamportsTotal, locked)) {
        throw new GatewayHttpError(
          402,
          "INSUFFICIENT_FEE",
          `The transfer fee of ${params.feeMint} went up or is about to, and what then arrives of the relay fee no longer pays the rent that a two-step swap locks. Nothing was sent and your funds are safe. Call POST /v1/quote again, or pay the fee in another token.`,
        );
      }
    }
    const feeCoversRent = params.feeMint !== undefined && this.feeCoversLedgerRent(params.feeMint);
    // The rent in the fee pays for the accounts that leave the allowance the least to open.
    const opens = await this.ledgerRents(params.ledgerOpens?.accounts ?? []);
    const { due, unopened } = await this.ledgerStanding(opens);
    const paidByFee = accountsPaidFor(opens, new Set(due), priced && feeCoversRent ? priced.ledgerOpenRent : 0n);
    const openRentPaid = sumRent([...paidByFee]);
    const ledgerOpens = opens.filter((o) => !paidByFee.has(o));
    if (!(await this.ledgerBudgetCovers(ledgerOpens))) throw this.ledgerRentNotCovered(feeCoversRent);
    // A transfer fee that went up since the quote was given leaves the operator less than the quote says. The
    // price stands; the books say what it brings in.
    const credit = (netFeeAtomic: bigint): { repaid: bigint; ledgerCredit: bigint } => {
      if (!priced) return { repaid: 0n, ledgerCredit: 0n };
      const received = (lamports: bigint): bigint => (netFeeAtomic < priced.quotedNetFeeAtomic ? (lamports * netFeeAtomic) / priced.quotedNetFeeAtomic : lamports);
      return {
        repaid: received(this.repaidByFee(params.feeMint!, relayTxs, ticketRent + ataRent, priced.quotedLamportsTotal - priced.amortizedRent)),
        ledgerCredit: feeCoversRent ? received(priced.amortizedRent) : 0n,
      };
    };
    const creditAt = (netFeeAtomic: bigint): FeeCredit => {
      const { repaid, ledgerCredit } = credit(netFeeAtomic);
      return { repaid: Number(repaid), ledgerCredit: Number(ledgerCredit) };
    };
    const change = priced?.netFee.change;
    const newShards = this.shardsAmong(unopened, params.ledgerOpens, opens).filter((o) => !paidByFee.has(o));
    const amortized = isCard || feeCoversRent ? 0n : await this.amortizedLedgerRent(params.operation, params.suiteId, scope);

    const proofBufRent = proofBytes > 0 && !isCard ? await this.rentFor(PROOF_BUF_HDR + proofBytes) : 0n;
    const proofStateRent = resumable ? await this.rentFor(PROOF_STATE_SIZE) : 0n;
    return {
      part: isCard && !charged ? "card" : "relay",
      txFee: baseFee,
      maxTxs,
      rent: ataRent + ticketRent + openRentPaid,
      sponsoredRent: this.sponsoredRent(params.operation, ataRent, priced !== null, params.feeMint),
      ledgerUse: amortized + sumRent(newShards),
      newShards,
      ...credit(priced?.netFee.least ?? 0n),
      ...(change ? { feeChange: { slot: change.slot, before: creditAt(change.before), after: creditAt(change.after) } } : {}),
      ledgerOpens,
      peakLamports:
        proofBufRent + proofStateRent + ataRent + returnedRent + ticketRent + sumRent(opens) + BigInt(maxTxs) * baseFee,
      proofBufRent,
      proofStateRent,
      createsFeeAccount: priced?.createsFeeAccount ?? false,
      ...(priced?.quote ? { quote: priced.quote } : {}),
    };
  }

  /** The rent of the share of ledger pages that a relay's own nullifiers, notes, memos and mail take up. */
  private async amortizedLedgerRent(operation: GatewayOperation, suiteId: number, scope: { kem: number; nOut: number }): Promise<bigint> {
    const { ledgerAmort, kemAmort } = this.computeLamportComponents({
      operation, suiteId, kemCount: scope.kem, nOut: scope.nOut, rentPerByte: await this.rentPerByte(), ataCreationRentLamports: 0n, ticketRentLamports: 0n,
    });
    return ledgerAmort + kemAmort;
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
          "This relay is the first to need a new ledger page, and its quote does not include that page's rent. It was not sent, and your funds are safe. Request a fresh quote and rebuild the settlement from it.",
        );
  }

  /**
   * Takes a checked relay's hold on the daily budget, and claims the quote it names. A quote is used
   * for one payment: the same payment may retry on it until it expires, another one may not. With `who`
   * it runs for, the hold also counts against that client's and Card's shares, and a failure makes them wait.
   * `listed` is called as by `hold`.
   */
  async reserveRelay(terms: RelayTerms, id: string, who?: RelayedFor, listed?: (held: BudgetHold) => Promise<void>): Promise<BudgetHold> {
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
    const feeCoversRent = terms.ledgerCredit > 0n;
    try {
      if (!who) return await this.hold(id, terms, { listed });
      // The day is taken once, so that midnight cannot put a relay and its client's share of it on two days.
      const day = this.budgetDay();
      const { sponsoredRent, ledgerUse, newShards } = terms;
      const limits: HoldLimit[] = [
        ...this.openRelayLimits(who.client, who.route),
        ...this.shares(terms.part, { lamports: costAtMost(terms), sponsoredRent, ledgerUse, newShards, feeCoversRent }, who, day),
      ];
      if (who.card && terms.part === "card") {
        limits.push({
          key: `taps|${who.card}|${day}`, amount: 1, limit: FREE_CARD_TAPS_PER_DAY, ttlMs: BUDGET_TTL_MS, kept: "if_sent",
          refusal: () =>
            new GatewayHttpError(
              429,
              "CARD_DAILY_LIMIT",
              `This gateway relays ${FREE_CARD_TAPS_PER_DAY} payments a day per Card for free. Send the payment from your own wallet or retry after UTC midnight.`,
            ),
        });
      }
      const waits = [...who.subjects.map((key) => ({ key, free: 0 })), ...this.clientWaits(who.client, who.route)];
      return await this.hold(id, terms, { limits, waits, day, listed });
    } catch (err) {
      const ledgerSpent = err instanceof GatewayHttpError && err.code === "DAILY_BUDGET_REACHED" && err.details?.budget === "ledger";
      throw ledgerSpent ? this.ledgerRentNotCovered(feeCoversRent) : err;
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
   * and `spare` on top; rent that is locked already is missing from the balance itself. The claim renews
   * itself while whoever took it runs, and otherwise lapses within a minute. Under its `id`, one that was left
   * (`leave`) can be released by whoever learns the outcome.
   */
  async claimWorkingBalance(
    peakLamports: bigint,
    readBalance: () => Promise<bigint | undefined>,
    spare = OPERATOR_BALANCE_FLOOR_LAMPORTS,
    id = bytesToHex(crypto.getRandomValues(new Uint8Array(8))),
  ): Promise<WorkingBalanceClaim> {
    const own = balanceClaimKey(id);
    type Placed = { lamports: bigint; window: number } | null;
    const encoded = (c: Placed): number => (c === null ? 0 : (1 + Number(c.lamports)) * BALANCE_WINDOW_TAGS + (c.window % BALANCE_WINDOW_TAGS));
    /** The claim as the store has it. Its own counter tells whether a change whose answer was lost was made, so none is made twice or left undone. */
    let placed: Placed = null;
    let unsure = false;
    const place = async (next: Placed): Promise<void> => {
      for (let attempt = 1; ; attempt++) {
        try {
          if (unsure) {
            const now = await this.state.get(own);
            if (now === encoded(next)) placed = next;
            // Neither as it was nor as it should be: it lapsed.
            else if (now !== encoded(placed)) placed = null;
            unsure = false;
          }
          if (encoded(placed) === encoded(next)) return;
          unsure = true;
          const steps: CounterStep[] = [{ op: "expect", key: own, value: encoded(placed) }];
          if (placed) steps.push({ op: "subtract", key: own, amount: encoded(placed) }, { op: "subtract", key: balanceClaimsKey(placed.window), amount: Number(placed.lamports) });
          if (next) {
            const add = (key: string, amount: number): CounterStep => ({ op: "add", key, amount, limit: Number.MAX_SAFE_INTEGER, ttlMs: BALANCE_CLAIM_TTL_MS });
            steps.push(add(own, encoded(next)), add(balanceClaimsKey(next.window), Number(next.lamports)));
          }
          if (await this.state.apply(steps)) {
            placed = next;
            unsure = false;
            return;
          }
          if (attempt >= STATE_CHANGE_ATTEMPTS) throw stateUnavailable();
        } catch (err) {
          if (attempt >= STATE_CHANGE_ATTEMPTS) throw err;
          await new Promise((resolve) => setTimeout(resolve, 25 * 2 ** attempt));
        }
      }
    };
    /** What is still claimed; `null` once nothing is. One change is made after the other. */
    let left: bigint | null = null;
    let last: Promise<unknown> = Promise.resolve();
    const change = (to: (before: bigint) => bigint | null, windows = BALANCE_LEASE_WINDOWS): Promise<void> => {
      const run = async (): Promise<void> => {
        const target = to(left ?? 0n);
        await place(target === null ? null : { lamports: target, window: balanceWindow() + windows });
        left = target;
      };
      const done = last.then(run, run);
      last = done.catch(() => {});
      return done;
    };
    /** Throws unless the wallet holds what is still claimed here, what everyone else claims, and `spare`. */
    const requireBalance = async (): Promise<void> => {
      // Read in this order, rent that another relay locks in between is missing from the balance or counted twice, never overlooked.
      const claimed = await this.claimedBalanceLamports();
      const balance = await readBalance();
      if (balance === undefined) return;
      if (balance < (left ?? 0n) + spare) {
        // Some of it may be rent of proof accounts that relays left behind when they were cut off.
        await this.state.set(SWEEP_WANTED, 1, 1_800_000);
        throw new GatewayHttpError(
          503,
          "OPERATOR_BALANCE_LOW",
          "This gateway's operator wallet does not hold enough SOL to carry this relay right now, so the payment was not sent. Your funds are safe. Retry shortly, use another gateway, or submit directly on Solana (Direct Self-Pay).",
        );
      }
      if (balance < claimed + spare) {
        throw new GatewayHttpError(503, "SLOTS_BUSY", "Other relays are using this gateway's working balance, so the payment was not sent. Your funds are safe; retry in a few seconds.");
      }
    };
    try {
      await change(() => peakLamports);
      await requireBalance();
    } catch (err) {
      await change(() => null).catch(() => {});
      throw err;
    }
    const stopRenewing = renewWhileRunning(() => change((before) => (left === null ? null : before)));
    return {
      locked: (lamports) => change((before) => (lamports < before ? before - lamports : 0n)),
      extend: async (lamports) => {
        if (lamports <= 0n) return;
        await change((before) => before + lamports);
        await requireBalance();
      },
      leave: () => {
        stopRenewing();
        return change((before) => before, BALANCE_SENT_WINDOWS);
      },
      release: () => {
        stopRenewing();
        return change(() => null);
      },
    };
  }

  /** What running relays and upkeep still have to take out of the operator's wallet. */
  async claimedBalanceLamports(nowMs = Date.now()): Promise<bigint> {
    // Read as of one moment: a claim that moves from one window to another counts once.
    const windows = await readCounters(this.state, windowKeys(BALANCE_CLAIMS, balanceWindow(nowMs), BALANCE_SENT_WINDOWS + 1));
    return BigInt(Math.trunc(windows.reduce((sum, claimed) => sum + claimed, 0)));
  }

  /** Releases the claim that a relay left under `id`, now that the outcome of its settlement is known. */
  async releaseWorkingBalance(id: string): Promise<void> {
    const own = balanceClaimKey(id);
    for (let attempt = 0; attempt < STATE_CHANGE_ATTEMPTS; attempt++) {
      const claimed = await this.state.get(own);
      if (claimed === 0) return;
      // No claim runs out later than this, and the last windows before it have different tags.
      let window = balanceWindow() + BALANCE_SENT_WINDOWS;
      while (window % BALANCE_WINDOW_TAGS !== claimed % BALANCE_WINDOW_TAGS) window -= 1;
      const released = await this.state.apply([
        { op: "expect", key: own, value: claimed },
        { op: "subtract", key: own, amount: claimed },
        { op: "subtract", key: balanceClaimsKey(window), amount: Math.floor(claimed / BALANCE_WINDOW_TAGS) - 1 },
      ]);
      if (released) return;
    }
    throw stateUnavailable();
  }

  /** Whether a relay had to be refused since the last call because the operator's wallet was short, so that left-behind proof accounts should be closed now. */
  async takeSweepRequest(): Promise<boolean> {
    if ((await this.state.get(SWEEP_WANTED)) === 0) return false;
    await this.state.subtract(SWEEP_WANTED, 1);
    return true;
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
      feeMintInfo?: OnChainMintInfo;
      client?: RelayClient;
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
    const netFee = async (): Promise<PricedRelay["netFee"]> => {
      if (isNativeSolFee || !this.inspector) return { least: params.feeAmount };
      return netAtLanding(params.feeAmount, params.feeMintInfo ?? (await this.inspector.inspectMint(feeMint, "relay")));
    };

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
      if (terms.kemCount < scope.kem || terms.nOut < scope.nOut || (terms.extraAtaCount < scope.extraAtas && !returnsEscrowRent(params.operation))) {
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
      if (!isNativeSolFee && this.inspector) {
        // The account may have been frozen or closed since the quote was given, or opened and then frozen.
        const tokenProgram = params.feeTokenProgram ?? params.feeMintInfo?.tokenProgram ?? SPL_TOKEN_PROGRAM_ID;
        const state = await this.feeAccountState(feeDest, { mint: feeMint, tokenProgram }, Date.now(), "relay");
        const isCreated = state === FEE_ACCOUNT_ABSENT && terms.createsFeeAccount;
        if (state !== undefined && state !== FEE_ACCOUNT_USABLE && !isCreated) throw feeAccountUnusable({ mint: feeMint, feeAccount: feeDest, why: state });
      }
      return {
        netFee: await netFee(),
        quotedNetFeeAtomic: terms.netFeeAtomic,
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
      params.client,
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
      netFee: await netFee(),
      quotedNetFeeAtomic: this.requireQuote(live.quoteId).netFeeAtomic,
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
