/**
 * Zero-Capital-Lockup `ProofBuf` Slot Allocator, Dynamic Multi-Asset Policy & Fee Quoter,
 * and Pre-Upload Enforcement Engine for `audren-gateway/v1`.
 */

import {
  DEFI_TICKET_SIZE,
  COMPACT_MEMO_CAP,
  COMPACT_MEMO_PAGE_SIZE,
  CT_PAGE_SIZE,
  LEAF_PAGE_CAP,
  LEAF_PAGE_SIZE,
  NF_PAGE_CAP,
  NF_PAGE_SIZE,
  IMT_SHARD_SIZE,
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
  deriveProofBufPda,
  SPL_TOKEN_PROGRAM_ID,
  SYSTEM_PROGRAM_ID,
  USDC_MINT_DEVNET,
  USDC_MINT_MAINNET,
  USDS_MINT_MAINNET,
  USDT_MINT_MAINNET,
  WSOL_MINT,
} from "./pda.js";
import { isPubkeyString, LruMap } from "./bounds.js";
import { InMemoryCounterStore, type GatewayCounterStore } from "./counter-store.js";
import { GatewayHttpError } from "./errors.js";

/** Largest token account the gateway ever funds (Token-2022 with TransferFeeAmount and TransferHookAccount). */
const MAX_SPONSORED_TOKEN_ACCOUNT_SPACE = 187;
const RATE_LIMIT_WINDOW_MS = 60_000;
/** A whole IPv6 /48 (65,536 /64 networks) may use this many times one client's per-minute units. */
const RATE_LIMIT_SITE_FACTOR = 8;
/** Units per minute shared by every client that arrives while the rate table is full. */
const RATE_LIMIT_OVERFLOW_FACTOR = 10;
/** A live price is compared with the last one accepted for the same mint within this long. */
const PRICE_BAND_MEMORY_MS = 3_600_000;
/** Transactions held for beyond the ones a successful relay sends: account cleanup after a failure and one settlement retry. */
const DIRECT_RELAY_SPARE_TXS = 2;
const RESUMABLE_RELAY_SPARE_TXS = 3;

/**
 * Checks operator-supplied mint rates. A usable entry prices by exactly one positive finite number
 * (`usdPrice`, `tokensPerSol`) or a non-negative integer `flatFeeAtomic`; anything else is dropped and
 * reported by mint and field name, never by value.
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
      const flat = typeof e.flatFeeAtomic === "number" ? String(e.flatFeeAtomic) : e.flatFeeAtomic;
      if (typeof flat === "string" && /^(0|[1-9][0-9]{0,18})$/.test(flat) && BigInt(flat) <= 0xffff_ffff_ffff_ffffn) out.flatFeeAtomic = flat;
      else bad = "flatFeeAtomic";
    }
    if (bad !== null) {
      problems.push(`Mint rate for ${mint} has an invalid or unknown field: ${bad.slice(0, 32).replace(/[^A-Za-z0-9_]/g, "?")}.`);
      continue;
    }
    if (out.usdPrice === undefined && out.tokensPerSol === undefined && out.flatFeeAtomic === undefined) {
      problems.push(`Mint rate for ${mint} sets none of usdPrice, tokensPerSol, flatFeeAtomic.`);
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

function randomNonce64(): bigint {
  const arr = new Uint32Array(2);
  crypto.getRandomValues(arr);
  return (BigInt(arr[0]) << 32n) | BigInt(arr[1] | 1);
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
        const bufNonce = randomNonce64();
        const pda = deriveProofBufPda(this.programId, this.feePayer, bufNonce);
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

export interface CustomMintRate {
  /** USD price per 1 whole token (e.g. `1.0` for a USD stablecoin, `0.00002` for BONK). */
  usdPrice?: number;
  /** Whole tokens per 1 SOL (e.g. `180` if 1 SOL = 180 tokens). */
  tokensPerSol?: number;
  /** Fixed flat fee in atomic units for this mint. */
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
  /** Live lamports-per-byte rent factor (Mainnet SIMD-0437-3 = `2,575` lpb). */
  lamportsPerByte?: number;
  baseTxFeeLamports?: bigint;
  marginBps?: number;
  /** Rate-limit units per client per minute (a relay costs 10, a quote 4, a witness 2, any other request 1). */
  maxRequestsPerMinute?: number;
  quoteTtlMs?: number;
  /**
   * Daily operator budget: lamports the operator sponsors (subsidized relays, unpaid card gas) plus
   * lamports it has fronted for relays that have not settled yet or failed after broadcast.
   */
  maxDailySponsoredLamports?: bigint;
  /**
   * Mints whose relay fee may be priced by the live oracle. Without an entry here a fee is only
   * collected in SOL, a verified USD stablecoin, or a mint listed in `mintRates`.
   */
  livePriceMints?: string[];
  /** Largest accepted deviation, in basis points, of the live SOL/USD price from `solPriceUsd` when both are configured. */
  solPriceBandBps?: number;
  /**
   * Shared store for both the rate limiter and the daily operator budget (for deployment-wide
   * limits across replicas). Without it each has its own bounded in-memory table, so a flood of
   * rate-limit keys can never crowd out the budget counter.
   */
  counterStore?: GatewayCounterStore;
  /** Store for rate-limit buckets only; takes precedence over `counterStore`. */
  rateLimitStore?: GatewayCounterStore;
  /** Store for the daily operator budget only; takes precedence over `counterStore`. */
  budgetStore?: GatewayCounterStore;
  corsOrigins?: string[];
  autoCreateAtas?: boolean;
  /** Maximum Solana transaction wire size in bytes (`4096` today; `8192` SIMD-0742 Jan 2027; `12288` Feb 2027). */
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
  /** Explicitly mark a SOL quote as Native SOL (`ASSET_KIND.NATIVE_SOL`, `feeDest = feeOwner`) vs SPL WSOL (`feeDest = operator WSOL ATA`). `mint === "11111111111111111111111111111111"` is always Native SOL. */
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
}

export interface FeeQuoteResult {
  quoteId: string;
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
  quotedLamportsTotal: string;
  feeDenomination: "lamports" | "micro-usdc" | "atomic";
  totalFeeAtomic: string;
  feeMint: string;
  feeAta: string;
  /**
   * Whether the fee token account exists on-chain, as read from Solana (a positive answer is reused
   * for 60 s). Absent when no token account was looked up: the quote collects no fee, the fee is paid
   * in native SOL to the operator's wallet, or the gateway has no account reader.
   */
  feeAtaExists?: boolean;
  /** Canonical alias of `feeAta` (native SOL fee-payer pubkey for SOL, or token ATA for SPL/Token-2022). */
  feeDest: string;
  feeDestExists?: boolean;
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

function pow10BigInt(decimals: number): bigint {
  let out = 1n;
  for (let i = 0; i < decimals; i++) out *= 10n;
  return out;
}

function convertLamportsToTokenAtomic(totalLamports: bigint, tokensPerSol: number, decimals: number): bigint {
  if (totalLamports <= 0n) return 0n;
  if (!Number.isFinite(tokensPerSol) || tokensPerSol <= 0) {
    throw new GatewayHttpError(422, "UNPRICED_MINT", "Invalid positive exchange rate for token pricing.");
  }
  const SCALE = 1_000_000_000n;
  const scaledRate = BigInt(Math.max(1, Math.round(tokensPerSol * 1_000_000_000)));
  const decScale = pow10BigInt(Math.max(0, Math.min(18, decimals)));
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

interface StoredQuote {
  /** What the quote has been used for (a spend's nullifier, a card tap); it can be used for nothing else. */
  usedFor?: string;
  quote: FeeQuoteResult;
  operation: GatewayOperation;
  suiteId: number;
  kemCount: number;
  nOut: number;
  extraAtaCount: number;
  minRequiredAtomic: bigint;
  expectedFeeAta: string;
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
  private readonly budgetCounters: GatewayCounterStore;
  /** Units used this minute by clients that arrived while the rate table was full. */
  private rateOverflow = { window: -1, used: 0 };
  /** Last accepted live USD price per mint, for the band a new price must stay within. */
  private readonly acceptedPrices = new LruMap<string, { priceUsd: number; atMs: number }>(256);
  private readonly storedQuotes = new LruMap<string, StoredQuote>(1_024);
  /** Accounts seen to exist, by address, with the time of the lookup (existence is re-read after 60 s). */
  private readonly seenAccounts = new LruMap<string, number>(256);

  constructor(cfg: GatewayPolicyConfig) {
    const feeOwner = cfg.feeOwner?.trim() || cfg.feePayer;
    const mintPolicy: GatewayMintPolicy =
      cfg.mintPolicy ?? (cfg.supportedMints && cfg.supportedMints.length > 0 ? "allowlist" : "any");
    const pricingMode: GatewayPricingMode = cfg.pricingMode ?? "cost-recovery";
    const advertisedMints =
      cfg.supportedMints && cfg.supportedMints.length > 0
        ? [...cfg.supportedMints]
        : [
            ...defaultKnownPricedMintsForCluster(cfg.cluster),
            ...Object.keys(cfg.mintRates ?? {}),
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
    this.rateCounters = cfg.rateLimitStore ?? cfg.counterStore ?? new InMemoryCounterStore({ maxKeys: 50_000 });
    this.budgetCounters = cfg.budgetStore ?? cfg.counterStore ?? new InMemoryCounterStore({ maxKeys: 64 });
    const mintRates = validateMintRates(cfg.mintRates);
    this.inspector = cfg.inspector;
    this.priceOracle = cfg.priceOracle;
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
      maxDailySponsoredLamports: cfg.maxDailySponsoredLamports ?? 250_000_000n,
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
  private async rentFor(space: number): Promise<bigint> {
    return this.inspector
      ? this.inspector.getMinimumBalanceForRentExemption(space)
      : BigInt(space + 128) * BigInt(this.config.lamportsPerByte);
  }

  /** Computes exact lamport cost components (adaptive 4/8/12 kB TX count + amortized Leaf/NF/Memo/CT page rent). */
  private computeLamportComponents(params: {
    operation: GatewayOperation;
    suiteId: number;
    isResumable?: boolean;
    kemCount: number;
    nOut: number;
    ataCreationRentLamports: bigint;
    ticketRentLamports: bigint;
  }): {
    estimatedTxCount: number;
    baseFee: bigint;
    ledgerAmort: bigint;
    kemAmort: bigint;
    ataRent: bigint;
    ticketRent: bigint;
    totalLamports: bigint;
  } {
    const lpb = BigInt(this.config.lamportsPerByte);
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
    const chunkPayload = Math.max(512, this.config.maxTxSize - sigBytes - 200);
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
    const totalLamports = (sub * BigInt(10_000 + this.config.marginBps)) / 10_000n;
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
  async assertRelayableMint(mint: string, tokenProgram?: string): Promise<void> {
    this.assertMintAllowed(mint);
    if (mint === SYSTEM_PROGRAM_ID || !this.inspector) return;
    const info = await this.inspector.inspectMint(mint);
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
  }

  private recordQuote(
    quote: FeeQuoteResult,
    meta: { suiteId: number; kemCount: number; nOut: number; extraAtaCount: number },
  ): void {
    this.storedQuotes.set(quote.quoteId, {
      quote,
      operation: canonicalOp(quote.operation),
      suiteId: meta.suiteId,
      kemCount: meta.kemCount,
      nOut: meta.nOut,
      extraAtaCount: meta.extraAtaCount,
      minRequiredAtomic: BigInt(quote.totalFeeAtomic),
      expectedFeeAta: quote.feeAta,
    });
  }

  getStoredQuote(quoteId: string, nowMs = Date.now()): StoredQuote | null {
    const rec = this.storedQuotes.get(quoteId);
    if (!rec) return null;
    if (rec.quote.expiresAtMs <= nowMs) {
      this.storedQuotes.delete(quoteId);
      return null;
    }
    return rec;
  }

  /** UTC date (`YYYY-MM-DD`) whose daily operator budget a reservation taken at `nowMs` belongs to. */
  budgetDay(nowMs = Date.now()): string {
    return new Date(nowMs).toISOString().slice(0, 10);
  }

  /**
   * Holds lamports in today's operator budget, or throws `429 DAILY_BUDGET_REACHED`. Returns the
   * budget day the hold belongs to, which is the day a later release must name.
   */
  async reserveSponsoredLamports(lamports: bigint, nowMs = Date.now()): Promise<string> {
    const day = this.budgetDay(nowMs);
    if (lamports <= 0n) return day;
    const ok = await this.budgetCounters.add(
      `budget|${day}`,
      Number(lamports),
      Number(this.config.maxDailySponsoredLamports),
      48 * 3_600_000,
    );
    if (!ok) {
      throw new GatewayHttpError(
        429,
        "DAILY_BUDGET_REACHED",
        `This gateway has committed its daily operator budget (${Number(this.config.maxDailySponsoredLamports) / 1e9} SOL/day). Submit directly on Solana (Direct Self-Pay) or retry after UTC midnight.`,
      );
    }
    return day;
  }

  /**
   * Returns lamports to the budget of `budgetDay` (the day they were reserved): a relay that never
   * broadcast, fees a settlement reimbursed, or rent the program refunded.
   */
  async releaseSponsoredLamports(lamports: bigint, budgetDay = this.budgetDay()): Promise<void> {
    if (lamports <= 0n) return;
    await this.budgetCounters.subtract(`budget|${budgetDay}`, Number(lamports));
  }

  async getDailySponsoredLamports(nowMs = Date.now()): Promise<bigint> {
    return BigInt(Math.trunc(await this.budgetCounters.get(`budget|${this.budgetDay(nowMs)}`)));
  }

  /** Reads whether an account exists; a positive answer is reused for 60 s. `undefined` without an account reader. */
  private async lookupAccountExists(address: string, nowMs: number): Promise<boolean | undefined> {
    if (!this.inspector) return undefined;
    const seenAt = this.seenAccounts.get(address);
    if (seenAt !== undefined && nowMs - seenAt < 60_000) return true;
    const exists = await this.inspector.accountExists(address);
    if (exists) this.seenAccounts.set(address, nowMs);
    return exists;
  }

  private normalizeQuoteParams(params: QuoteRequestParams): {
    suiteId: number;
    kemCount: number;
    nOut: number;
    extraAtaCount: number;
  } {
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
    if (typeof rawKem !== "number" || !Number.isInteger(rawKem) || rawKem < 0 || rawKem > 1) {
      throw new GatewayHttpError(400, "INVALID_REQUEST", "kemCount must be 0 or 1.");
    }
    const defaultNOut = params.operation === "exit" || isCardOperation(params.operation) ? 0 : 2;
    const rawNOut = params.nOut ?? defaultNOut;
    if (typeof rawNOut !== "number" || !Number.isInteger(rawNOut) || rawNOut < 0 || rawNOut > 3) {
      throw new GatewayHttpError(400, "INVALID_REQUEST", "nOut must be an integer between 0 and 3.");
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
  async quoteAsync(params: QuoteRequestParams, nowMs = Date.now()): Promise<FeeQuoteResult> {
    const norm = this.normalizeQuoteParams(params);
    this.assertMintAllowed(params.mint);

    const mintInfo: OnChainMintInfo = this.inspector
      ? await this.inspector.inspectMint(params.mint)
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
    if (collectsTokenFee && !isNativeSol) {
      feeAtaExists = await this.lookupAccountExists(feeAta, nowMs);
      if (feeAtaExists === false) {
        if (!this.config.autoCreateAtas) {
          throw new GatewayHttpError(
            503,
            "FEE_ACCOUNT_MISSING",
            `This gateway's fee account for ${params.mint} does not exist and it does not create token accounts (AUTO_CREATE_ATAS=false). Pay the fee in another asset or submit directly on Solana (Direct Self-Pay).`,
            { mint: params.mint, feeAta },
          );
        }
        missingAtaCount += 1;
      }
    }

    let ataRentLamports = 0n;
    if (missingAtaCount > 0) {
      if (mintInfo.ataSpace < 165) {
        throw new GatewayHttpError(400, "INVALID_REQUEST", "Token-account creation cannot be quoted for an asset without token accounts.");
      }
      ataRentLamports = (await this.rentFor(mintInfo.ataSpace)) * BigInt(missingAtaCount);
    }
    const ticketRentLamports = params.operation === "heavy_swap" ? await this.rentFor(DEFI_TICKET_SIZE) : 0n;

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

    return this.buildFinalQuote(params, mintInfo, feeAtaExists, ataRentLamports, ticketRentLamports, livePrices, nowMs, norm);
  }

  /**
   * SOL/USD used to convert a lamport cost into a USD-priced fee. The live oracle price is used when
   * available; when the operator also configured `solPriceUsd`, a live price further than
   * `solPriceBandBps` from it is refused, and `solPriceUsd` alone is used when the oracle has no answer.
   * Without `solPriceUsd` the band is applied against the last live price this gateway accepted.
   */
  private resolveSolUsd(
    livePrices: Record<string, { priceUsd: number; timestampMs: number }> | null,
    nowMs: number,
  ): {
    solUsd: number;
    timestampMs?: number;
  } {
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
        this.acceptLivePrice(WSOL_MINT, live.priceUsd, nowMs, "SOL_PRICE_OUT_OF_BAND");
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
   * Accepts or refuses a live USD price. With no operator reference, a price is compared with the
   * last one accepted for the same mint in the past hour and refused when it has moved by more than
   * `solPriceBandBps`; the first price, or one arriving after an hour without an accepted price, is
   * taken as it is (the oracle client bounds it to a positive value below 10,000,000 USD).
   */
  private acceptLivePrice(mint: string, priceUsd: number, nowMs: number, code: string): void {
    const last = this.acceptedPrices.get(mint);
    if (last && nowMs - last.atMs < PRICE_BAND_MEMORY_MS) {
      const deviationBps = (Math.abs(priceUsd - last.priceUsd) / last.priceUsd) * 10_000;
      if (deviationBps > this.config.solPriceBandBps) {
        throw new GatewayHttpError(
          503,
          code,
          "A live price moved further than this gateway's band allows since the last one it accepted, so fees in this mint are paused. Pay the fee in SOL, submit directly on Solana (Direct Self-Pay), or retry later.",
        );
      }
    }
    this.acceptedPrices.set(mint, { priceUsd, atMs: nowMs });
  }

  private buildFinalQuote(
    params: QuoteRequestParams,
    mintInfo: OnChainMintInfo,
    feeAtaExists: boolean | undefined,
    ataRentLamports: bigint,
    ticketRentLamports: bigint,
    livePrices: Record<string, { priceUsd: number; timestampMs: number }> | null,
    nowMs: number,
    norm: { suiteId: number; kemCount: number; nOut: number; extraAtaCount: number },
  ): FeeQuoteResult {
    const { estimatedTxCount, baseFee, ledgerAmort, kemAmort, ataRent, ticketRent, totalLamports } = this.computeLamportComponents({
      operation: params.operation,
      suiteId: norm.suiteId,
      isResumable: params.isResumable,
      kemCount: norm.kemCount,
      nOut: norm.nOut,
      ataCreationRentLamports: ataRentLamports,
      ticketRentLamports,
    });

    const isUsdc = params.mint === USDC_MINT_MAINNET || params.mint === USDC_MINT_DEVNET;
    const isNativeSolFee = params.mint === SYSTEM_PROGRAM_ID || Boolean(params.isNativeSol);
    const isLamportDenom = isNativeSolFee || params.mint === WSOL_MINT;
    const feeAta = isNativeSolFee ? this.config.feeOwner : this.resolveFeeAta(params.mint, mintInfo.tokenProgram);
    const rand = crypto.getRandomValues(new Uint8Array(8));
    const qid = "q1_" + Array.from(rand, (b) => b.toString(16).padStart(2, "0")).join("");

    // What the fee has to cover. On a subsidized gateway that is only the rent a heavy swap locks and
    // the program later refunds to whoever settles (ticket, escrow and fee token accounts), unmarked-up.
    const subsidized = this.config.pricingMode === "subsidized";
    const chargedLamports = subsidized ? ticketRent + ataRent : totalLamports;
    if (!this.chargesFee(params.operation, norm.extraAtaCount)) {
      const quote: FeeQuoteResult = {
        quoteId: qid,
        expiresAtMs: nowMs + this.config.quoteTtlMs,
        operation: params.operation,
        suiteId: norm.suiteId,
        estimatedTxCount,
        baseFeeLamports: baseFee.toString(),
        amortizedLedgerRentLamports: ledgerAmort.toString(),
        amortizedKemRentLamports: kemAmort.toString(),
        ataCreationRentLamports: ataRent.toString(),
        escrowTicketRentLamports: ticketRent.toString(),
        quotedLamportsTotal: totalLamports.toString(),
        feeDenomination: isLamportDenom ? "lamports" : isUsdc ? "micro-usdc" : "atomic",
        totalFeeAtomic: "0",
        feeMint: isNativeSolFee ? SYSTEM_PROGRAM_ID : params.mint,
        feeAta,
        feeDest: feeAta,
        ...(feeAtaExists !== undefined ? { feeAtaExists, feeDestExists: feeAtaExists } : {}),
        mintDecimals: mintInfo.decimals,
        tokenProgram: isNativeSolFee ? SYSTEM_PROGRAM_ID : mintInfo.tokenProgram,
        pricingMode: this.config.pricingMode,
        pricingSource: "subsidized",
        ...(mintInfo.transferFeeBps > 0 ? { transferFeeBps: mintInfo.transferFeeBps } : {}),
      };
      this.recordQuote(quote, norm);
      return quote;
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
        const { solUsd } = this.resolveSolUsd(livePrices, nowMs);
        netFeeAtomic = convertLamportsToTokenAtomic(chargedLamports, solUsd / customRate.usdPrice, mintInfo.decimals);
      } else {
        throw new GatewayHttpError(422, "UNPRICED_MINT", `Invalid operator rate entry for mint ${params.mint}.`);
      }
    } else if (stableSet.has(params.mint)) {
      const { solUsd, timestampMs } = this.resolveSolUsd(livePrices, nowMs);
      feeDenomination = isUsdc ? "micro-usdc" : "atomic";
      pricingSource = "stablecoin";
      priceTimestampMs = timestampMs ?? nowMs;
      const converted = convertLamportsToTokenAtomic(chargedLamports, solUsd, mintInfo.decimals);
      const minFloor = mintInfo.decimals === 6 ? 100n : 1n;
      netFeeAtomic = converted < minFloor ? minFloor : converted;
    } else if (this.config.livePriceMints.includes(params.mint) && livePrices?.[params.mint]) {
      const { solUsd, timestampMs } = this.resolveSolUsd(livePrices, nowMs);
      const tokUsd = livePrices[params.mint].priceUsd;
      this.acceptLivePrice(params.mint, tokUsd, nowMs, "TOKEN_PRICE_OUT_OF_BAND");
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

    if (mintInfo.transferFeeBps > 0) {
      const t22Fee = computeToken2022TransferFee(totalFeeAtomic, mintInfo.transferFeeBps, mintInfo.transferFeeMax);
      if (totalFeeAtomic - t22Fee < netFeeAtomic) {
        throw new GatewayHttpError(422, "UNSUPPORTED_MINT", `Transfer fee on ${params.mint} prevents net fee recovery.`);
      }
    }

    const quote: FeeQuoteResult = {
      quoteId: qid,
      expiresAtMs: nowMs + this.config.quoteTtlMs,
      operation: params.operation,
      suiteId: norm.suiteId,
      estimatedTxCount,
      baseFeeLamports: baseFee.toString(),
      amortizedLedgerRentLamports: ledgerAmort.toString(),
      amortizedKemRentLamports: kemAmort.toString(),
      ataCreationRentLamports: ataRent.toString(),
      escrowTicketRentLamports: ticketRent.toString(),
      quotedLamportsTotal: totalLamports.toString(),
      feeDenomination,
      totalFeeAtomic: totalFeeAtomic.toString(),
      feeMint: isNativeSolFee ? SYSTEM_PROGRAM_ID : params.mint,
      feeAta,
      feeDest: feeAta,
      ...(feeAtaExists !== undefined ? { feeAtaExists, feeDestExists: feeAtaExists } : {}),
      mintDecimals: mintInfo.decimals,
      tokenProgram: isNativeSolFee ? SYSTEM_PROGRAM_ID : mintInfo.tokenProgram,
      pricingMode: this.config.pricingMode,
      pricingSource,
      priceTimestampMs,
      ...(mintInfo.transferFeeBps > 0 ? { transferFeeBps: mintInfo.transferFeeBps } : {}),
    };
    this.recordQuote(quote, norm);
    return quote;
  }

  /**
   * Pre-upload policy for an operator-signed relay: mint allow-list, fee amount and fee account, and
   * the hold the relay places on the daily operator budget before its first transaction is broadcast.
   *
   * The budget counts lamports the operator has fronted and not got back. A relay holds everything it
   * may front: a transaction fee for every upload its actual proof needs, for the settlement, and
   * for the spare transactions a failed relay can send (account cleanup, one settlement retry); the
   * rent of the token accounts it creates; the `DefiTicket` rent of a heavy swap; the rent of an
   * `ImtShard` the settlement would be the first to write; and, on a subsidized gateway, its share of
   * amortized page rent. When the settlement confirms, the hold shrinks to what the relay's fee did
   * not repay: nothing on a cost-recovery gateway whose fee covered the cost, and the fees and rent
   * the operator sponsored on a subsidized one. A relay that fails after broadcasting keeps its hold.
   *
   * A `quoteId` must name a live quote: an unknown or expired one is an error, never ignored. A quote
   * is used for one thing (`quoteUse`, the spend's nullifier or the card tap); a retry of the same
   * spend may reuse it until it expires, a different spend may not. Without a `quoteId` the fee must
   * meet a quote computed at relay time in full.
   */
  async enforceVaultRelayPolicy(params: {
    operation: "spend" | "swap" | "heavy_swap" | "exit" | "card_pay";
    suiteId: number;
    isResumable?: boolean;
    quoteId?: string;
    /** What the quote is being used for; the same quote cannot be used for anything else. */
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
    /** `ImtShard` accounts the settlement would create (0..2). */
    newShards?: number;
  }): Promise<RelayBudgetReservation> {
    const actualKem = Math.max(0, Math.min(1, params.kemCount ?? 0));
    const actualNOut = Math.max(0, Math.min(3, params.nOut ?? 1));
    const actualExtraAtas = Math.max(0, Math.min(4, params.missingAtaCount ?? 0));
    const isCard = isCardOperation(params.operation);

    for (const mint of new Set([...(params.assetMints ?? []), ...(params.feeMint ? [params.feeMint] : [])])) {
      this.assertMintAllowed(mint);
    }

    const charged = this.chargesFee(params.operation, actualExtraAtas);
    let pricedBy: FeeQuoteResult | null = null;
    if (charged) {
      if (!params.feeMint || !params.feeDest || params.feeAmount <= 0n) {
        throw new GatewayHttpError(
          402,
          "FEE_REQUIRED",
          this.config.pricingMode === "subsidized"
            ? "A heavy swap pays the rent its ticket and escrow accounts lock, because the program refunds that rent to whoever settles the ticket. Call POST /v1/quote first and include its feeMint, feeAta and totalFeeAtomic."
            : "This cost-recovery gateway requires a relayer fee in the settlement instruction. Call POST /v1/quote first and include its feeMint, feeAta, and totalFeeAtomic (or submit via Direct Self-Pay).",
        );
      }
      pricedBy = await this.priceRelay(params, { kem: actualKem, nOut: actualNOut, extraAtas: actualExtraAtas });
    } else if (params.quoteId !== undefined) {
      // A fee-free relay still names a live quote when it names one at all.
      this.requireStoredQuote(params.quoteId);
    }

    // What the operator fronts.
    const baseFee = this.config.baseTxFeeLamports;
    const sigBytes = this.config.signerScheme === "ml-dsa-44" ? 3_734 : this.config.txVersion === 2 ? 65 : 64;
    const smallestChunk = Math.max(512, this.config.maxTxSize - sigBytes - 300);
    const proofBytes = Math.max(0, Math.floor(params.proofBytes ?? 0));
    const resumable = params.suiteId === SUITE_2IN_UNION || Boolean(params.isResumable);
    const uploadTxs = isCard ? 0 : Math.ceil(proofBytes / smallestChunk);
    const settlementTxs = isCard ? 1 : resumable ? 2 : 1;
    const spareTxs = isCard ? 0 : resumable ? RESUMABLE_RELAY_SPARE_TXS : DIRECT_RELAY_SPARE_TXS;
    const successFees = BigInt(uploadTxs + settlementTxs) * baseFee;
    const spareFees = BigInt(spareTxs) * baseFee;
    const shardRent = BigInt(Math.max(0, Math.min(2, params.newShards ?? 0))) * (await this.rentFor(IMT_SHARD_SIZE));
    const ataRent = pricedBy
      ? BigInt(pricedBy.ataCreationRentLamports ?? "0")
      : actualExtraAtas > 0
        ? BigInt(actualExtraAtas) * (await this.rentFor(MAX_SPONSORED_TOKEN_ACCOUNT_SPACE))
        : 0n;
    const ticketRent = params.operation === "heavy_swap" ? await this.rentFor(DEFI_TICKET_SIZE) : 0n;
    let amortized = 0n;
    if (this.config.pricingMode === "subsidized" && !isCard) {
      const comp = this.computeLamportComponents({
        operation: params.operation,
        suiteId: params.suiteId,
        isResumable: params.isResumable,
        kemCount: actualKem,
        nOut: actualNOut,
        ataCreationRentLamports: 0n,
        ticketRentLamports: 0n,
      });
      amortized = comp.ledgerAmort + comp.kemAmort;
    }
    const successCost = successFees + shardRent + ataRent + ticketRent + amortized;
    const lamports = successCost + spareFees;
    // What the fee gives back, in lamports: the whole quoted cost on a cost-recovery gateway, the
    // refundable rent on a subsidized one.
    const repaid = !pricedBy
      ? 0n
      : this.config.pricingMode === "subsidized"
        ? ticketRent + ataRent
        : BigInt(pricedBy.quotedLamportsTotal);
    const outstandingAfterConfirm = successCost > repaid ? successCost - repaid : 0n;
    const budgetDay = await this.reserveSponsoredLamports(lamports);
    return {
      lamports,
      releaseOnConfirm: lamports - outstandingAfterConfirm,
      budgetDay,
      createsFeeAccount: pricedBy?.feeAtaExists === false,
    };
  }

  /** The live quote stored under `quoteId`, or `422 QUOTE_EXPIRED`. */
  private requireStoredQuote(quoteId: string): StoredQuote {
    const bound = this.getStoredQuote(quoteId);
    if (!bound) {
      throw new GatewayHttpError(
        422,
        "QUOTE_EXPIRED",
        "This quoteId is unknown or has expired. Request a fresh quote with POST /v1/quote and build the settlement from it.",
      );
    }
    return bound;
  }

  /** Checks a fee-paying relay against its quote (bound by `quoteId`, or computed now) and returns that quote. */
  private async priceRelay(
    params: {
      operation: "spend" | "swap" | "heavy_swap" | "exit" | "card_pay";
      suiteId: number;
      isResumable?: boolean;
      quoteId?: string;
      quoteUse?: string;
      feeMint?: string;
      feeDest?: string;
      feeTokenProgram?: string;
      feeAmount: bigint;
    },
    scope: { kem: number; nOut: number; extraAtas: number },
  ): Promise<FeeQuoteResult> {
    const feeMint = params.feeMint!;
    const feeDest = params.feeDest!;
    const isNativeSolFee = feeMint === SYSTEM_PROGRAM_ID;
    if (params.quoteId !== undefined) {
      const bound = this.requireStoredQuote(params.quoteId);
      const opMatch =
        bound.operation === canonicalOp(params.operation) ||
        (bound.operation === "spend" && canonicalOp(params.operation) === "exit");
      if (!opMatch) {
        throw new GatewayHttpError(
          422,
          "QUOTE_OPERATION_MISMATCH",
          `Quote ${params.quoteId} was issued for "${bound.operation}", not "${params.operation}". Request a fresh quote.`,
        );
      }
      if (bound.suiteId !== params.suiteId) {
        throw new GatewayHttpError(
          422,
          "QUOTE_SCOPE_MISMATCH",
          `Quote ${params.quoteId} was issued for suiteId=${bound.suiteId}, not suiteId=${params.suiteId}. Request a fresh quote.`,
        );
      }
      if (bound.quote.feeMint !== feeMint) {
        throw new GatewayHttpError(
          422,
          "QUOTE_MINT_MISMATCH",
          `Quote ${params.quoteId} was issued for ${bound.quote.feeMint}, not ${feeMint}. Request a fresh quote.`,
        );
      }
      if (bound.kemCount < scope.kem || bound.nOut < scope.nOut || bound.extraAtaCount < scope.extraAtas) {
        throw new GatewayHttpError(
          422,
          "QUOTE_SCOPE_MISMATCH",
          `Quote ${params.quoteId} does not cover this relay's scope (kem=${scope.kem}, nOut=${scope.nOut}, extraAtas=${scope.extraAtas}).`,
        );
      }
      if (bound.expectedFeeAta !== feeDest) {
        throw new GatewayHttpError(
          422,
          "INVALID_FEE_ACCOUNT",
          `Fee destination ${feeDest} does not match this gateway's expected fee destination ${bound.expectedFeeAta}.`,
        );
      }
      if (params.feeAmount < bound.minRequiredAtomic) {
        throw new GatewayHttpError(
          402,
          "INSUFFICIENT_FEE",
          `Settlement fee ${params.feeAmount} is below quoted minimum ${bound.minRequiredAtomic} for ${feeMint}.`,
        );
      }
      if (params.isResumable && params.suiteId === SUITE_1IN_UNION) {
        // A suite-1 spend relayed through the 2-stage path costs one more transaction than a quote
        // issued without `isResumable` covers.
        const resumableFloor = this.computeLamportComponents({
          operation: params.operation,
          suiteId: params.suiteId,
          isResumable: true,
          kemCount: scope.kem,
          nOut: scope.nOut,
          ataCreationRentLamports: BigInt(bound.quote.ataCreationRentLamports ?? "0"),
          ticketRentLamports: BigInt(bound.quote.escrowTicketRentLamports ?? "0"),
        });
        if (this.config.pricingMode !== "subsidized" && BigInt(bound.quote.quotedLamportsTotal) < resumableFloor.totalLamports) {
          throw new GatewayHttpError(
            422,
            "QUOTE_SCOPE_MISMATCH",
            `Quote ${params.quoteId} did not include 2-stage resumable verification overhead. Re-quote with isResumable=true.`,
          );
        }
      }
      if (params.quoteUse !== undefined) {
        if (bound.usedFor !== undefined && bound.usedFor !== params.quoteUse) {
          throw new GatewayHttpError(
            409,
            "QUOTE_ALREADY_USED",
            `Quote ${params.quoteId} was already used for another payment. Request a fresh quote for this one.`,
          );
        }
        bound.usedFor = params.quoteUse;
      }
      return bound.quote;
    }

    const liveQuote = await this.quoteAsync({
      operation: params.operation,
      mint: feeMint,
      isNativeSol: isNativeSolFee,
      isResumable: params.isResumable,
      suiteId: params.suiteId,
      kemCount: scope.kem,
      nOut: scope.nOut as 0 | 1 | 2 | 3,
      extraAtaCount: scope.extraAtas,
    });
    const expectedFeeDest = isNativeSolFee
      ? this.config.feeOwner
      : this.resolveFeeAta(feeMint, params.feeTokenProgram ?? liveQuote.tokenProgram);
    if (feeDest !== expectedFeeDest && feeDest !== liveQuote.feeAta) {
      throw new GatewayHttpError(
        422,
        "INVALID_FEE_ACCOUNT",
        `Fee destination ${feeDest} does not match this gateway's fee account ${expectedFeeDest} for ${feeMint}.`,
      );
    }
    const minRequired = BigInt(liveQuote.totalFeeAtomic);
    if (params.feeAmount < minRequired) {
      throw new GatewayHttpError(
        402,
        "INSUFFICIENT_FEE",
        `Settlement fee ${params.feeAmount} is below the required ${minRequired} atomic units of ${feeMint}. Call POST /v1/quote and send its quoteId with the relay, so the price you built the settlement from is the one that is checked.`,
      );
    }
    return liveQuote;
  }
}

/** The hold one relay places on the daily operator budget, and how much of it a confirmed settlement returns. */
export interface RelayBudgetReservation {
  /** Lamports held while the relay runs. */
  lamports: bigint;
  /** Part of the hold released when the settlement confirms (repaid by the fee, or never spent). */
  releaseOnConfirm: bigint;
  /** UTC date of the daily budget the hold was taken from; releases name this day. */
  budgetDay: string;
  /** Whether the fee was priced to include creating the gateway's own fee token account. */
  createsFeeAccount: boolean;
}
