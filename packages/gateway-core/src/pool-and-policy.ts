/**
 * Zero-Capital-Lockup `ProofBuf` Slot Allocator, Dynamic Multi-Asset Policy & Fee Quoter,
 * and Pre-Upload Enforcement Engine for `audren-gateway/v1`.
 */

import {
  COMPACT_MEMO_CAP,
  COMPACT_MEMO_PAGE_SIZE,
  CT_PAGE_SIZE,
  LEAF_PAGE_CAP,
  LEAF_PAGE_SIZE,
  NF_PAGE_CAP,
  NF_PAGE_SIZE,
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

  constructor(opts: { programId: string; feePayer: string; maxConcurrent?: number; ttlMs?: number }) {
    this.programId = opts.programId;
    this.feePayer = opts.feePayer;
    this.maxConcurrent = Math.max(1, Math.min(32, Math.floor(opts.maxConcurrent ?? 4)));
    this.ttlMs = opts.ttlMs ?? 120_000;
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
  maxRequestsPerMinute?: number;
  quoteTtlMs?: number;
  maxDailySponsoredLamports?: bigint;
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
  quotedLamportsTotal: string;
  feeDenomination: "lamports" | "micro-usdc" | "atomic";
  totalFeeAtomic: string;
  feeMint: string;
  feeAta: string;
  feeAtaExists: boolean;
  /** Canonical alias of `feeAta` (native SOL fee-payer pubkey for SOL, or token ATA for SPL/Token-2022). */
  feeDest: string;
  feeDestExists: boolean;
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
  private readonly reqLog = new Map<string, number[]>();
  private readonly storedQuotes = new Map<string, StoredQuote>();
  private dailySponsored = { dayKey: "", lamports: 0n };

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
      mintRates: { ...(cfg.mintRates ?? {}) },
      solPriceUsd: cfg.solPriceUsd,
      lamportsPerByte: cfg.lamportsPerByte ?? 2_575,
      baseTxFeeLamports: cfg.baseTxFeeLamports ?? 6_000n,
      marginBps: cfg.marginBps ?? 500,
      maxRequestsPerMinute: cfg.maxRequestsPerMinute ?? 120,
      quoteTtlMs: cfg.quoteTtlMs ?? 60_000,
      maxDailySponsoredLamports: cfg.maxDailySponsoredLamports ?? 250_000_000n,
      corsOrigins: cfg.corsOrigins && cfg.corsOrigins.length > 0 ? [...cfg.corsOrigins] : ["*"],
      autoCreateAtas: cfg.autoCreateAtas ?? true,
      maxTxSize: cfg.maxTxSize ?? 4_096,
      signerScheme: cfg.signerScheme ?? "ed25519",
      txVersion: cfg.txVersion ?? (cfg.signerScheme === "ml-dsa-44" ? 2 : 1),
      configBlockers: [...(cfg.configBlockers ?? [])],
    };
  }

  checkRateLimit(clientKey: string, nowMs = Date.now()): boolean {
    const winStart = nowMs - 60_000;
    if (this.reqLog.size >= 1_024) {
      for (const [k, ts] of this.reqLog) {
        if (ts.length === 0 || ts[ts.length - 1] <= winStart) this.reqLog.delete(k);
      }
      while (this.reqLog.size >= 10_000) {
        const oldest = this.reqLog.keys().next().value;
        if (oldest === undefined) break;
        this.reqLog.delete(oldest);
      }
    }
    const prev = (this.reqLog.get(clientKey) ?? []).filter((t) => t > winStart);
    if (prev.length >= this.config.maxRequestsPerMinute) {
      this.reqLog.set(clientKey, prev);
      return false;
    }
    prev.push(nowMs);
    this.reqLog.set(clientKey, prev);
    return true;
  }

  /** Derives or returns the exact fee settlement ATA for any mint (Classic SPL or Token-2022). */
  resolveFeeAta(mint: string, tokenProgram = SPL_TOKEN_PROGRAM_ID): string {
    const explicit = this.explicitFeeAtas[mint];
    if (explicit) return explicit;
    const derived = deriveAssociatedTokenAddress(this.config.feeOwner, mint, tokenProgram);
    this.config.feeAtas[mint] = derived;
    return derived;
  }

  /** Computes exact lamport cost components (adaptive 4/8/12 kB TX count + amortized Leaf/NF/Memo/CT page rent). */
  private computeLamportComponents(params: {
    operation: GatewayOperation;
    suiteId: number;
    isResumable?: boolean;
    kemCount: number;
    nOut: number;
    ataCreationRentLamports: bigint;
  }): {
    estimatedTxCount: number;
    baseFee: bigint;
    ledgerAmort: bigint;
    kemAmort: bigint;
    ataRent: bigint;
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
      return { estimatedTxCount: 1, baseFee, ledgerAmort: 0n, kemAmort: 0n, ataRent, totalLamports };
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
    const sub = baseFee + ledgerAmort + kemAmort + ataRent;
    const totalLamports = (sub * BigInt(10_000 + this.config.marginBps)) / 10_000n;
    return { estimatedTxCount, baseFee, ledgerAmort, kemAmort, ataRent, totalLamports };
  }

  private assertMintAllowedByPolicy(mint: string): void {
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

  private recordQuote(
    quote: FeeQuoteResult,
    meta: { suiteId: number; kemCount: number; nOut: number; extraAtaCount: number },
  ): void {
    const now = Date.now();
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
    if (this.storedQuotes.size > 1024) {
      for (const [k, v] of this.storedQuotes) {
        if (v.quote.expiresAtMs <= now) this.storedQuotes.delete(k);
      }
      while (this.storedQuotes.size > 1024) {
        const oldest = this.storedQuotes.keys().next().value;
        if (oldest === undefined) break;
        this.storedQuotes.delete(oldest);
      }
    }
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

  reserveSponsoredLamports(lamports: bigint, nowMs = Date.now()): void {
    const dayKey = new Date(nowMs).toISOString().slice(0, 10);
    if (this.dailySponsored.dayKey !== dayKey) {
      this.dailySponsored = { dayKey, lamports: 0n };
    }
    if (this.dailySponsored.lamports + lamports > this.config.maxDailySponsoredLamports) {
      throw new GatewayHttpError(
        429,
        "DAILY_SPONSOR_CAP_REACHED",
        `This subsidized gateway has reached its daily sponsorship budget (${Number(this.config.maxDailySponsoredLamports) / 1e9} SOL/day). Submit directly on Solana (Direct Self-Pay) or retry after UTC midnight.`,
      );
    }
    this.dailySponsored.lamports += lamports;
  }

  /** Refund a sponsorship reservation when a relayed transaction fails before broadcast. */
  releaseSponsoredLamports(lamports: bigint, nowMs = Date.now()): void {
    const dayKey = new Date(nowMs).toISOString().slice(0, 10);
    if (this.dailySponsored.dayKey !== dayKey) return;
    this.dailySponsored.lamports =
      this.dailySponsored.lamports > lamports ? this.dailySponsored.lamports - lamports : 0n;
  }

  getDailySponsoredLamports(nowMs = Date.now()): bigint {
    const dayKey = new Date(nowMs).toISOString().slice(0, 10);
    return this.dailySponsored.dayKey === dayKey ? this.dailySponsored.lamports : 0n;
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
    if (!params.mint || typeof params.mint !== "string" || params.mint.length < 32 || params.mint.length > 48) {
      throw new GatewayHttpError(400, "INVALID_REQUEST", "mint must be a valid Solana base58 public key.");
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
        422,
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
    return { suiteId, kemCount: rawKem, nOut: rawNOut, extraAtaCount };
  }

  quote(params: QuoteRequestParams, nowMs = Date.now()): FeeQuoteResult {
    const norm = this.normalizeQuoteParams(params);
    this.assertMintAllowedByPolicy(params.mint);
    const mintInfo = offlineFallbackMintInfo(params.mint);
    return this.buildFinalQuote(params, mintInfo, true, 0n, null, nowMs, norm);
  }

  /**
   * Full async multi-asset quote with on-chain mint inspection (Classic SPL & Token-2022 for BOTH Vault & Card!),
   * PermanentDelegate/NonTransferable rejection, missing ATA rent accounting, and live oracle pricing.
   */
  async quoteAsync(params: QuoteRequestParams, nowMs = Date.now()): Promise<FeeQuoteResult> {
    const norm = this.normalizeQuoteParams(params);
    this.assertMintAllowedByPolicy(params.mint);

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
    const collectsTokenFee = this.config.pricingMode === "cost-recovery" && (!isCardOp || norm.extraAtaCount > 0);

    let feeAtaExists = true;
    let missingAtaCount = norm.extraAtaCount;
    if (collectsTokenFee && this.inspector && this.config.autoCreateAtas && !isNativeSol) {
      const feeAcc = await this.inspector.getAccountInfo(feeAta);
      feeAtaExists = feeAcc !== null;
      if (!feeAtaExists) missingAtaCount += 1;
    }

    let ataRentLamports = 0n;
    if (missingAtaCount > 0) {
      const perAtaRent = this.inspector
        ? await this.inspector.getMinimumBalanceForRentExemption(mintInfo.ataSpace)
        : BigInt(mintInfo.ataSpace + 128) * BigInt(this.config.lamportsPerByte);
      ataRentLamports = perAtaRent * BigInt(missingAtaCount);
    }

    let livePrices: Record<string, { priceUsd: number; timestampMs: number }> | null = null;
    const stableSet = verifiedUsdStablecoinsForCluster(this.config.cluster);
    const customRate = this.config.mintRates[params.mint];
    const customNeedsSolUsd =
      Boolean(customRate) &&
      customRate.flatFeeAtomic === undefined &&
      customRate.tokensPerSol === undefined &&
      customRate.usdPrice !== undefined &&
      this.config.solPriceUsd === undefined;
    const stableNeedsSolUsd = !customRate && stableSet.has(params.mint) && this.config.solPriceUsd === undefined;
    const marketMintNeedsBoth = !customRate && !stableSet.has(params.mint);
    const needsLivePrice =
      collectsTokenFee &&
      !isNativeSol &&
      params.mint !== WSOL_MINT &&
      this.priceOracle !== undefined &&
      (customNeedsSolUsd || stableNeedsSolUsd || marketMintNeedsBoth);

    if (needsLivePrice && this.priceOracle) {
      const lookupMints = marketMintNeedsBoth ? [WSOL_MINT, params.mint] : [WSOL_MINT];
      livePrices = await this.priceOracle.getUsdPrices(lookupMints);
    }

    return this.buildFinalQuote(params, mintInfo, feeAtaExists, ataRentLamports, livePrices, nowMs, norm);
  }

  private buildFinalQuote(
    params: QuoteRequestParams,
    mintInfo: OnChainMintInfo,
    feeAtaExists: boolean,
    ataRentLamports: bigint,
    livePrices: Record<string, { priceUsd: number; timestampMs: number }> | null,
    nowMs: number,
    norm: { suiteId: number; kemCount: number; nOut: number; extraAtaCount: number },
  ): FeeQuoteResult {
    const { estimatedTxCount, baseFee, ledgerAmort, kemAmort, ataRent, totalLamports } = this.computeLamportComponents({
      operation: params.operation,
      suiteId: norm.suiteId,
      isResumable: params.isResumable,
      kemCount: norm.kemCount,
      nOut: norm.nOut,
      ataCreationRentLamports: ataRentLamports,
    });

    const isUsdc = params.mint === USDC_MINT_MAINNET || params.mint === USDC_MINT_DEVNET;
    const isNativeSolFee = params.mint === SYSTEM_PROGRAM_ID || Boolean(params.isNativeSol);
    const isLamportDenom = isNativeSolFee || params.mint === WSOL_MINT;
    const feeAta = isNativeSolFee ? this.config.feeOwner : this.resolveFeeAta(params.mint, mintInfo.tokenProgram);
    const rand = crypto.getRandomValues(new Uint8Array(8));
    const qid = "q1_" + Array.from(rand, (b) => b.toString(16).padStart(2, "0")).join("");

    if (this.config.pricingMode === "subsidized" || (isCardOperation(params.operation) && norm.extraAtaCount === 0)) {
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
        quotedLamportsTotal: totalLamports.toString(),
        feeDenomination: isLamportDenom ? "lamports" : isUsdc ? "micro-usdc" : "atomic",
        totalFeeAtomic: "0",
        feeMint: isNativeSolFee ? SYSTEM_PROGRAM_ID : params.mint,
        feeAta,
        feeAtaExists,
        feeDest: feeAta,
        feeDestExists: feeAtaExists,
        mintDecimals: mintInfo.decimals,
        tokenProgram: isNativeSolFee ? SYSTEM_PROGRAM_ID : mintInfo.tokenProgram,
        pricingMode: "subsidized",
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
      netFeeAtomic = totalLamports;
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
        netFeeAtomic = convertLamportsToTokenAtomic(totalLamports, customRate.tokensPerSol, mintInfo.decimals);
      } else if (customRate.usdPrice !== undefined && customRate.usdPrice > 0) {
        const solUsd = livePrices?.[WSOL_MINT]?.priceUsd ?? this.config.solPriceUsd;
        if (!solUsd || solUsd <= 0) {
          throw new GatewayHttpError(
            503,
            "SOL_PRICE_UNAVAILABLE",
            `Live SOL/USD price is temporarily unavailable to price ${params.mint}. Submit directly on Solana (Direct Self-Pay) or configure SOL_PRICE_USD.`,
          );
        }
        netFeeAtomic = convertLamportsToTokenAtomic(totalLamports, solUsd / customRate.usdPrice, mintInfo.decimals);
      } else {
        throw new GatewayHttpError(422, "UNPRICED_MINT", `Invalid operator rate entry for mint ${params.mint}.`);
      }
    } else if (stableSet.has(params.mint)) {
      const liveSol = livePrices?.[WSOL_MINT];
      const solUsd = liveSol?.priceUsd ?? this.config.solPriceUsd;
      if (!solUsd || !Number.isFinite(solUsd) || solUsd <= 0) {
        throw new GatewayHttpError(
          503,
          "SOL_PRICE_UNAVAILABLE",
          `Live SOL/USD price is unavailable to quote stablecoin ${params.mint}. Submit directly on Solana (Direct Self-Pay) or configure SOL_PRICE_USD.`,
        );
      }
      feeDenomination = isUsdc ? "micro-usdc" : "atomic";
      pricingSource = "stablecoin";
      priceTimestampMs = liveSol?.timestampMs ?? nowMs;
      const converted = convertLamportsToTokenAtomic(totalLamports, solUsd, mintInfo.decimals);
      const minFloor = mintInfo.decimals === 6 ? 100n : 1n;
      netFeeAtomic = converted < minFloor ? minFloor : converted;
    } else if (livePrices?.[WSOL_MINT] && livePrices?.[params.mint]) {
      const solUsd = livePrices[WSOL_MINT].priceUsd;
      const tokUsd = livePrices[params.mint].priceUsd;
      feeDenomination = "atomic";
      pricingSource = "jupiter-price";
      priceTimestampMs = Math.min(livePrices[WSOL_MINT].timestampMs, livePrices[params.mint].timestampMs);
      netFeeAtomic = convertLamportsToTokenAtomic(totalLamports, solUsd / tokUsd, mintInfo.decimals);
    } else {
      throw new GatewayHttpError(
        422,
        "UNPRICED_MINT",
        `This gateway has no live price rate to collect relay fees in ${params.mint}. Submit directly on Solana (Direct Self-Pay, zero gateway needed), use a subsidized gateway, or configure MINT_RATES_JSON / PRICE_ORACLE=jupiter.`,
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
      quotedLamportsTotal: totalLamports.toString(),
      feeDenomination,
      totalFeeAtomic: totalFeeAtomic.toString(),
      feeMint: isNativeSolFee ? SYSTEM_PROGRAM_ID : params.mint,
      feeAta,
      feeAtaExists,
      feeDest: feeAta,
      feeDestExists: feeAtaExists,
      mintDecimals: mintInfo.decimals,
      tokenProgram: isNativeSolFee ? SYSTEM_PROGRAM_ID : mintInfo.tokenProgram,
      pricingMode: "cost-recovery",
      pricingSource,
      priceTimestampMs,
      ...(mintInfo.transferFeeBps > 0 ? { transferFeeBps: mintInfo.transferFeeBps } : {}),
    };
    this.recordQuote(quote, norm);
    return quote;
  }

  /** Pre-upload fee & fee-account policy enforcement for `/v1/relay/vault` BEFORE uploading chunk 0! */
  async enforceVaultRelayPolicy(params: {
    operation: "spend" | "swap" | "heavy_swap" | "exit" | "card_pay";
    suiteId: number;
    isResumable?: boolean;
    quoteId?: string;
    feeMint?: string;
    feeDest?: string;
    feeTokenProgram?: string;
    feeAmount: bigint;
    nOut?: number;
    kemCount?: number;
    missingAtaCount?: number;
  }): Promise<bigint> {
    const actualKem = Math.max(0, Math.min(1, params.kemCount ?? 0));
    const actualNOut = Math.max(0, Math.min(3, params.nOut ?? 1));
    const actualExtraAtas = Math.max(0, Math.min(4, params.missingAtaCount ?? 0));

    if (this.config.pricingMode === "subsidized") {
      const ataRent =
        actualExtraAtas > 0
          ? BigInt(actualExtraAtas) * BigInt(187 + 128) * BigInt(this.config.lamportsPerByte)
          : 0n;
      const { totalLamports } = this.computeLamportComponents({
        operation: params.operation,
        suiteId: params.suiteId,
        isResumable: params.isResumable,
        kemCount: actualKem,
        nOut: actualNOut,
        ataCreationRentLamports: ataRent,
      });
      this.reserveSponsoredLamports(totalLamports);
      return totalLamports;
    }

    if (!params.feeMint || !params.feeDest || params.feeAmount <= 0n) {
      throw new GatewayHttpError(
        402,
        "FEE_REQUIRED",
        "This cost-recovery gateway requires a relayer fee in the settlement instruction. Call POST /v1/quote first and include its feeMint, feeAta, and totalFeeAtomic (or submit via Direct Self-Pay).",
      );
    }

    const isNativeSolFee = params.feeMint === SYSTEM_PROGRAM_ID;

    if (params.quoteId) {
      const bound = this.getStoredQuote(params.quoteId);
      if (bound) {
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
        if (bound.quote.feeMint !== params.feeMint) {
          throw new GatewayHttpError(
            422,
            "QUOTE_MINT_MISMATCH",
            `Quote ${params.quoteId} was issued for ${bound.quote.feeMint}, not ${params.feeMint}. Request a fresh quote.`,
          );
        }
        if (bound.kemCount < actualKem || bound.nOut < actualNOut || bound.extraAtaCount < actualExtraAtas) {
          throw new GatewayHttpError(
            422,
            "QUOTE_SCOPE_MISMATCH",
            `Quote ${params.quoteId} does not cover this relay's scope (kem=${actualKem}, nOut=${actualNOut}, extraAtas=${actualExtraAtas}).`,
          );
        }
        if (bound.expectedFeeAta !== params.feeDest) {
          throw new GatewayHttpError(
            422,
            "INVALID_FEE_ACCOUNT",
            `Fee destination ${params.feeDest} does not match this gateway's expected fee destination ${bound.expectedFeeAta}.`,
          );
        }
        if (params.feeAmount < bound.minRequiredAtomic) {
          throw new GatewayHttpError(
            402,
            "INSUFFICIENT_FEE",
            `Settlement fee ${params.feeAmount} is below quoted minimum ${bound.minRequiredAtomic} for ${params.feeMint}.`,
          );
        }
        if (params.isResumable && params.suiteId === SUITE_1IN_UNION) {
          // Ensure resumable suite-1 spend covers the extra TX A (0x13) cost when quoted without isResumable
          const resumableFloor = this.computeLamportComponents({
            operation: params.operation,
            suiteId: params.suiteId,
            isResumable: true,
            kemCount: actualKem,
            nOut: actualNOut,
            ataCreationRentLamports: BigInt(bound.quote.ataCreationRentLamports ?? "0"),
          });
          if (BigInt(bound.quote.quotedLamportsTotal) < resumableFloor.totalLamports) {
            throw new GatewayHttpError(
              422,
              "QUOTE_SCOPE_MISMATCH",
              `Quote ${params.quoteId} did not include 2-stage resumable verification overhead. Re-quote with isResumable=true.`,
            );
          }
        }
        return 0n;
      }
    }

    const liveQuote = await this.quoteAsync({
      operation: params.operation,
      mint: params.feeMint,
      isNativeSol: isNativeSolFee,
      isResumable: params.isResumable,
      suiteId: params.suiteId,
      kemCount: actualKem,
      nOut: actualNOut as 0 | 1 | 2 | 3,
      extraAtaCount: actualExtraAtas,
    });
    const expectedFeeDest = isNativeSolFee
      ? this.config.feeOwner
      : this.resolveFeeAta(params.feeMint, params.feeTokenProgram ?? liveQuote.tokenProgram);
    if (params.feeDest !== expectedFeeDest && params.feeDest !== liveQuote.feeAta) {
      throw new GatewayHttpError(
        422,
        "INVALID_FEE_ACCOUNT",
        `Fee destination ${params.feeDest} does not match this gateway's fee account ${expectedFeeDest} for ${params.feeMint}.`,
      );
    }
    const minRequired = BigInt(liveQuote.totalFeeAtomic);
    const minTolerated = (minRequired * 95n) / 100n;
    if (params.feeAmount < minTolerated) {
      throw new GatewayHttpError(
        402,
        "INSUFFICIENT_FEE",
        `Settlement fee ${params.feeAmount} is below required minimum ${minRequired} atomic units of ${params.feeMint}. Call POST /v1/quote first.`,
      );
    }
    return 0n;
  }
}
