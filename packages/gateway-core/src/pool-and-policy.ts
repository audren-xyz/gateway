/**
 * Pooled `36 KB` `ProofBuffer` Lease Allocator, Multi-Asset Policy & Fee Quoter,
 * and Pre-Upload Enforcement Engine for `audren-gateway/v1`.
 */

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
  SPL_TOKEN_PROGRAM_ID,
  USDC_MINT_DEVNET,
  USDC_MINT_MAINNET,
  USDS_MINT_MAINNET,
  USDT_MINT_MAINNET,
  WSOL_MINT,
  type DeterministicProofBuffer,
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

export interface PooledBufferLease {
  bufferAddress: string;
  sessionId: number;
  expiresAtMs: number;
  /** Present when the buffer was deterministically derived via `CreateAccountWithSeed` and can auto-provision. */
  seedSpec?: DeterministicProofBuffer;
}

function randomSessionId(): number {
  const arr = new Uint32Array(1);
  crypto.getRandomValues(arr);
  return (arr[0] | 1) >>> 0;
}

export class ProofBufferPool {
  private readonly buffers: string[];
  private readonly seedSpecs = new Map<string, DeterministicProofBuffer>();
  private readonly leases = new Map<string, PooledBufferLease>();
  private readonly ttlMs: number;

  constructor(buffers: string[], ttlMs = 120_000, seedSpecs?: DeterministicProofBuffer[]) {
    this.buffers = [...buffers];
    this.ttlMs = ttlMs;
    if (seedSpecs) {
      for (const spec of seedSpecs) {
        this.seedSpecs.set(spec.address, spec);
        if (!this.buffers.includes(spec.address)) this.buffers.push(spec.address);
      }
    }
  }

  totalCount(): number {
    return this.buffers.length;
  }

  getBufferAddresses(): string[] {
    return [...this.buffers];
  }

  getSeedSpec(bufferAddress: string): DeterministicProofBuffer | undefined {
    return this.seedSpecs.get(bufferAddress);
  }

  availableCount(nowMs = Date.now()): number {
    this.evictExpired(nowMs);
    return this.buffers.length - this.leases.size;
  }

  acquire(nowMs = Date.now()): PooledBufferLease | null {
    this.evictExpired(nowMs);
    for (const addr of this.buffers) {
      if (!this.leases.has(addr)) {
        const lease: PooledBufferLease = {
          bufferAddress: addr,
          sessionId: randomSessionId(),
          expiresAtMs: nowMs + this.ttlMs,
          seedSpec: this.seedSpecs.get(addr),
        };
        this.leases.set(addr, lease);
        return lease;
      }
    }
    return null;
  }

  renew(bufferAddress: string, sessionId: number, nowMs = Date.now()): boolean {
    const cur = this.leases.get(bufferAddress);
    if (!cur || cur.sessionId !== sessionId) return false;
    cur.expiresAtMs = nowMs + this.ttlMs;
    return true;
  }

  release(bufferAddress: string, sessionId: number): void {
    const cur = this.leases.get(bufferAddress);
    if (!cur || cur.sessionId !== sessionId) return;
    this.leases.delete(bufferAddress);
  }

  private evictExpired(nowMs: number): void {
    for (const [k, v] of this.leases) {
      if (v.expiresAtMs <= nowMs) this.leases.delete(k);
    }
  }
}

export type GatewayOperation =
  | "transact"
  | "swap"
  | "exit"
  | "card_pay"
  | "card_swap"
  | "emergency_sweep";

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
  poolPda: string;
  feePayer: string;
  /** Wallet receiving collected fees; defaults to `feePayer` (set to a cold wallet to separate fee custody). */
  feeOwner?: string;
  /** Legacy fallback fee ATA (only used if ATA derivation fails on invalid pubkeys). */
  feeAta?: string;
  /** Explicit per-mint fee token account overrides (`mint -> ATA`). Derived automatically for every other mint! */
  feeAtas?: Record<string, string>;
  /**
   * Advertised mint list (backwards-compatible `supportedMints: string[]` on `/v1/info`).
   * When `mintPolicy === "allowlist"`, only these mints are accepted; when `mintPolicy === "any"`,
   * ANY compatible SPL or Token-2022 mint is accepted (subject to pricing availability in `cost-recovery`).
   */
  supportedMints?: string[];
  mintPolicy?: GatewayMintPolicy;
  pricingMode?: GatewayPricingMode;
  /** Operator-configured custom rates for arbitrary SPL / Token-2022 mints. */
  mintRates?: Record<string, CustomMintRate>;
  /** Optional static SOL/USD price override (used when `priceOracle` is unset or offline). */
  solPriceUsd?: number;
  /** Live lamports-per-byte rent factor (Mainnet SIMD-0437-3 = `2,575` lpb -> `26,697,600` lam / `10,240 B` page). */
  lamportsPerByte?: number;
  baseTxFeeLamports?: bigint;
  marginBps?: number;
  maxRequestsPerMinute?: number;
  quoteTtlMs?: number;
  /** Daily SOL sponsorship cap (lamports) for `pricingMode === "subsidized"` anti-drain protection. */
  maxDailySponsoredLamports?: bigint;
  /** Allowed CORS origins (`["*"]` by default; exact origin allowlist when configured). */
  corsOrigins?: string[];
  autoCreateAtas?: boolean;
  autoProvisionBuffers?: boolean;
  /** Maximum Solana transaction wire size in bytes (`4096` default today; `8192` SIMD-0742; `12288` Feb 2027). */
  maxTxSize?: number;
  /** Transaction wire version (`1` = `0x81` default; `2` = `0x82` SIMD-0759 typed signers). */
  txVersion?: 1 | 2;
  /** Operator signing scheme (`"ed25519"` default or `"ml-dsa-44"` FIPS 204 via SIMD-0759). */
  signerScheme?: "ed25519" | "ml-dsa-44";
  /** Optional configuration warnings/errors surfaced directly in `/v1/health` (`ready: false`). */
  configBlockers?: string[];
  inspector?: MintAndAccountInspector;
  priceOracle?: PriceOracle;
}

export interface QuoteRequestParams {
  operation: GatewayOperation;
  mint: string;
  kemCount?: number;
  nOut?: 1 | 2 | 3;
  /** Set true if the recipient token account does not exist yet and should be auto-created by the Gateway. */
  createRecipientAta?: boolean;
  /** Set true if an escrow shard ATA does not exist yet and should be auto-created by the Gateway. */
  createEscrowAta?: boolean;
  /** Number of additional missing ATAs expected (0..3). */
  extraAtaCount?: number;
}

export interface FeeQuoteResult {
  quoteId: string;
  expiresAtMs: number;
  operation: GatewayOperation;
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
  mintDecimals: number;
  tokenProgram: string;
  pricingMode: GatewayPricingMode;
  pricingSource: "native-sol" | "stablecoin" | "operator-rate" | "jupiter-price" | "subsidized";
  priceTimestampMs?: number;
  /** Non-zero when the mint is a Token-2022 TransferFeeConfig mint (totalFeeAtomic is grossed up so net fee covers costs). */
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

/** Exact integer ceiling conversion from lamports to a token's atomic units given `tokensPerSol` (whole tokens per 1 SOL). */
function convertLamportsToTokenAtomic(totalLamports: bigint, tokensPerSol: number, decimals: number): bigint {
  if (totalLamports <= 0n) return 0n;
  if (!Number.isFinite(tokensPerSol) || tokensPerSol <= 0) {
    throw new GatewayHttpError(422, "UNPRICED_MINT", "Invalid positive exchange rate for token pricing.");
  }
  // Scale `tokensPerSol` by 1e9 for high precision (handles meme coins down to 1e-9 and BTC up to 1e9).
  const SCALE = 1_000_000_000n;
  const scaledRate = BigInt(Math.max(1, Math.round(tokensPerSol * 1_000_000_000)));
  const decScale = pow10BigInt(Math.max(0, Math.min(18, decimals)));
  const numerator = totalLamports * scaledRate * decScale;
  const denominator = 1_000_000_000n * SCALE;
  const converted = (numerator + denominator - 1n) / denominator;
  return converted < 1n ? 1n : converted;
}

const VALID_OPERATIONS = new Set<GatewayOperation>([
  "transact",
  "swap",
  "exit",
  "card_pay",
  "card_swap",
  "emergency_sweep",
]);

interface StoredQuote {
  quote: FeeQuoteResult;
  operation: GatewayOperation;
  kemCount: number;
  nOut: 1 | 2 | 3;
  extraAtaCount: number;
  minRequiredAtomic: bigint;
  expectedFeeAta: string;
}

export interface ResolvedGatewayPolicyConfig {
  cluster: "mainnet-beta" | "devnet" | "localnet";
  programId: string;
  poolPda: string;
  feePayer: string;
  feeOwner: string;
  feeAta: string;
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
  autoProvisionBuffers: boolean;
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
          if (cfg.feeAta) feeAtas[mint] = cfg.feeAta;
        }
      }
    }

    const defaultWsolAta =
      feeAtas[WSOL_MINT] ??
      cfg.feeAta ??
      (() => {
        try {
          return deriveAssociatedTokenAddress(feeOwner, WSOL_MINT, SPL_TOKEN_PROGRAM_ID);
        } catch {
          return feeOwner;
        }
      })();

    this.explicitFeeAtas = explicitFeeAtas;
    this.inspector = cfg.inspector;
    this.priceOracle = cfg.priceOracle;
    this.config = {
      cluster: cfg.cluster,
      programId: cfg.programId,
      poolPda: cfg.poolPda,
      feePayer: cfg.feePayer,
      feeOwner,
      feeAta: defaultWsolAta,
      feeAtas,
      supportedMints: advertisedMints,
      mintPolicy,
      pricingMode,
      mintRates: { ...(cfg.mintRates ?? {}) },
      solPriceUsd: cfg.solPriceUsd,
      lamportsPerByte: cfg.lamportsPerByte ?? 2575,
      baseTxFeeLamports: cfg.baseTxFeeLamports ?? 10_000n,
      marginBps: cfg.marginBps ?? 500,
      maxRequestsPerMinute: cfg.maxRequestsPerMinute ?? 120,
      quoteTtlMs: cfg.quoteTtlMs ?? 60_000,
      maxDailySponsoredLamports: cfg.maxDailySponsoredLamports ?? 250_000_000n, // 0.25 SOL/day default cap
      corsOrigins: cfg.corsOrigins && cfg.corsOrigins.length > 0 ? [...cfg.corsOrigins] : ["*"],
      autoCreateAtas: cfg.autoCreateAtas ?? true,
      autoProvisionBuffers: cfg.autoProvisionBuffers ?? true,
      maxTxSize: cfg.maxTxSize ?? 4_096,
      signerScheme: cfg.signerScheme ?? "ed25519",
      txVersion: cfg.txVersion ?? (cfg.signerScheme === "ml-dsa-44" ? 2 : 1),
      configBlockers: [...(cfg.configBlockers ?? [])],
    };
  }

  checkRateLimit(clientKey: string, nowMs = Date.now()): boolean {
    const winStart = nowMs - 60_000;
    // Periodically evict stale buckets so rate-limit state remains strictly bounded in long-lived servers
    if (this.reqLog.size >= 1_024) {
      for (const [k, ts] of this.reqLog) {
        if (ts.length === 0 || ts[ts.length - 1] <= winStart) {
          this.reqLog.delete(k);
        }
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

  /** Computes the underlying lamport cost components (base Solana txs + amortized ledger/KEM page rent). */
  private computeLamportComponents(params: {
    operation: GatewayOperation;
    kemCount?: number;
    nOut?: 1 | 2 | 3;
    ataCreationRentLamports?: bigint;
  }): {
    baseFee: bigint;
    ledgerAmort: bigint;
    kemAmort: bigint;
    ataRent: bigint;
    totalLamports: bigint;
  } {
    const pageRent = BigInt(10240 + 128) * BigInt(this.config.lamportsPerByte);
    let ledgerAmort = 0n;
    let kemAmort = 0n;
    let baseFee = this.config.baseTxFeeLamports;

    const sigBytes = this.config.signerScheme === "ml-dsa-44" ? 3_734 : this.config.txVersion === 2 ? 65 : 64;
    const estVaultTxCount = (kind: "exit" | "transact"): bigint => {
      if (this.config.maxTxSize === 4_096 && this.config.signerScheme === "ed25519") {
        return kind === "exit" ? 10n : 11n;
      }
      const chunkPayload = Math.max(512, this.config.maxTxSize - sigBytes - 220);
      const tailBudget =
        kind === "exit"
          ? Math.max(0, this.config.maxTxSize - sigBytes - 3_050)
          : Math.max(0, this.config.maxTxSize - sigBytes - 650);
      const typicalProofBytes = 29_000 + (params.kemCount ?? 0) * 1_120;
      const uploadTxs = Math.max(1, Math.ceil(Math.max(0, typicalProofBytes - tailBudget) / chunkPayload));
      return BigInt(uploadTxs + (kind === "exit" ? 1 : 2));
    };

    switch (params.operation) {
      case "card_pay":
      case "card_swap":
        baseFee = 6_000n; // 1 TX (5,000 base signature + 1,000 priority fee)
        ledgerAmort = 0n;
        kemAmort = 0n;
        break;
      case "exit":
        // Dynamic TX count: 10 TX at 4 kB (60,000 lam) -> 4 TX at 8 kB (24,000 lam) -> 3 TX at 12 kB (18,000 lam)
        baseFee =
          this.config.maxTxSize === 4_096 && this.config.signerScheme === "ed25519"
            ? 60_000n
            : estVaultTxCount("exit") * 6_000n;
        ledgerAmort = (pageRent + 151n) / 152n;
        break;
      case "transact":
      case "swap": {
        // Dynamic TX count: 10-11 TX at 4 kB (65,000 lam) -> 5 TX at 8 kB (30,000 lam) -> 4 TX at 12 kB (24,000 lam)
        // CompactLedgerPage payload (10,224 B): 1-out=113 B (90/page), 2-out=158 B (64/page), 3-out=203 B (50/page)
        baseFee =
          this.config.maxTxSize === 4_096 && this.config.signerScheme === "ed25519"
            ? 65_000n
            : estVaultTxCount("transact") * 6_000n;
        const perPage = params.nOut === 1 ? 90n : params.nOut === 3 ? 50n : 64n;
        ledgerAmort = (pageRent + perPage - 1n) / perPage;
        kemAmort = BigInt(params.kemCount ?? 0) * ((pageRent + 8n) / 9n);
        break;
      }
      case "emergency_sweep":
        baseFee = 6_000n;
        ledgerAmort = 2n * ((pageRent + 181n) / 182n);
        break;
    }

    const ataRent = params.ataCreationRentLamports ?? 0n;
    const sub = baseFee + ledgerAmort + kemAmort + ataRent;
    const totalLamports = (sub * BigInt(10_000 + this.config.marginBps)) / 10_000n;
    return { baseFee, ledgerAmort, kemAmort, ataRent, totalLamports };
  }

  private assertMintAllowedByPolicy(mint: string): void {
    if (this.config.mintPolicy === "allowlist" && !this.config.supportedMints.includes(mint)) {
      throw new GatewayHttpError(
        422,
        "MINT_NOT_ALLOWED",
        `Mint ${mint} is not enabled by this gateway's allowlist (${this.config.supportedMints.join(", ")}). Submit directly on Solana (Direct Self-Pay) or choose an open-mint gateway.`,
        { mint, supportedMints: this.config.supportedMints },
      );
    }
  }

  private recordQuote(
    quote: FeeQuoteResult,
    meta: { kemCount: number; nOut: 1 | 2 | 3; extraAtaCount: number },
  ): void {
    const now = Date.now();
    this.storedQuotes.set(quote.quoteId, {
      quote,
      operation: quote.operation,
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

  /** Track and enforce daily SOL sponsorship cap for `subsidized` mode. */
  reserveSponsoredLamports(lamports: bigint, nowMs = Date.now()): void {
    const dayKey = new Date(nowMs).toISOString().slice(0, 10);
    if (this.dailySponsored.dayKey !== dayKey) {
      this.dailySponsored = { dayKey, lamports: 0n };
    }
    if (this.dailySponsored.lamports + lamports > this.config.maxDailySponsoredLamports) {
      throw new GatewayHttpError(
        429,
        "DAILY_SPONSOR_CAP_REACHED",
        `This subsidized gateway has reached its daily sponsorship budget (${Number(this.config.maxDailySponsoredLamports) / 1e9} SOL/day). Submit directly on Solana (Direct Self-Pay) or try again after UTC midnight.`,
      );
    }
    this.dailySponsored.lamports += lamports;
  }

  getDailySponsoredLamports(nowMs = Date.now()): bigint {
    const dayKey = new Date(nowMs).toISOString().slice(0, 10);
    return this.dailySponsored.dayKey === dayKey ? this.dailySponsored.lamports : 0n;
  }

  private normalizeQuoteParams(params: QuoteRequestParams): {
    kemCount: number;
    nOut: 1 | 2 | 3;
    extraAtaCount: number;
  } {
    if (!VALID_OPERATIONS.has(params.operation)) {
      throw new GatewayHttpError(
        400,
        "INVALID_REQUEST",
        `Unsupported operation "${String(params.operation)}". Expected one of: transact, swap, exit, card_pay, card_swap, emergency_sweep.`,
      );
    }
    if (!params.mint || typeof params.mint !== "string" || params.mint.length < 32 || params.mint.length > 48) {
      throw new GatewayHttpError(400, "INVALID_REQUEST", "mint must be a valid Solana base58 public key.");
    }
    const rawKem = params.kemCount ?? 0;
    if (typeof rawKem !== "number" || !Number.isInteger(rawKem) || rawKem < 0 || rawKem > 2) {
      throw new GatewayHttpError(400, "INVALID_REQUEST", "kemCount must be an integer between 0 and 2.");
    }
    const rawNOut = params.nOut ?? 2;
    if (typeof rawNOut !== "number" || !Number.isInteger(rawNOut) || rawNOut < 1 || rawNOut > 3) {
      throw new GatewayHttpError(400, "INVALID_REQUEST", "nOut must be an integer between 1 and 3.");
    }
    if (params.operation === "transact" && rawKem > 0 && rawNOut <= rawKem) {
      throw new GatewayHttpError(
        400,
        "INVALID_REQUEST",
        `Invalid Transact shape: nOut (${rawNOut}) must exceed kemCount (${rawKem}) because output slot 0 is reserved for private change.`,
      );
    }
    const rawExtra = params.extraAtaCount ?? 0;
    if (typeof rawExtra !== "number" || !Number.isInteger(rawExtra) || rawExtra < 0 || rawExtra > 4) {
      throw new GatewayHttpError(400, "INVALID_REQUEST", "extraAtaCount must be an integer between 0 and 4.");
    }
    const extraAtaCount =
      (params.createRecipientAta ? 1 : 0) + (params.createEscrowAta ? 1 : 0) + rawExtra;
    return { kemCount: rawKem, nOut: rawNOut as 1 | 2 | 3, extraAtaCount };
  }

  /**
   * Synchronous quote helper (preserves backwards compatibility for offline callers/tests).
   * Rejects unpriced unknown mints with `422 UNPRICED_MINT` instead of mispricing lamports as token units!
   */
  quote(params: QuoteRequestParams, nowMs = Date.now()): FeeQuoteResult {
    const norm = this.normalizeQuoteParams(params);
    this.assertMintAllowedByPolicy(params.mint);
    const mintInfo = offlineFallbackMintInfo(params.mint);
    return this.buildFinalQuote({ ...params, ...norm }, mintInfo, true, 0n, null, nowMs, norm);
  }

  /**
   * Full async multi-asset quote with on-chain mint inspection (Classic SPL & Token-2022),
   * PermanentDelegate/NonTransferable rejection, missing ATA rent accounting, and live oracle pricing.
   */
  async quoteAsync(params: QuoteRequestParams, nowMs = Date.now()): Promise<FeeQuoteResult> {
    const norm = this.normalizeQuoteParams(params);
    this.assertMintAllowedByPolicy(params.mint);

    // 1. Inspect mint on-chain when RPC inspector is configured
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

    if (
      (params.operation === "card_pay" ||
        params.operation === "card_swap" ||
        params.operation === "emergency_sweep") &&
      mintInfo.isToken2022
    ) {
      throw new GatewayHttpError(
        422,
        "CARD_SPL_ONLY",
        `Everyday Spending Cards support Classic SPL tokens only (Token-2022 mint ${params.mint} stays in your Private Vault).`,
        { mint: params.mint, tokenProgram: mintInfo.tokenProgram },
      );
    }

    // 2. Compute exact ATA existence & missing ATA rent
    const feeAta = this.resolveFeeAta(params.mint, mintInfo.tokenProgram);
    const needsFeeLeg =
      this.config.pricingMode === "cost-recovery" &&
      params.operation !== "card_pay" &&
      params.operation !== "card_swap" &&
      params.operation !== "emergency_sweep";

    let feeAtaExists = true;
    let missingAtaCount = norm.extraAtaCount;
    if (needsFeeLeg && this.inspector && this.config.autoCreateAtas) {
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

    // 3. Resolve live market prices when needed (including SOL/USD for stablecoins AND usdPrice custom rates!)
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
    const isCardOp =
      params.operation === "card_pay" ||
      params.operation === "card_swap" ||
      params.operation === "emergency_sweep";
    const needsLivePrice =
      this.config.pricingMode === "cost-recovery" &&
      !isCardOp &&
      params.mint !== WSOL_MINT &&
      this.priceOracle !== undefined &&
      (customNeedsSolUsd || stableNeedsSolUsd || marketMintNeedsBoth);

    if (needsLivePrice && this.priceOracle) {
      const lookupMints = marketMintNeedsBoth ? [WSOL_MINT, params.mint] : [WSOL_MINT];
      livePrices = await this.priceOracle.getUsdPrices(lookupMints);
    }

    return this.buildFinalQuote({ ...params, ...norm }, mintInfo, feeAtaExists, ataRentLamports, livePrices, nowMs, norm);
  }

  private buildFinalQuote(
    params: QuoteRequestParams,
    mintInfo: OnChainMintInfo,
    feeAtaExists: boolean,
    ataRentLamports: bigint,
    livePrices: Record<string, { priceUsd: number; timestampMs: number }> | null,
    nowMs: number,
    norm: { kemCount: number; nOut: 1 | 2 | 3; extraAtaCount: number },
  ): FeeQuoteResult {
    const { baseFee, ledgerAmort, kemAmort, ataRent, totalLamports } = this.computeLamportComponents({
      operation: params.operation,
      kemCount: params.kemCount,
      nOut: params.nOut,
      ataCreationRentLamports: ataRentLamports,
    });

    const isUsdc = params.mint === USDC_MINT_MAINNET || params.mint === USDC_MINT_DEVNET;
    const feeAta = this.resolveFeeAta(params.mint, mintInfo.tokenProgram);
    const rand = crypto.getRandomValues(new Uint8Array(8));
    const qid = "q1_" + Array.from(rand, (b) => b.toString(16).padStart(2, "0")).join("");

    // Subsidized mode OR 0-fee card relays (0x13..=0x16 have no on-chain relayer token fee leg; operator sponsors
    // Solana network fee under MAX_DAILY_SPONSORED_SOL in all modes) while preserving transparent lamport accounting!
    const isCardOp =
      params.operation === "card_pay" ||
      params.operation === "card_swap" ||
      params.operation === "emergency_sweep";
    if (this.config.pricingMode === "subsidized" || isCardOp) {
      const quote: FeeQuoteResult = {
        quoteId: qid,
        expiresAtMs: nowMs + this.config.quoteTtlMs,
        operation: params.operation,
        baseFeeLamports: baseFee.toString(),
        amortizedLedgerRentLamports: ledgerAmort.toString(),
        amortizedKemRentLamports: kemAmort.toString(),
        ataCreationRentLamports: ataRent.toString(),
        quotedLamportsTotal: totalLamports.toString(),
        feeDenomination: params.mint === WSOL_MINT ? "lamports" : isUsdc ? "micro-usdc" : "atomic",
        totalFeeAtomic: "0",
        feeMint: params.mint,
        feeAta,
        feeAtaExists,
        mintDecimals: mintInfo.decimals,
        tokenProgram: mintInfo.tokenProgram,
        pricingMode: "subsidized",
        pricingSource: "subsidized",
        ...(mintInfo.transferFeeBps > 0 ? { transferFeeBps: mintInfo.transferFeeBps } : {}),
      };
      this.recordQuote(quote, norm);
      return quote;
    }

    // Cost-recovery mode: exact integer conversion with zero dangerous unknown-mint fallback!
    let netFeeAtomic: bigint;
    let feeDenomination: "lamports" | "micro-usdc" | "atomic";
    let pricingSource: FeeQuoteResult["pricingSource"];
    let priceTimestampMs: number | undefined;

    const stableSet = verifiedUsdStablecoinsForCluster(this.config.cluster);
    const customRate = this.config.mintRates[params.mint];

    if (params.mint === WSOL_MINT) {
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
          `Live SOL/USD price is unavailable to quote stablecoin ${params.mint}. Submit directly on Solana (Direct Self-Pay) or configure SOL_PRICE_USD on the gateway.`,
        );
      }
      feeDenomination = isUsdc ? "micro-usdc" : "atomic";
      pricingSource = "stablecoin";
      priceTimestampMs = liveSol?.timestampMs ?? nowMs;
      const converted = convertLamportsToTokenAtomic(totalLamports, solUsd, mintInfo.decimals);
      // Preserve micro-USDC floor of 100 ($0.0001) for 6-decimal stables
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
        `This gateway does not have a live price rate to collect relay fees in ${params.mint}. You can submit directly on Solana (Direct Self-Pay, zero gateway needed), use a subsidized gateway, or configure MINT_RATES_JSON / PRICE_ORACLE=jupiter on your gateway.`,
        { mint: params.mint, pricingMode: this.config.pricingMode },
      );
    }

    // Gross up for Token-2022 TransferFeeConfig so net fee received by operator covers real SOL costs!
    const totalFeeAtomic =
      mintInfo.transferFeeBps > 0
        ? grossUpForToken2022Fee(netFeeAtomic, mintInfo.transferFeeBps, mintInfo.transferFeeMax)
        : netFeeAtomic;

    // Sanity check net fee received >= netFeeAtomic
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
      baseFeeLamports: baseFee.toString(),
      amortizedLedgerRentLamports: ledgerAmort.toString(),
      amortizedKemRentLamports: kemAmort.toString(),
      ataCreationRentLamports: ataRent.toString(),
      quotedLamportsTotal: totalLamports.toString(),
      feeDenomination,
      totalFeeAtomic: totalFeeAtomic.toString(),
      feeMint: params.mint,
      feeAta,
      feeAtaExists,
      mintDecimals: mintInfo.decimals,
      tokenProgram: mintInfo.tokenProgram,
      pricingMode: "cost-recovery",
      pricingSource,
      priceTimestampMs,
      ...(mintInfo.transferFeeBps > 0 ? { transferFeeBps: mintInfo.transferFeeBps } : {}),
    };
    this.recordQuote(quote, norm);
    return quote;
  }

  /**
   * Pre-upload fee & fee-account policy enforcement for `/v1/relay/vault`!
   * Binds quote scope strictly to (operation, mint, feeAta, kemCount, nOut, extraAtaCount)
   * so cheap quotes (e.g. `card_pay` or fewer KEMs/ATAs) cannot subsidize expensive relays.
   */
  async enforceVaultRelayPolicy(params: {
    operation: "transact" | "swap" | "exit";
    quoteId?: string;
    feeMint?: string;
    feeAta?: string;
    feeTokenProgram?: string;
    feeAmount: bigint;
    nOut?: 1 | 2 | 3;
    kemCount?: number;
    missingAtaCount?: number;
  }): Promise<void> {
    const actualKem = Math.max(0, Math.min(2, params.kemCount ?? 0));
    const actualNOut = (params.nOut ?? 1) as 1 | 2 | 3;
    const actualExtraAtas = Math.max(0, Math.min(4, params.missingAtaCount ?? 0));

    if (this.config.pricingMode === "subsidized") {
      // Enforce daily SOL sponsorship cap (amortized + base + any missing ATAs)
      const ataRent =
        actualExtraAtas > 0
          ? BigInt(actualExtraAtas) * BigInt(187 + 128) * BigInt(this.config.lamportsPerByte)
          : 0n;
      const { totalLamports } = this.computeLamportComponents({
        operation: params.operation,
        kemCount: actualKem,
        nOut: actualNOut,
        ataCreationRentLamports: ataRent,
      });
      this.reserveSponsoredLamports(totalLamports);
      return;
    }

    // Cost-recovery mode: MUST pay >= required fee to operator's fee ATA!
    if (!params.feeMint || !params.feeAta) {
      throw new GatewayHttpError(
        402,
        "FEE_REQUIRED",
        "This cost-recovery gateway requires a fee transfer in the settlement instruction. Request POST /v1/quote first and include its feeMint, feeAta, and totalFeeAtomic (or submit directly via Direct Self-Pay).",
      );
    }

    // 1. Check bound quote if supplied — enforce FULL scope parity (operation, mint, feeAta, kemCount, nOut, extraAtas)!
    if (params.quoteId) {
      const bound = this.getStoredQuote(params.quoteId);
      if (bound) {
        if (bound.operation !== params.operation) {
          throw new GatewayHttpError(
            422,
            "QUOTE_OPERATION_MISMATCH",
            `Quote ${params.quoteId} was issued for "${bound.operation}", not "${params.operation}". Request a fresh quote.`,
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
            `Quote ${params.quoteId} does not cover this relay's parameters (kem=${actualKem}, nOut=${actualNOut}, extraAtas=${actualExtraAtas}). Request a fresh quote.`,
          );
        }
        if (bound.expectedFeeAta !== params.feeAta) {
          throw new GatewayHttpError(
            422,
            "INVALID_FEE_ACCOUNT",
            `Fee account ${params.feeAta} does not match this gateway's fee account ${bound.expectedFeeAta} for ${params.feeMint}.`,
          );
        }
        if (params.feeAmount < bound.minRequiredAtomic) {
          throw new GatewayHttpError(
            402,
            "INSUFFICIENT_FEE",
            `Settlement fee ${params.feeAmount} is below quoted minimum ${bound.minRequiredAtomic} for ${params.feeMint}.`,
          );
        }
        return;
      }
    }

    // 2. Fallback: verify against live policy quote for this exact mint, operation, KEMs, outputs, and extra ATAs
    const liveQuote = await this.quoteAsync({
      operation: params.operation,
      mint: params.feeMint,
      kemCount: actualKem,
      nOut: actualNOut,
      extraAtaCount: actualExtraAtas,
    });
    const expectedFeeAta = this.resolveFeeAta(params.feeMint, params.feeTokenProgram ?? liveQuote.tokenProgram);
    if (params.feeAta !== expectedFeeAta && params.feeAta !== liveQuote.feeAta) {
      throw new GatewayHttpError(
        422,
        "INVALID_FEE_ACCOUNT",
        `Fee account ${params.feeAta} does not match this gateway's fee account ${expectedFeeAta} for ${params.feeMint}.`,
      );
    }
    const minRequired = BigInt(liveQuote.totalFeeAtomic);
    // Allow 5% tolerance against minor live-oracle drift when no quoteId was supplied
    const minTolerated = (minRequired * 95n) / 100n;
    if (params.feeAmount < minTolerated) {
      throw new GatewayHttpError(
        402,
        "INSUFFICIENT_FEE",
        `Settlement fee ${params.feeAmount} is below required minimum ${minRequired} atomic units of ${params.feeMint}. Call POST /v1/quote first.`,
      );
    }
  }
}
