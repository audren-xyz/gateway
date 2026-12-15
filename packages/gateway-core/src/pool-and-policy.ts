/**
 * Pooled `36 KB` `ProofBuffer` Lease Allocator + Amortized Rent Fee Quoter + Per-Mint Asset Denomination Policy.
 */

import { deriveAssociatedTokenAddress, USDC_MINT_DEVNET, USDC_MINT_MAINNET, WSOL_MINT } from "./pda.js";

export interface PooledBufferLease {
  bufferAddress: string;
  sessionId: number;
  expiresAtMs: number;
}

export class ProofBufferPool {
  private readonly buffers: string[];
  private readonly leases = new Map<string, PooledBufferLease>();
  private nextSessionId = 1;
  private readonly ttlMs: number;

  constructor(buffers: string[], ttlMs = 120_000) {
    this.buffers = [...buffers];
    this.ttlMs = ttlMs;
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
          sessionId: this.nextSessionId++,
          expiresAtMs: nowMs + this.ttlMs,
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

  release(bufferAddress: string, sessionId?: number): void {
    const cur = this.leases.get(bufferAddress);
    if (!cur) return;
    if (sessionId !== undefined && cur.sessionId !== sessionId) return;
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

export interface GatewayPolicyConfig {
  cluster: "mainnet-beta" | "devnet" | "localnet";
  programId: string;
  poolPda: string;
  feePayer: string;
  /** Default fallback fee ATA (used when `feeAtas[mint]` is not explicitly provided). */
  feeAta: string;
  /** Per-mint fee settlement token accounts (`mint -> ATA`). */
  feeAtas?: Record<string, string>;
  supportedMints: string[];
  /** Reference SOL/USD price used to convert lamport-denominated costs into USDC micro-units (`6` decimals). */
  solPriceUsd?: number;
  /** Live lamports-per-byte rent factor (Mainnet SIMD-0437-3 = `2,575` lpb -> `26,697,600` lam / `10,240 B` page). */
  lamportsPerByte?: number;
  baseTxFeeLamports?: bigint;
  marginBps?: number;
  maxRequestsPerMinute?: number;
  quoteTtlMs?: number;
}

export interface FeeQuoteResult {
  quoteId: string;
  expiresAtMs: number;
  baseFeeLamports: string;
  amortizedLedgerRentLamports: string;
  amortizedKemRentLamports: string;
  quotedLamportsTotal: string;
  feeDenomination: "lamports" | "micro-usdc";
  totalFeeAtomic: string;
  feeMint: string;
  feeAta: string;
}

export function defaultUsdcMintForCluster(cluster: "mainnet-beta" | "devnet" | "localnet"): string {
  return cluster === "mainnet-beta" ? USDC_MINT_MAINNET : USDC_MINT_DEVNET;
}

export class GatewayPolicyEngine {
  readonly config: Required<GatewayPolicyConfig>;
  private readonly reqLog = new Map<string, number[]>();

  constructor(cfg: GatewayPolicyConfig) {
    const feeAtas: Record<string, string> = { ...(cfg.feeAtas ?? {}) };
    for (const mint of cfg.supportedMints) {
      if (!feeAtas[mint]) {
        try {
          feeAtas[mint] = deriveAssociatedTokenAddress(cfg.feePayer, mint);
        } catch {
          feeAtas[mint] = cfg.feeAta;
        }
      }
    }
    this.config = {
      lamportsPerByte: 2575,
      baseTxFeeLamports: 10_000n,
      marginBps: 500, // 5% operator margin on amortized rent
      solPriceUsd: 180,
      maxRequestsPerMinute: 120,
      quoteTtlMs: 60_000,
      ...cfg,
      feeAtas,
    };
  }

  checkRateLimit(clientKey: string, nowMs = Date.now()): boolean {
    const winStart = nowMs - 60_000;
    const prev = (this.reqLog.get(clientKey) ?? []).filter((t) => t > winStart);
    if (prev.length >= this.config.maxRequestsPerMinute) {
      this.reqLog.set(clientKey, prev);
      return false;
    }
    prev.push(nowMs);
    this.reqLog.set(clientKey, prev);
    return true;
  }

  /**
   * Computes exact transparent amortized page-rollover rent + Solana base fee in the requested mint's atomic units:
   * - WSOL: exact lamports (`9` decimals)
   * - USDC (Mainnet or Devnet mint): converted via `solPriceUsd` into micro-USDC (`6` decimals, min `100` = `$0.0001`)
   */
  quote(
    params: { operation: GatewayOperation; mint: string; kemCount?: number; nOut?: 1 | 2 | 3 },
    nowMs = Date.now(),
  ): FeeQuoteResult {
    if (this.config.supportedMints.length > 0 && !this.config.supportedMints.includes(params.mint)) {
      throw new Error(`Mint ${params.mint} not enabled by gateway policy`);
    }
    const pageRent = BigInt(10240 + 128) * BigInt(this.config.lamportsPerByte);
    let ledgerAmort = 0n;
    let kemAmort = 0n;
    let baseFee = this.config.baseTxFeeLamports;

    switch (params.operation) {
      case "card_pay":
      case "card_swap":
        baseFee = 6_000n; // 5,000 base signature + 1,000 default priority fee
        ledgerAmort = 0n;
        kemAmort = 0n;
        break;
      case "exit":
        baseFee = 55_000n;
        ledgerAmort = (pageRent + 151n) / 152n;
        break;
      case "transact":
      case "swap": {
        baseFee = 60_000n;
        // 3-output records (203 B framed) fit 50/page; 1–2-output records (158 B framed) fit 64/page
        const perPage = params.nOut === 3 ? 50n : 64n;
        ledgerAmort = (pageRent + perPage - 1n) / perPage;
        kemAmort = BigInt(params.kemCount ?? 0) * ((pageRent + 8n) / 9n);
        break;
      }
      case "emergency_sweep":
        baseFee = 6_000n;
        // Emergency sweep emits up to 2 Deposit records (token + shielded rent)
        ledgerAmort = 2n * ((pageRent + 181n) / 182n);
        break;
    }

    const sub = baseFee + ledgerAmort + kemAmort;
    const totalLamports = (sub * BigInt(10_000 + this.config.marginBps)) / 10_000n;

    const isUsdc = params.mint === USDC_MINT_MAINNET || params.mint === USDC_MINT_DEVNET;
    let totalFeeAtomic = totalLamports;
    let feeDenomination: "lamports" | "micro-usdc" = "lamports";
    if (isUsdc) {
      feeDenomination = "micro-usdc";
      const priceMicroUsdPerSol = BigInt(Math.max(1, Math.round(this.config.solPriceUsd * 1_000_000)));
      // ceil(totalLamports * priceMicroUsdPerSol / 1_000_000_000), floor 100 ($0.0001)
      const converted = (totalLamports * priceMicroUsdPerSol + 999_999_999n) / 1_000_000_000n;
      totalFeeAtomic = converted < 100n ? 100n : converted;
    } else if (params.mint !== WSOL_MINT) {
      // Unknown non-WSOL/non-USDC mint fallback: preserve lamport-equivalent atomic value
      totalFeeAtomic = totalLamports;
    }

    const rand = crypto.getRandomValues(new Uint8Array(8));
    const qid = "q1_" + Array.from(rand, (b) => b.toString(16).padStart(2, "0")).join("");

    return {
      quoteId: qid,
      expiresAtMs: nowMs + this.config.quoteTtlMs,
      baseFeeLamports: baseFee.toString(),
      amortizedLedgerRentLamports: ledgerAmort.toString(),
      amortizedKemRentLamports: kemAmort.toString(),
      quotedLamportsTotal: totalLamports.toString(),
      feeDenomination,
      totalFeeAtomic: totalFeeAtomic.toString(),
      feeMint: params.mint,
      feeAta: this.config.feeAtas[params.mint] ?? this.config.feeAta,
    };
  }
}
