/**
 * Cloudflare Worker Entrypoint for Audren Gateway (`audren-gateway/v1`).
 *
 * Zero-database, zero-indexer, zero-manual-ATA architecture:
 * - Rung-0 deployment: set `RELAYER_SECRET_KEY` (and optional private `SOLANA_RPC_URL`) —
 *   `POOL_PDA`, `FEE_PAYER`, per-mint `fee_ata` (Classic SPL & Token-2022), and deterministic
 *   `36,048 B` `CreateAccountWithSeed` proof buffers are derived & provisioned automatically!
 * - Accepts ANY compatible SPL or Token-2022 mint by default (or operator allowlist), with
 *   `cost-recovery` or `subsidized` pricing and pre-upload fee enforcement.
 * - Every derived default remains 100% overridable via environment variables.
 */

import {
  createGatewayHandler,
  createGmaAddressDeriver,
  DEFAULT_PROGRAM_ID,
  defaultUsdcMintForCluster,
  deriveDeterministicProofBuffers,
  GatewayPolicyEngine,
  GmaSyncEngine,
  JupiterPriceOracle,
  parseOperatorSecretKey,
  ProofBufferPool,
  SolanaRpcGmaProvider,
  SolanaRpcMintInspector,
  SolanaRpcRelayExecutor,
  WSOL_MINT,
  type CustomMintRate,
  type GatewayMintPolicy,
  type GatewayPricingMode,
  type OperatorSignerScheme,
} from "@audren-xyz/gateway-core";

export interface Env {
  SOLANA_RPC_URL?: string;
  CLUSTER?: "mainnet-beta" | "devnet" | "localnet";
  PROGRAM_ID?: string;
  POOL_PDA?: string;
  RELAYER_SECRET_KEY?: string;
  /** Optional override when running read-only without `RELAYER_SECRET_KEY`. */
  FEE_PAYER?: string;
  /** Optional cold wallet receiving collected fees (defaults to `FEE_PAYER`; ATAs derive automatically). */
  FEE_OWNER?: string;
  /** Optional explicit JSON map `{ "<mint>": "<ata>" }` overriding auto-derived ATAs. */
  FEE_ATAS_JSON?: string;
  /** Legacy/explicit ATA overrides (still supported for backwards compatibility). */
  FEE_ATA?: string;
  FEE_ATA_WSOL?: string;
  FEE_ATA_USDC?: string;
  /** Optional explicit comma-separated ProofBuffer addresses (auto-derived via `CreateAccountWithSeed` when unset). */
  POOLED_BUFFERS?: string;
  /** Number of deterministic auto-provisioned buffers when `POOLED_BUFFERS` is unset (default `2`, `1..16`). */
  POOL_BUFFER_COUNT?: string;
  /** `"cost-recovery"` (default) or `"subsidized"` ($0 user fee for any valid SPL/Token-2022 mint). */
  PRICING_MODE?: GatewayPricingMode;
  /** `"any"` (default) or `"allowlist"` (restricts to `SUPPORTED_MINTS`). */
  MINT_POLICY?: GatewayMintPolicy;
  /** Comma-separated mint list (used as allowlist when `MINT_POLICY=allowlist`, or advertised list when `MINT_POLICY=any`). */
  SUPPORTED_MINTS?: string;
  /** Optional JSON map `{ "<mint>": { usdPrice?, tokensPerSol?, flatFeeAtomic? } }`. */
  MINT_RATES_JSON?: string;
  /** `"jupiter"` (default on Mainnet for live SOL/USD & liquid SPL prices) or `"static"`. */
  PRICE_ORACLE?: "jupiter" | "static";
  /** Optional static SOL/USD price fallback/override (e.g. for Devnet or offline tests). */
  SOL_PRICE_USD?: string;
  /** Operator fee margin in basis points (default `500` = 5%). */
  MARGIN_BPS?: string;
  /** Daily SOL cap (e.g. `"0.25"`) for `PRICING_MODE=subsidized` anti-drain safety. */
  MAX_DAILY_SPONSORED_SOL?: string;
  /** `"true"` (default) or `"false"` to disable automatic `CreateAssociatedTokenAccountIdempotent`. */
  AUTO_CREATE_ATAS?: string;
  /** `"true"` (default) or `"false"` to disable automatic `CreateAccountWithSeed` proof buffers. */
  AUTO_PROVISION_BUFFERS?: string;
  /** Maximum Solana transaction wire size in bytes (`"4096"` default; `"8192"` SIMD-0742 Jan 2027; `"12288"` Feb 2027). */
  MAX_TX_SIZE?: string;
  /** Operator fee-payer signing scheme (`"ed25519"` default or `"ml-dsa-44"` FIPS 204 via SIMD-0759 TxV2). */
  RELAYER_SIGNER_SCHEME?: string;
  /** Comma-separated allowed CORS origins (`"*"` default). */
  CORS_ORIGINS?: string;
}

const DEFAULT_MAINNET_RPC = "https://api.mainnet-beta.solana.com";
const DEFAULT_DEVNET_RPC = "https://api.devnet.solana.com";
const DEFAULT_FEE_PAYER = "11111111111111111111111111111111";

interface CachedRuntime {
  key: string;
  sync: GmaSyncEngine;
  executor: SolanaRpcRelayExecutor;
  poolPda: string;
  handler: (req: Request) => Promise<Response>;
}

let cached: CachedRuntime | null = null;

function parseJsonRecord<T>(raw: string | undefined, varName: string, blockers: string[]): Record<string, T> {
  if (!raw?.trim()) return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, T>;
    }
    blockers.push(`${varName} must be a JSON object (e.g. {"<mint>": ...}).`);
  } catch (err) {
    blockers.push(`${varName} contains invalid JSON: ${err instanceof Error ? err.message : String(err)}`);
  }
  return {};
}

function parseBoolEnv(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw.trim() === "") return fallback;
  const v = raw.trim().toLowerCase();
  if (v === "false" || v === "0" || v === "no") return false;
  if (v === "true" || v === "1" || v === "yes") return true;
  return fallback;
}

function parseFiniteNumberEnv(
  raw: string | undefined,
  varName: string,
  opts: { fallback: number; min: number; max: number; integer?: boolean },
  blockers: string[],
): number {
  if (raw === undefined || raw.trim() === "") return opts.fallback;
  const n = Number(raw.trim());
  if (!Number.isFinite(n) || n < opts.min || n > opts.max) {
    blockers.push(`${varName} must be a finite number between ${opts.min} and ${opts.max} (got "${raw.trim()}").`);
    return opts.fallback;
  }
  return opts.integer ? Math.floor(n) : n;
}

function buildRuntime(env: Env, fetchImpl?: typeof fetch): CachedRuntime {
  const configBlockers: string[] = [];
  const rawCluster = env.CLUSTER?.trim();
  let cluster: "mainnet-beta" | "devnet" | "localnet" = "mainnet-beta";
  if (rawCluster) {
    if (rawCluster === "mainnet-beta" || rawCluster === "devnet" || rawCluster === "localnet") {
      cluster = rawCluster;
    } else {
      configBlockers.push(
        `Invalid CLUSTER "${rawCluster}". Expected "mainnet-beta", "devnet", or "localnet".`,
      );
    }
  }
  const explicitRpc = env.SOLANA_RPC_URL?.trim();
  if (cluster === "localnet" && !explicitRpc) {
    configBlockers.push(
      "SOLANA_RPC_URL must be explicitly set when CLUSTER=localnet (refusing to fall back to Mainnet RPC).",
    );
  }
  const rpcUrl =
    explicitRpc ||
    (cluster === "devnet"
      ? DEFAULT_DEVNET_RPC
      : cluster === "localnet"
        ? "http://127.0.0.1:8899"
        : DEFAULT_MAINNET_RPC);
  const programId = env.PROGRAM_ID?.trim() || DEFAULT_PROGRAM_ID;
  const rawScheme = env.RELAYER_SIGNER_SCHEME?.trim().toLowerCase();
  let signerScheme: OperatorSignerScheme = "ed25519";
  if (rawScheme) {
    if (rawScheme === "ed25519" || rawScheme === "ml-dsa-44") {
      signerScheme = rawScheme;
    } else {
      configBlockers.push(`Invalid RELAYER_SIGNER_SCHEME "${rawScheme}". Expected "ed25519" or "ml-dsa-44".`);
    }
  }
  const maxTxSize = parseFiniteNumberEnv(
    env.MAX_TX_SIZE,
    "MAX_TX_SIZE",
    { fallback: 4_096, min: 4_096, max: 32_768, integer: true },
    configBlockers,
  );
  if (signerScheme === "ml-dsa-44" && maxTxSize < 8_192) {
    configBlockers.push(`RELAYER_SIGNER_SCHEME=ml-dsa-44 requires MAX_TX_SIZE >= 8192 (got ${maxTxSize}).`);
  }
  const txVersion: 1 | 2 = signerScheme === "ml-dsa-44" ? 2 : 1;
  const operatorSigner = env.RELAYER_SECRET_KEY?.trim()
    ? parseOperatorSecretKey(env.RELAYER_SECRET_KEY, signerScheme)
    : undefined;
  const feePayer = operatorSigner?.publicKey ?? (env.FEE_PAYER?.trim() || DEFAULT_FEE_PAYER);
  const feeOwner = env.FEE_OWNER?.trim() || feePayer;
  const usdcMint = defaultUsdcMintForCluster(cluster);

  const pricingMode: GatewayPricingMode = env.PRICING_MODE === "subsidized" ? "subsidized" : "cost-recovery";
  const rawSupported = (env.SUPPORTED_MINTS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && s !== "*");
  const mintPolicy: GatewayMintPolicy =
    env.MINT_POLICY === "allowlist" || (env.MINT_POLICY === undefined && rawSupported.length > 0)
      ? "allowlist"
      : "any";

  let solPriceUsd: number | undefined;
  if (env.SOL_PRICE_USD?.trim()) {
    const parsed = Number(env.SOL_PRICE_USD.trim());
    if (Number.isFinite(parsed) && parsed > 0) {
      solPriceUsd = parsed;
    } else {
      configBlockers.push(`SOL_PRICE_USD must be a positive number (got "${env.SOL_PRICE_USD.trim()}").`);
    }
  }
  const priceOracleMode = env.PRICE_ORACLE ?? (cluster === "mainnet-beta" ? "jupiter" : "static");
  const marginBps = parseFiniteNumberEnv(
    env.MARGIN_BPS,
    "MARGIN_BPS",
    { fallback: 500, min: 0, max: 5000, integer: true },
    configBlockers,
  );
  const bufferCount = parseFiniteNumberEnv(
    env.POOL_BUFFER_COUNT,
    "POOL_BUFFER_COUNT",
    { fallback: 2, min: 1, max: 16, integer: true },
    configBlockers,
  );
  const maxDailySol = parseFiniteNumberEnv(
    env.MAX_DAILY_SPONSORED_SOL,
    "MAX_DAILY_SPONSORED_SOL",
    { fallback: 0.25, min: 0, max: 1000 },
    configBlockers,
  );
  const maxDailySponsoredLamports = BigInt(Math.max(0, Math.round(maxDailySol * 1e9)));
  const autoCreateAtas = parseBoolEnv(env.AUTO_CREATE_ATAS, true);
  const autoProvisionBuffers = parseBoolEnv(env.AUTO_PROVISION_BUFFERS, true);
  const corsOrigins = (env.CORS_ORIGINS ?? "*")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);

  const cacheKey = JSON.stringify([
    rpcUrl,
    cluster,
    programId,
    env.POOL_PDA ?? "",
    feePayer,
    feeOwner,
    env.FEE_ATA ?? "",
    env.FEE_ATA_WSOL ?? "",
    env.FEE_ATA_USDC ?? "",
    env.FEE_ATAS_JSON ?? "",
    env.POOLED_BUFFERS ?? "",
    env.POOL_BUFFER_COUNT ?? "",
    pricingMode,
    mintPolicy,
    rawSupported.join(","),
    env.MINT_RATES_JSON ?? "",
    priceOracleMode,
    env.SOL_PRICE_USD ?? "",
    env.MARGIN_BPS ?? "",
    env.MAX_DAILY_SPONSORED_SOL ?? "",
    autoCreateAtas,
    autoProvisionBuffers,
    maxTxSize,
    signerScheme,
    corsOrigins.join(","),
    operatorSigner ? "1" : "0",
  ]);

  if (!fetchImpl && cached && cached.key === cacheKey) {
    return cached;
  }

  const addrs = createGmaAddressDeriver(programId, env.POOL_PDA?.trim() || undefined);
  const provider = new SolanaRpcGmaProvider(rpcUrl, fetchImpl);
  const sync = new GmaSyncEngine(provider, addrs);

  const explicitBuffers = (env.POOLED_BUFFERS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const derivedSpecs =
    explicitBuffers.length === 0 && autoProvisionBuffers && operatorSigner
      ? deriveDeterministicProofBuffers(feePayer, programId, bufferCount)
      : undefined;
  const pool = new ProofBufferPool(explicitBuffers, 120_000, derivedSpecs);

  const feeAtas: Record<string, string> = { ...parseJsonRecord<string>(env.FEE_ATAS_JSON, "FEE_ATAS_JSON", configBlockers) };
  if (env.FEE_ATA_WSOL?.trim()) feeAtas[WSOL_MINT] = env.FEE_ATA_WSOL.trim();
  if (env.FEE_ATA_USDC?.trim()) feeAtas[usdcMint] = env.FEE_ATA_USDC.trim();

  const mintRates = parseJsonRecord<CustomMintRate>(env.MINT_RATES_JSON, "MINT_RATES_JSON", configBlockers);
  const inspector = new SolanaRpcMintInspector(rpcUrl, fetchImpl);
  const priceOracle = priceOracleMode === "jupiter" ? new JupiterPriceOracle({ fetch: fetchImpl }) : undefined;

  const policy = new GatewayPolicyEngine({
    cluster,
    programId,
    poolPda: addrs.poolPda,
    feePayer,
    feeOwner,
    feeAta: env.FEE_ATA?.trim() || undefined,
    feeAtas,
    supportedMints: rawSupported.length > 0 ? rawSupported : undefined,
    mintPolicy,
    pricingMode,
    mintRates,
    // For devnet/localnet without an external price feed, use explicit SOL_PRICE_USD (or live oracle on Mainnet)
    solPriceUsd: solPriceUsd ?? (cluster !== "mainnet-beta" ? 150 : undefined),
    marginBps,
    maxDailySponsoredLamports,
    corsOrigins,
    autoCreateAtas,
    autoProvisionBuffers,
    maxTxSize,
    txVersion,
    signerScheme,
    configBlockers,
    inspector,
    priceOracle,
  });

  const executor = new SolanaRpcRelayExecutor({
    rpcUrl,
    programId,
    operatorSigner,
    feeOwner,
    fetch: fetchImpl,
    autoCreateAtas,
    autoProvisionBuffers,
    maxTxSize: signerScheme === "ml-dsa-44" && maxTxSize < 8_192 ? 8_192 : maxTxSize,
    txVersion,
    refreshImtWitnesses: async (nf0, nf1) => {
      await sync.sync();
      return sync.getImt().preparePair(nf0, nf1);
    },
  });

  const runtime: CachedRuntime = {
    key: cacheKey,
    sync,
    executor,
    poolPda: addrs.poolPda,
    handler: createGatewayHandler({ sync, pool, policy, executor }),
  };

  if (!fetchImpl) {
    cached = runtime;
  }
  return runtime;
}

export function createCloudflareGatewayHandler(env: Env, fetchImpl?: typeof fetch) {
  return buildRuntime(env, fetchImpl).handler;
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return buildRuntime(env).handler(request);
  },
  async scheduled(_controller: ScheduledController, env: Env): Promise<void> {
    const rt = buildRuntime(env);
    await rt.sync.sync();
    const submitter = rt.executor.createPreopenSubmitter(rt.poolPda);
    if (submitter) {
      await rt.sync.executePreopenActions(submitter);
    }
  },
};
