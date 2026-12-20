/**
 * Cloudflare Worker Runtime Builder for Audren Gateway (`audren-gateway/v1`).
 *
 * Kept separate from the static `.wasm` module import in `index.ts` so both
 * Cloudflare Workers (`workerd` static `WebAssembly.Module`) and Node 22+ tests
 * can import `createCloudflareGatewayHandler` cleanly.
 */

import { AudrenWasmProver } from "@audren-xyz/sdk/prover";
import {
  buildCorsHeaders,
  createGatewayHandler,
  createGmaAddressDeriver,
  DEFAULT_PROGRAM_ID,
  defaultUsdcMintForCluster,
  GatewayPolicyEngine,
  GmaSyncEngine,
  JupiterPriceOracle,
  parseOperatorSecretKey,
  ProofBufSlotAllocator,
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
  EPOCH?: string;
  POOL_PDA?: string;
  RELAYER_SECRET_KEY?: string;
  FEE_PAYER?: string;
  FEE_OWNER?: string;
  FEE_ATAS_JSON?: string;
  FEE_ATA_WSOL?: string;
  FEE_ATA_USDC?: string;
  /** Max concurrent in-flight chunked proof uploads (default `4`, `1..32`; zero pre-funded buffer rent!). */
  MAX_CONCURRENT_PROOFS?: string;
  PRICING_MODE?: GatewayPricingMode;
  MINT_POLICY?: GatewayMintPolicy;
  SUPPORTED_MINTS?: string;
  MINT_RATES_JSON?: string;
  PRICE_ORACLE?: "jupiter" | "static";
  SOL_PRICE_USD?: string;
  MARGIN_BPS?: string;
  MAX_DAILY_SPONSORED_SOL?: string;
  AUTO_CREATE_ATAS?: string;
  MAX_TX_SIZE?: string;
  RELAYER_SIGNER_SCHEME?: string;
  CORS_ORIGINS?: string;
}

const DEFAULT_MAINNET_RPC = "https://api.mainnet-beta.solana.com";
const DEFAULT_DEVNET_RPC = "https://api.devnet.solana.com";
const DEFAULT_FEE_PAYER = "11111111111111111111111111111111";
export const MAX_CF_BODY_BYTES = 512 * 1024;

export interface CachedRuntime {
  key: string;
  sync: GmaSyncEngine;
  executor: SolanaRpcRelayExecutor;
  poolConfigPda: string;
  handler: (req: Request) => Promise<Response>;
}

let cached: CachedRuntime | null = null;
const proverByModule = new WeakMap<WebAssembly.Module, Promise<AudrenWasmProver>>();

function getProverForModule(mod: WebAssembly.Module): Promise<AudrenWasmProver> {
  let p = proverByModule.get(mod);
  if (!p) {
    p = AudrenWasmProver.fromModule(mod);
    proverByModule.set(mod, p);
  }
  return p;
}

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

export function createCloudflareGatewayRuntime(
  env: Env,
  fetchImpl?: typeof fetch,
  wasmModule?: WebAssembly.Module,
): CachedRuntime {
  const configBlockers: string[] = [];
  const rawCluster = env.CLUSTER?.trim();
  let cluster: "mainnet-beta" | "devnet" | "localnet" = "mainnet-beta";
  if (rawCluster) {
    if (rawCluster === "mainnet-beta" || rawCluster === "devnet" || rawCluster === "localnet") {
      cluster = rawCluster;
    } else {
      configBlockers.push(`Invalid CLUSTER "${rawCluster}". Expected "mainnet-beta", "devnet", or "localnet".`);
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
  const epoch = parseFiniteNumberEnv(env.EPOCH, "EPOCH", { fallback: 0, min: 0, max: 1_000_000, integer: true }, configBlockers);

  const rawScheme = env.RELAYER_SIGNER_SCHEME?.trim().toLowerCase();
  let signerScheme: OperatorSignerScheme = "ed25519";
  if (rawScheme) {
    if (rawScheme === "ed25519" || rawScheme === "ml-dsa-44") signerScheme = rawScheme;
    else configBlockers.push(`Invalid RELAYER_SIGNER_SCHEME "${rawScheme}". Expected "ed25519" or "ml-dsa-44".`);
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
    if (Number.isFinite(parsed) && parsed > 0) solPriceUsd = parsed;
    else configBlockers.push(`SOL_PRICE_USD must be a positive number (got "${env.SOL_PRICE_USD.trim()}").`);
  }
  const priceOracleMode = env.PRICE_ORACLE ?? (cluster === "mainnet-beta" ? "jupiter" : "static");
  const marginBps = parseFiniteNumberEnv(env.MARGIN_BPS, "MARGIN_BPS", { fallback: 500, min: 0, max: 5000, integer: true }, configBlockers);
  const maxConcurrentProofs = parseFiniteNumberEnv(
    env.MAX_CONCURRENT_PROOFS,
    "MAX_CONCURRENT_PROOFS",
    { fallback: 4, min: 1, max: 32, integer: true },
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
  const corsOrigins = (env.CORS_ORIGINS ?? "*").split(",").map((s) => s.trim()).filter(Boolean);

  const cacheKey = JSON.stringify([
    rpcUrl, cluster, programId, epoch, env.POOL_PDA ?? "", feePayer, feeOwner,
    env.FEE_ATA_WSOL ?? "", env.FEE_ATA_USDC ?? "", env.FEE_ATAS_JSON ?? "",
    maxConcurrentProofs, pricingMode, mintPolicy, rawSupported.join(","),
    env.MINT_RATES_JSON ?? "", priceOracleMode, env.SOL_PRICE_USD ?? "",
    marginBps, maxDailySol, autoCreateAtas, maxTxSize, signerScheme,
    corsOrigins.join(","), operatorSigner ? "1" : "0", wasmModule ? "1" : "0",
  ]);
  if (!fetchImpl && cached && cached.key === cacheKey) return cached;

  const addrs = createGmaAddressDeriver(programId, { epoch, poolPdaOverride: env.POOL_PDA?.trim() || undefined });
  const provider = new SolanaRpcGmaProvider(rpcUrl, fetchImpl);
  const sync = new GmaSyncEngine(provider, addrs);
  const pool = new ProofBufSlotAllocator({ programId, feePayer, maxConcurrent: maxConcurrentProofs });

  const feeAtas: Record<string, string> = { ...parseJsonRecord<string>(env.FEE_ATAS_JSON, "FEE_ATAS_JSON", configBlockers) };
  if (env.FEE_ATA_WSOL?.trim()) feeAtas[WSOL_MINT] = env.FEE_ATA_WSOL.trim();
  if (env.FEE_ATA_USDC?.trim()) feeAtas[usdcMint] = env.FEE_ATA_USDC.trim();

  const mintRates = parseJsonRecord<CustomMintRate>(env.MINT_RATES_JSON, "MINT_RATES_JSON", configBlockers);
  const inspector = new SolanaRpcMintInspector(rpcUrl, fetchImpl);
  const priceOracle = priceOracleMode === "jupiter" ? new JupiterPriceOracle({ fetch: fetchImpl }) : undefined;

  const policy = new GatewayPolicyEngine({
    cluster,
    programId,
    epoch,
    poolPda: addrs.maspPoolPda,
    poolConfigPda: addrs.poolConfigPda,
    feePayer,
    feeOwner,
    feeAtas,
    supportedMints: rawSupported.length > 0 ? rawSupported : undefined,
    mintPolicy,
    pricingMode,
    mintRates,
    solPriceUsd: solPriceUsd ?? (cluster !== "mainnet-beta" ? 150 : undefined),
    marginBps,
    maxDailySponsoredLamports,
    corsOrigins,
    autoCreateAtas,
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
    epoch,
    operatorSigner,
    feeOwner,
    fetch: fetchImpl,
    autoCreateAtas,
    maxTxSize: signerScheme === "ml-dsa-44" && maxTxSize < 8_192 ? 8_192 : maxTxSize,
    txVersion,
    refreshWitness: async (nf1, nf2) => {
      const snap = await sync.sync();
      const imt = sync.getImt();
      if (nf2) {
        const [wit1, wit2] = sync.prepareWitnessPair(nf1, nf2);
        return { wit1, wit2, nfCount: snap.nfCount };
      }
      return { wit1: imt.buildWitness(nf1), nfCount: snap.nfCount };
    },
  });

  const rawHandler = createGatewayHandler({
    sync,
    pool,
    policy,
    executor,
    ...(wasmModule
      ? {
          verifyProof: async (req) => {
            const prover = await getProverForModule(wasmModule);
            return prover.verifySpend(req);
          },
        }
      : {}),
  });

  const handler = async (request: Request): Promise<Response> => {
    if (request.method !== "GET" && request.method !== "HEAD" && request.method !== "OPTIONS") {
      const contentLenHeader = request.headers.get("content-length");
      if (contentLenHeader) {
        const declared = Number(contentLenHeader);
        if (Number.isFinite(declared) && declared > MAX_CF_BODY_BYTES) {
          const cors = buildCorsHeaders(request, policy.config.corsOrigins);
          return new Response(
            JSON.stringify({ error: "PAYLOAD_TOO_LARGE", message: "Request body exceeds 512 KiB limit." }),
            { status: 413, headers: cors },
          );
        }
      }
      if (request.body) {
        const reader = request.body.getReader();
        const chunks: Uint8Array[] = [];
        let total = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (value) {
            total += value.byteLength;
            if (total > MAX_CF_BODY_BYTES) {
              await reader.cancel().catch(() => {});
              const cors = buildCorsHeaders(request, policy.config.corsOrigins);
              return new Response(
                JSON.stringify({ error: "PAYLOAD_TOO_LARGE", message: "Request body exceeds 512 KiB limit." }),
                { status: 413, headers: cors },
              );
            }
            chunks.push(value);
          }
        }
        const merged = new Uint8Array(total);
        let offset = 0;
        for (const c of chunks) {
          merged.set(c, offset);
          offset += c.byteLength;
        }
        const boundedReq = new Request(request.url, {
          method: request.method,
          headers: request.headers,
          body: merged,
        });
        return rawHandler(boundedReq);
      }
    }
    return rawHandler(request);
  };

  const runtime: CachedRuntime = {
    key: cacheKey,
    sync,
    executor,
    poolConfigPda: addrs.poolConfigPda,
    handler,
  };
  if (!fetchImpl) cached = runtime;
  return runtime;
}

export function createCloudflareGatewayHandler(
  env: Env,
  fetchImpl?: typeof fetch,
  wasmModule?: WebAssembly.Module,
) {
  return createCloudflareGatewayRuntime(env, fetchImpl, wasmModule).handler;
}
