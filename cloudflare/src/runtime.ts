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
  ByteCollector,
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
  UpstreamBudget,
  WSOL_MINT,
  type CustomMintRate,
  type GatewayRequestContext,
  type OperatorSigner,
  envChoice,
  envFlag,
  envMintPolicy,
  envNumber,
  envPositiveNumber,
  type GatewayPricingMode,
  type OperatorSignerScheme,
} from "@audren-xyz/gateway-core";
import { sharedCounterStore, sharedOperationStore, type GatewayStateNamespace } from "./shared-state.js";

export interface Env {
  /** The `GatewayState` Durable Object: budgets, locks and operation records shared by every isolate. */
  GATEWAY_STATE?: GatewayStateNamespace;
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
  PRICING_MODE?: string;
  MINT_POLICY?: string;
  SUPPORTED_MINTS?: string;
  MINT_RATES_JSON?: string;
  PRICE_ORACLE?: string;
  SOL_PRICE_USD?: string;
  MARGIN_BPS?: string;
  MAX_DAILY_SPONSORED_SOL?: string;
  AUTO_CREATE_ATAS?: string;
  MAX_TX_SIZE?: string;
  RELAYER_SIGNER_SCHEME?: string;
  CORS_ORIGINS?: string;
  /** Comma-separated mints whose relay fee may be priced by the live oracle (none by default). */
  LIVE_PRICE_MINTS?: string;
  /** Largest accepted deviation (bps) of the live SOL/USD price from `SOL_PRICE_USD` (default `2500`). */
  SOL_PRICE_BAND_BPS?: string;
  /** Ceiling on Solana RPC calls per minute made for requests that have not committed operator funds (default `600`). */
  MAX_RPC_CALLS_PER_MINUTE?: string;
}

const DEFAULT_MAINNET_RPC = "https://api.mainnet-beta.solana.com";
const DEFAULT_DEVNET_RPC = "https://api.devnet.solana.com";
const DEFAULT_FEE_PAYER = "11111111111111111111111111111111";
const MAX_CF_BODY_BYTES = 512 * 1024;
/** Longest a client may take to send its request body. */
const BODY_TIMEOUT_MS = 30_000;

/** Price-oracle calls per minute across all quotes (prices are cached for 60 seconds per mint). */
const PRICE_ORACLE_CALLS_PER_MINUTE = 30;

interface CachedRuntime {
  key: string;
  sync: GmaSyncEngine;
  executor: SolanaRpcRelayExecutor;
  policy: GatewayPolicyEngine;
  handler: (req: Request, ctx?: GatewayRequestContext) => Promise<Response>;
}

let cached: CachedRuntime | null = null;
let cachedSigner: { raw: string; scheme: OperatorSignerScheme; signer: OperatorSigner } | null = null;

/** The operator key is derived once per isolate and reused by every request that presents the same secret. */
export function operatorSignerFor(raw: string, scheme: OperatorSignerScheme): OperatorSigner {
  if (cachedSigner && cachedSigner.raw === raw && cachedSigner.scheme === scheme) return cachedSigner.signer;
  const signer = parseOperatorSecretKey(raw, scheme);
  cachedSigner = { raw, scheme, signer };
  return signer;
}
const proverByModule = new WeakMap<WebAssembly.Module, Promise<AudrenWasmProver>>();

export function getProverForModule(mod: WebAssembly.Module): Promise<AudrenWasmProver> {
  let p = proverByModule.get(mod);
  if (!p) {
    p = AudrenWasmProver.fromModule(mod);
    proverByModule.set(mod, p);
    // A start that failed is not kept, so the next request tries again.
    p.catch(() => proverByModule.delete(mod));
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
  } catch {
    blockers.push(`${varName} contains invalid JSON.`);
  }
  return {};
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
      configBlockers.push(`Invalid CLUSTER. Expected "mainnet-beta", "devnet", or "localnet".`);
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
  const epoch = envNumber(env.EPOCH, "EPOCH", { fallback: 0, min: 0, max: 1_000_000, integer: true }, configBlockers);

  const rawScheme = env.RELAYER_SIGNER_SCHEME?.trim().toLowerCase();
  let signerScheme: OperatorSignerScheme = "ed25519";
  if (rawScheme) {
    if (rawScheme === "ed25519" || rawScheme === "ml-dsa-44") signerScheme = rawScheme;
    else configBlockers.push(`Invalid RELAYER_SIGNER_SCHEME. Expected "ed25519" or "ml-dsa-44".`);
  }
  const configuredMaxTxSize = envNumber(
    env.MAX_TX_SIZE,
    "MAX_TX_SIZE",
    { fallback: 4_096, min: 4_096, max: 32_768, integer: true },
    configBlockers,
  );
  if (signerScheme === "ml-dsa-44" && configuredMaxTxSize < 8_192) {
    configBlockers.push("RELAYER_SIGNER_SCHEME=ml-dsa-44 requires MAX_TX_SIZE >= 8192.");
  }
  // An ML-DSA-44 signature does not fit a transaction under 8,192 bytes, so that is the least such a
  // gateway signs; the same value is what `/v1/info` advertises and what quotes are sized against.
  const maxTxSize = signerScheme === "ml-dsa-44" ? Math.max(8_192, configuredMaxTxSize) : configuredMaxTxSize;
  const txVersion: 1 | 2 = signerScheme === "ml-dsa-44" ? 2 : 1;
  let operatorSigner: OperatorSigner | undefined;
  if (env.RELAYER_SECRET_KEY?.trim()) {
    try {
      operatorSigner = operatorSignerFor(env.RELAYER_SECRET_KEY, signerScheme);
    } catch {
      // The parser's message is fixed and carries nothing derived from the secret.
      configBlockers.push("RELAYER_SECRET_KEY is malformed (expected a 32- or 64-byte key as base58, hex, or a JSON byte array).");
    }
  }
  const feePayer = operatorSigner?.publicKey ?? (env.FEE_PAYER?.trim() || DEFAULT_FEE_PAYER);
  const feeOwner = env.FEE_OWNER?.trim() || feePayer;
  const usdcMint = defaultUsdcMintForCluster(cluster);

  const pricingMode = envChoice<GatewayPricingMode>(
    env.PRICING_MODE,
    "PRICING_MODE",
    ["cost-recovery", "subsidized"] as const,
    { fallback: "cost-recovery", whenInvalid: "cost-recovery" },
    configBlockers,
  );
  const rawSupported = (env.SUPPORTED_MINTS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && s !== "*");
  const mintPolicy = envMintPolicy(env.MINT_POLICY, rawSupported.length, configBlockers);

  const solPriceUsd = envPositiveNumber(env.SOL_PRICE_USD, "SOL_PRICE_USD", configBlockers);
  const defaultOracle = cluster === "mainnet-beta" ? "jupiter" : "static";
  const priceOracleMode = envChoice(env.PRICE_ORACLE, "PRICE_ORACLE", ["jupiter", "static"] as const, { fallback: defaultOracle, whenInvalid: defaultOracle }, configBlockers);
  const marginBps = envNumber(env.MARGIN_BPS, "MARGIN_BPS", { fallback: 500, min: 0, max: 5000, integer: true }, configBlockers);
  const maxConcurrentProofs = envNumber(
    env.MAX_CONCURRENT_PROOFS,
    "MAX_CONCURRENT_PROOFS",
    { fallback: 4, min: 1, max: 32, integer: true },
    configBlockers,
  );
  const maxDailySol = envNumber(
    env.MAX_DAILY_SPONSORED_SOL,
    "MAX_DAILY_SPONSORED_SOL",
    { fallback: 0.25, min: 0, max: 1000 },
    configBlockers,
  );
  const maxDailySponsoredLamports = BigInt(Math.max(0, Math.round(maxDailySol * 1e9)));
  const autoCreateAtas = envFlag(env.AUTO_CREATE_ATAS, "AUTO_CREATE_ATAS", { fallback: true, whenInvalid: false }, configBlockers);
  const corsOrigins = (env.CORS_ORIGINS ?? "*").split(",").map((s) => s.trim()).filter(Boolean);
  const livePriceMints = (env.LIVE_PRICE_MINTS ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  const solPriceBandBps = envNumber(
    env.SOL_PRICE_BAND_BPS,
    "SOL_PRICE_BAND_BPS",
    { fallback: 2_500, min: 0, max: 10_000, integer: true },
    configBlockers,
  );
  const maxRpcCallsPerMinute = envNumber(
    env.MAX_RPC_CALLS_PER_MINUTE,
    "MAX_RPC_CALLS_PER_MINUTE",
    { fallback: 600, min: 10, max: 1_000_000, integer: true },
    configBlockers,
  );

  const cacheKey = JSON.stringify([
    rpcUrl, cluster, programId, epoch, env.POOL_PDA ?? "", feePayer, feeOwner,
    env.FEE_ATA_WSOL ?? "", env.FEE_ATA_USDC ?? "", env.FEE_ATAS_JSON ?? "",
    maxConcurrentProofs, pricingMode, mintPolicy, rawSupported.join(","),
    env.MINT_RATES_JSON ?? "", priceOracleMode, env.SOL_PRICE_USD ?? "",
    marginBps, maxDailySol, autoCreateAtas, maxTxSize, signerScheme,
    corsOrigins.join(","), operatorSigner ? "1" : "0", wasmModule ? "1" : "0",
    livePriceMints.join(","), solPriceBandBps, maxRpcCallsPerMinute, env.GATEWAY_STATE ? "1" : "0",
  ]);
  if (!fetchImpl && cached && cached.key === cacheKey) return cached;

  if (!env.GATEWAY_STATE) {
    configBlockers.push(
      "The GATEWAY_STATE Durable Object binding is missing, so budgets and relay locks would hold per Worker isolate only. Add the durable_objects binding and migration from the template's wrangler.jsonc.",
    );
  }

  const addrs = createGmaAddressDeriver(programId, { epoch, poolPdaOverride: env.POOL_PDA?.trim() || undefined });
  const rpcBudget = new UpstreamBudget({ name: "rpc", callsPerMinute: maxRpcCallsPerMinute });
  const provider = new SolanaRpcGmaProvider(rpcUrl, fetchImpl, { budget: rpcBudget, expectedOwner: programId });
  const sync = new GmaSyncEngine(provider, addrs, { cluster });
  const pool = new ProofBufSlotAllocator({ programId, feePayer, maxConcurrent: maxConcurrentProofs });

  const feeAtas: Record<string, string> = { ...parseJsonRecord<string>(env.FEE_ATAS_JSON, "FEE_ATAS_JSON", configBlockers) };
  if (env.FEE_ATA_WSOL?.trim()) feeAtas[WSOL_MINT] = env.FEE_ATA_WSOL.trim();
  if (env.FEE_ATA_USDC?.trim()) feeAtas[usdcMint] = env.FEE_ATA_USDC.trim();

  const mintRates = parseJsonRecord<CustomMintRate>(env.MINT_RATES_JSON, "MINT_RATES_JSON", configBlockers);
  const inspector = new SolanaRpcMintInspector(rpcUrl, fetchImpl, {
    budget: rpcBudget,
    knownMints: [...Object.keys(mintRates), ...Object.keys(feeAtas), ...livePriceMints, ...rawSupported],
  });
  const priceOracle =
    priceOracleMode === "jupiter"
      ? new JupiterPriceOracle({
          fetch: fetchImpl,
          budget: new UpstreamBudget({ name: "price-oracle", callsPerMinute: PRICE_ORACLE_CALLS_PER_MINUTE }),
        })
      : undefined;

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
    livePriceMints,
    solPriceBandBps,
    corsOrigins,
    autoCreateAtas,
    maxTxSize,
    txVersion,
    signerScheme,
    configBlockers,
    inspector,
    priceOracle,
    stateStore: env.GATEWAY_STATE ? sharedCounterStore(env.GATEWAY_STATE) : undefined,
    quoteKey: operatorSigner?.quoteKey,
  });

  const executor = new SolanaRpcRelayExecutor({
    rpcUrl,
    programId,
    epoch,
    operatorSigner,
    feeOwner,
    fetch: fetchImpl,
    rpcBudget,
    autoCreateAtas,
    maxTxSize,
    txVersion,
    refreshWitness: (nullifiers, minContextSlot) => sync.freshWitnesses(nullifiers, minContextSlot),
  });

  const rawHandler = createGatewayHandler({
    sync,
    pool,
    policy,
    executor,
    ...(env.GATEWAY_STATE ? { operations: sharedOperationStore(env.GATEWAY_STATE) } : {}),
    ...(wasmModule
      ? {
          verifyProof: async (req) => {
            const prover = await getProverForModule(wasmModule);
            return prover.verifySpend(req);
          },
        }
      : {}),
  });

  const handler = async (request: Request, ctx?: GatewayRequestContext): Promise<Response> => {
    // Cloudflare sets `CF-Connecting-IP` on every request it delivers to a Worker, so here (and only
    // here) it is the client address the rate limiter keys on.
    const reqCtx: GatewayRequestContext = ctx ?? { clientAddress: request.headers.get("cf-connecting-ip") ?? undefined };
    // The router refuses every other method that can carry a body, so there is no need to read one.
    if (request.method === "POST") {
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
        const body = new ByteCollector(MAX_CF_BODY_BYTES);
        let late = false;
        const cutOff = setTimeout(() => {
          late = true;
          reader.cancel().catch(() => {});
        }, BODY_TIMEOUT_MS);
        try {
          for (;;) {
            const { done, value } = await reader.read();
            if (done) break;
            if (value && !body.push(value)) {
              await reader.cancel().catch(() => {});
              const cors = buildCorsHeaders(request, policy.config.corsOrigins);
              return new Response(
                JSON.stringify({ error: "PAYLOAD_TOO_LARGE", message: "Request body exceeds 512 KiB limit." }),
                { status: 413, headers: cors },
              );
            }
          }
        } finally {
          clearTimeout(cutOff);
        }
        if (late) {
          return new Response(
            JSON.stringify({ error: "INVALID_REQUEST", message: `The request body did not arrive within ${BODY_TIMEOUT_MS / 1_000} seconds. Nothing was sent; try again.` }),
            { status: 400, headers: buildCorsHeaders(request, policy.config.corsOrigins) },
          );
        }
        const boundedReq = new Request(request.url, {
          method: request.method,
          headers: request.headers,
          body: body.bytes(),
        });
        return rawHandler(boundedReq, reqCtx);
      }
    }
    return rawHandler(request, reqCtx);
  };

  const runtime: CachedRuntime = {
    key: cacheKey,
    sync,
    executor,
    policy,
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

/**
 * Serves one request and registers its completion with the Workers runtime, which would otherwise cancel
 * it as soon as the client disconnects. `waitUntil` only buys time: at most 30 seconds from then on, which
 * many relays (several sequential transactions and the `ProofBuf` / `ProofState` cleanup) finish in and a
 * slow one does not. Everything a relay holds is therefore a lease that lapses when the relay stops
 * renewing it, and the scheduled sweep closes the proof account it leaves behind.
 */
export function serveAndKeepAlive(
  handler: (req: Request) => Promise<Response>,
  request: Request,
  ctx: { waitUntil(promise: Promise<unknown>): void },
): Promise<Response> {
  const response = handler(request);
  ctx.waitUntil(response.then(() => undefined, () => undefined));
  return response;
}
