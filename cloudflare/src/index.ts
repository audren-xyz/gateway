/**
 * Cloudflare Worker Entrypoint for Audren Gateway (`audren-gateway/v1`).
 *
 * Zero-database, zero-indexer architecture:
 * - Reads on-chain pool & ledger pages purely via standard Solana `getMultipleAccounts` (`gMA`)
 * - Caches warm incremental tree state & pooled `36 KB` proof buffer leases per Worker isolate
 * - Operator-signs chunked proof uploads, fused `0x08`/`0x0B` verification, settlement, 1-TX Cards,
 *   and scheduled `0x03 OpenPage` pre-opening when `RELAYER_SECRET_KEY` is configured as a Worker secret!
 */

import {
  createGatewayHandler,
  createGmaAddressDeriver,
  DEFAULT_PROGRAM_ID,
  defaultUsdcMintForCluster,
  GatewayPolicyEngine,
  GmaSyncEngine,
  parseOperatorSecretKey,
  ProofBufferPool,
  SolanaRpcGmaProvider,
  SolanaRpcRelayExecutor,
  WSOL_MINT,
} from "@audren-xyz/gateway-core";

export interface Env {
  SOLANA_RPC_URL?: string;
  CLUSTER?: "mainnet-beta" | "devnet" | "localnet";
  PROGRAM_ID?: string;
  POOL_PDA?: string;
  FEE_PAYER?: string;
  FEE_ATA?: string;
  FEE_ATA_WSOL?: string;
  FEE_ATA_USDC?: string;
  POOLED_BUFFERS?: string;
  SOL_PRICE_USD?: string;
  RELAYER_SECRET_KEY?: string;
  CORS_ORIGINS?: string;
}

const DEFAULT_RPC_URL = "https://api.mainnet-beta.solana.com";
const DEFAULT_FEE_PAYER = "11111111111111111111111111111111";

interface CachedRuntime {
  key: string;
  sync: GmaSyncEngine;
  executor: SolanaRpcRelayExecutor;
  poolPda: string;
  handler: (req: Request) => Promise<Response>;
}

let cached: CachedRuntime | null = null;

function buildRuntime(env: Env, fetchImpl?: typeof fetch): CachedRuntime {
  const cluster = env.CLUSTER ?? "mainnet-beta";
  const rpcUrl = env.SOLANA_RPC_URL?.trim() || (cluster === "devnet" ? "https://api.devnet.solana.com" : DEFAULT_RPC_URL);
  const programId = env.PROGRAM_ID?.trim() || DEFAULT_PROGRAM_ID;
  const operatorSigner = env.RELAYER_SECRET_KEY?.trim()
    ? parseOperatorSecretKey(env.RELAYER_SECRET_KEY)
    : undefined;
  const feePayer = operatorSigner?.publicKey ?? (env.FEE_PAYER?.trim() || DEFAULT_FEE_PAYER);
  const feeAta = env.FEE_ATA?.trim() || feePayer;
  const usdcMint = defaultUsdcMintForCluster(cluster);
  const solPriceUsd = Number(env.SOL_PRICE_USD ?? "180") || 180;
  const cacheKey = `${rpcUrl}|${programId}|${env.POOL_PDA ?? ""}|${feePayer}|${feeAta}|${env.FEE_ATA_WSOL ?? ""}|${env.FEE_ATA_USDC ?? ""}|${env.POOLED_BUFFERS ?? ""}|${cluster}|${solPriceUsd}|${operatorSigner ? "1" : "0"}`;

  if (!fetchImpl && cached && cached.key === cacheKey) {
    return cached;
  }

  const addrs = createGmaAddressDeriver(programId, env.POOL_PDA?.trim() || undefined);
  const provider = new SolanaRpcGmaProvider(rpcUrl, fetchImpl);
  const sync = new GmaSyncEngine(provider, addrs);
  const buffers = (env.POOLED_BUFFERS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const pool = new ProofBufferPool(buffers);
  const feeAtas: Record<string, string> = {};
  if (env.FEE_ATA_WSOL?.trim()) feeAtas[WSOL_MINT] = env.FEE_ATA_WSOL.trim();
  if (env.FEE_ATA_USDC?.trim()) feeAtas[usdcMint] = env.FEE_ATA_USDC.trim();

  const policy = new GatewayPolicyEngine({
    cluster,
    programId,
    poolPda: addrs.poolPda,
    feePayer,
    feeAta,
    feeAtas,
    supportedMints: [WSOL_MINT, usdcMint],
    solPriceUsd,
  });
  const executor = new SolanaRpcRelayExecutor({
    rpcUrl,
    programId,
    operatorSigner,
    fetch: fetchImpl,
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
