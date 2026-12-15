/**
 * Self-Hosted Node 22+ HTTP Server for Audren Gateway (Zero Database / Zero Indexer / Zero Manual ATAs!).
 *
 * Rung-0 startup: only `RELAYER_SECRET_KEY` (and optional `SOLANA_RPC_URL`) required.
 * Pool PDA, fee payer, per-mint fee ATAs (Classic SPL & Token-2022), and deterministic `36,048 B`
 * `CreateAccountWithSeed` proof buffers derive and provision automatically!
 */

import http from "node:http";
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
  type GatewayRouterDeps,
  type PreopenSubmitter,
} from "@audren-xyz/gateway-core";

export function createNodeGatewayDeps(opts: {
  rpcUrl: string;
  cluster?: "mainnet-beta" | "devnet" | "localnet";
  programId?: string;
  poolPda?: string;
  feePayer?: string;
  feeOwner?: string;
  feeAta?: string;
  feeAtas?: Record<string, string>;
  pooledBuffers?: string[];
  poolBufferCount?: number;
  relayerSecretKey?: string;
  pricingMode?: GatewayPricingMode;
  mintPolicy?: GatewayMintPolicy;
  supportedMints?: string[];
  mintRates?: Record<string, CustomMintRate>;
  priceOracle?: "jupiter" | "static";
  solPriceUsd?: number;
  marginBps?: number;
  maxDailySponsoredLamports?: bigint;
  corsOrigins?: string[];
  autoCreateAtas?: boolean;
  autoProvisionBuffers?: boolean;
  fetch?: typeof fetch;
}): GatewayRouterDeps & { preopenSubmitter?: PreopenSubmitter } {
  const cluster = opts.cluster ?? "mainnet-beta";
  const programId = opts.programId ?? DEFAULT_PROGRAM_ID;
  const operatorSigner = opts.relayerSecretKey ? parseOperatorSecretKey(opts.relayerSecretKey) : undefined;
  const feePayer = operatorSigner?.publicKey ?? opts.feePayer ?? "11111111111111111111111111111111";
  const feeOwner = opts.feeOwner?.trim() || feePayer;
  const addrs = createGmaAddressDeriver(programId, opts.poolPda);
  const sync = new GmaSyncEngine(new SolanaRpcGmaProvider(opts.rpcUrl, opts.fetch), addrs);

  const explicitBuffers = (opts.pooledBuffers ?? []).map((s) => s.trim()).filter(Boolean);
  const autoProvisionBuffers = opts.autoProvisionBuffers ?? true;
  const derivedSpecs =
    explicitBuffers.length === 0 && autoProvisionBuffers && operatorSigner
      ? deriveDeterministicProofBuffers(feePayer, programId, opts.poolBufferCount ?? 2)
      : undefined;
  const pool = new ProofBufferPool(explicitBuffers, 120_000, derivedSpecs);

  const inspector = new SolanaRpcMintInspector(opts.rpcUrl, opts.fetch);
  const oracleMode = opts.priceOracle ?? (cluster === "mainnet-beta" ? "jupiter" : "static");
  const priceOracle = oracleMode === "jupiter" ? new JupiterPriceOracle({ fetch: opts.fetch }) : undefined;

  const policy = new GatewayPolicyEngine({
    cluster,
    programId,
    poolPda: addrs.poolPda,
    feePayer,
    feeOwner,
    feeAta: opts.feeAta,
    feeAtas: opts.feeAtas,
    supportedMints: opts.supportedMints,
    mintPolicy: opts.mintPolicy ?? (opts.supportedMints && opts.supportedMints.length > 0 ? "allowlist" : "any"),
    pricingMode: opts.pricingMode ?? "cost-recovery",
    mintRates: opts.mintRates,
    solPriceUsd: opts.solPriceUsd ?? (cluster !== "mainnet-beta" ? 150 : undefined),
    marginBps: opts.marginBps,
    maxDailySponsoredLamports: opts.maxDailySponsoredLamports,
    corsOrigins: opts.corsOrigins,
    autoCreateAtas: opts.autoCreateAtas ?? true,
    autoProvisionBuffers,
    inspector,
    priceOracle,
  });

  const executor = new SolanaRpcRelayExecutor({
    rpcUrl: opts.rpcUrl,
    programId,
    operatorSigner,
    feeOwner,
    fetch: opts.fetch,
    autoCreateAtas: opts.autoCreateAtas ?? true,
    autoProvisionBuffers,
    refreshImtWitnesses: async (nf0, nf1) => {
      await sync.sync();
      return sync.getImt().preparePair(nf0, nf1);
    },
  });

  return {
    sync,
    pool,
    policy,
    executor,
    preopenSubmitter: executor.createPreopenSubmitter(addrs.poolPda),
  };
}

export function startNodeGatewayServer(
  deps: GatewayRouterDeps,
  port = 8787,
  opts?: { preopenSubmitter?: PreopenSubmitter; preopenIntervalMs?: number },
): Promise<{ server: http.Server; url: string; stop: () => void }> {
  const handler = createGatewayHandler(deps);
  const timer = opts?.preopenSubmitter
    ? setInterval(async () => {
        try {
          await deps.sync.sync();
          await deps.sync.executePreopenActions(opts.preopenSubmitter!);
        } catch {
          // Next tick retries cleanly
        }
      }, opts.preopenIntervalMs ?? 15_000)
    : null;

  const server = http.createServer(async (req, res) => {
    try {
      const host = req.headers.host ?? `127.0.0.1:${port}`;
      const url = `http://${host}${req.url ?? "/"}`;
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.from(c));
      const body =
        chunks.length > 0 && req.method !== "GET" && req.method !== "HEAD" ? Buffer.concat(chunks) : undefined;
      const webReq = new Request(url, {
        method: req.method,
        headers: req.headers as Record<string, string>,
        body,
      });
      const webRes = await handler(webReq);
      res.writeHead(webRes.status, Object.fromEntries(webRes.headers.entries()));
      const buf = Buffer.from(await webRes.arrayBuffer());
      res.end(buf);
    } catch (err) {
      res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "INTERNAL_ERROR", message: String(err) }));
    }
  });

  return new Promise((resolve) => {
    server.listen(port, "127.0.0.1", () => {
      const addr = server.address();
      const actualPort = typeof addr === "object" && addr ? addr.port : port;
      resolve({
        server,
        url: `http://127.0.0.1:${actualPort}`,
        stop: () => {
          if (timer) clearInterval(timer);
          server.close();
        },
      });
    });
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const cluster = (process.env.CLUSTER as "mainnet-beta" | "devnet" | "localnet") ?? "mainnet-beta";
  const programId = process.env.PROGRAM_ID ?? DEFAULT_PROGRAM_ID;
  const usdcMint = defaultUsdcMintForCluster(cluster);
  const feeAtas: Record<string, string> = process.env.FEE_ATAS_JSON ? JSON.parse(process.env.FEE_ATAS_JSON) : {};
  if (process.env.FEE_ATA_WSOL) feeAtas[WSOL_MINT] = process.env.FEE_ATA_WSOL;
  if (process.env.FEE_ATA_USDC) feeAtas[usdcMint] = process.env.FEE_ATA_USDC;
  const supportedMints = (process.env.SUPPORTED_MINTS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && s !== "*");
  const deps = createNodeGatewayDeps({
    rpcUrl:
      process.env.SOLANA_RPC_URL?.trim() ||
      (cluster === "devnet" ? "https://api.devnet.solana.com" : "https://api.mainnet-beta.solana.com"),
    cluster,
    programId,
    poolPda: process.env.POOL_PDA,
    feePayer: process.env.FEE_PAYER,
    feeOwner: process.env.FEE_OWNER,
    feeAta: process.env.FEE_ATA,
    feeAtas,
    pooledBuffers: (process.env.POOLED_BUFFERS ?? "").split(",").filter(Boolean),
    poolBufferCount: process.env.POOL_BUFFER_COUNT ? Number(process.env.POOL_BUFFER_COUNT) : 2,
    relayerSecretKey: process.env.RELAYER_SECRET_KEY,
    pricingMode: process.env.PRICING_MODE === "subsidized" ? "subsidized" : "cost-recovery",
    mintPolicy: process.env.MINT_POLICY === "allowlist" ? "allowlist" : supportedMints.length > 0 ? "allowlist" : "any",
    supportedMints: supportedMints.length > 0 ? supportedMints : undefined,
    mintRates: process.env.MINT_RATES_JSON ? JSON.parse(process.env.MINT_RATES_JSON) : undefined,
    priceOracle: process.env.PRICE_ORACLE === "static" ? "static" : cluster === "mainnet-beta" ? "jupiter" : "static",
    solPriceUsd: process.env.SOL_PRICE_USD ? Number(process.env.SOL_PRICE_USD) : undefined,
    marginBps: process.env.MARGIN_BPS ? Number(process.env.MARGIN_BPS) : undefined,
    corsOrigins: process.env.CORS_ORIGINS ? process.env.CORS_ORIGINS.split(",").map((s) => s.trim()).filter(Boolean) : undefined,
  });
  const port = Number(process.env.PORT ?? "8787");
  startNodeGatewayServer(deps, port, { preopenSubmitter: deps.preopenSubmitter }).then(({ url }) =>
    console.log(
      `Audren Gateway (zero-indexer gMA, ${deps.executor.isOperatorSigned ? "operator-signed" : "passthrough"}, ${deps.policy.config.pricingMode}, mints=${deps.policy.config.mintPolicy}) listening on ${url}`,
    ),
  );
}
