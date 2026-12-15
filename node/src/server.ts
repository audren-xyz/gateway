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
  configBlockers?: string[];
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
    configBlockers: opts.configBlockers,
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

function parseNodeBoolEnv(raw: string | undefined, fallback: boolean): boolean {
  if (raw === undefined || raw.trim() === "") return fallback;
  const v = raw.trim().toLowerCase();
  if (v === "false" || v === "0" || v === "no") return false;
  if (v === "true" || v === "1" || v === "yes") return true;
  return fallback;
}

function parseNodeJsonRecord<T>(raw: string | undefined, name: string, blockers: string[]): Record<string, T> {
  if (!raw?.trim()) return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, T>;
    }
    blockers.push(`${name} must be a JSON object.`);
  } catch (err) {
    blockers.push(`${name} contains invalid JSON: ${err instanceof Error ? err.message : String(err)}`);
  }
  return {};
}

export function createNodeGatewayDepsFromEnv(
  env: NodeJS.ProcessEnv,
  fetchImpl?: typeof fetch,
): GatewayRouterDeps & { preopenSubmitter?: PreopenSubmitter } {
  const cluster = (env.CLUSTER as "mainnet-beta" | "devnet" | "localnet") ?? "mainnet-beta";
  const programId = env.PROGRAM_ID?.trim() || DEFAULT_PROGRAM_ID;
  const usdcMint = defaultUsdcMintForCluster(cluster);
  const configBlockers: string[] = [];
  const feeAtas = parseNodeJsonRecord<string>(env.FEE_ATAS_JSON, "FEE_ATAS_JSON", configBlockers);
  if (env.FEE_ATA_WSOL?.trim()) feeAtas[WSOL_MINT] = env.FEE_ATA_WSOL.trim();
  if (env.FEE_ATA_USDC?.trim()) feeAtas[usdcMint] = env.FEE_ATA_USDC.trim();
  const supportedMints = (env.SUPPORTED_MINTS ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && s !== "*");
  const mintPolicy: GatewayMintPolicy =
    env.MINT_POLICY === "any"
      ? "any"
      : env.MINT_POLICY === "allowlist" || (env.MINT_POLICY === undefined && supportedMints.length > 0)
        ? "allowlist"
        : "any";
  const maxDailySolRaw = env.MAX_DAILY_SPONSORED_SOL?.trim() ? Number(env.MAX_DAILY_SPONSORED_SOL) : 0.25;
  const maxDailySponsoredLamports = BigInt(
    Math.max(0, Math.round((Number.isFinite(maxDailySolRaw) ? maxDailySolRaw : 0.25) * 1e9)),
  );
  const solPriceRaw = env.SOL_PRICE_USD?.trim() ? Number(env.SOL_PRICE_USD) : undefined;
  const solPriceUsd = solPriceRaw !== undefined && Number.isFinite(solPriceRaw) && solPriceRaw > 0 ? solPriceRaw : undefined;
  const marginBpsRaw = env.MARGIN_BPS?.trim() ? Number(env.MARGIN_BPS) : undefined;
  const marginBps =
    marginBpsRaw !== undefined && Number.isFinite(marginBpsRaw)
      ? Math.max(0, Math.min(5000, Math.floor(marginBpsRaw)))
      : undefined;
  const bufferCountRaw = env.POOL_BUFFER_COUNT?.trim() ? Number(env.POOL_BUFFER_COUNT) : 2;
  const poolBufferCount = Number.isFinite(bufferCountRaw) ? Math.max(1, Math.min(16, Math.floor(bufferCountRaw))) : 2;

  return createNodeGatewayDeps({
    rpcUrl:
      env.SOLANA_RPC_URL?.trim() ||
      (cluster === "devnet" ? "https://api.devnet.solana.com" : "https://api.mainnet-beta.solana.com"),
    cluster,
    programId,
    poolPda: env.POOL_PDA?.trim() || undefined,
    feePayer: env.FEE_PAYER?.trim() || undefined,
    feeOwner: env.FEE_OWNER?.trim() || undefined,
    feeAta: env.FEE_ATA?.trim() || undefined,
    feeAtas,
    pooledBuffers: (env.POOLED_BUFFERS ?? "").split(",").map((s) => s.trim()).filter(Boolean),
    poolBufferCount,
    relayerSecretKey: env.RELAYER_SECRET_KEY?.trim() || undefined,
    pricingMode: env.PRICING_MODE === "subsidized" ? "subsidized" : "cost-recovery",
    mintPolicy,
    supportedMints: supportedMints.length > 0 ? supportedMints : undefined,
    mintRates: parseNodeJsonRecord<CustomMintRate>(env.MINT_RATES_JSON, "MINT_RATES_JSON", configBlockers),
    priceOracle: env.PRICE_ORACLE === "static" ? "static" : env.PRICE_ORACLE === "jupiter" ? "jupiter" : cluster === "mainnet-beta" ? "jupiter" : "static",
    solPriceUsd,
    marginBps,
    maxDailySponsoredLamports,
    autoCreateAtas: parseNodeBoolEnv(env.AUTO_CREATE_ATAS, true),
    autoProvisionBuffers: parseNodeBoolEnv(env.AUTO_PROVISION_BUFFERS, true),
    corsOrigins: env.CORS_ORIGINS ? env.CORS_ORIGINS.split(",").map((s) => s.trim()).filter(Boolean) : undefined,
    configBlockers,
    fetch: fetchImpl,
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const deps = createNodeGatewayDepsFromEnv(process.env);
  const port = Number(process.env.PORT ?? "8787");
  startNodeGatewayServer(deps, port, { preopenSubmitter: deps.preopenSubmitter }).then(({ url }) =>
    console.log(
      `Audren Gateway (zero-indexer gMA, ${deps.executor.isOperatorSigned ? "operator-signed" : "passthrough"}, ${deps.policy.config.pricingMode}, mints=${deps.policy.config.mintPolicy}) listening on ${url}`,
    ),
  );
}
