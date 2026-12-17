/**
 * Self-Hosted Node 22+ HTTP Server for Audren Gateway (Zero Database / Zero Indexer / Zero Manual ATAs!).
 *
 * Rung-0 startup: only `RELAYER_SECRET_KEY` (and optional `SOLANA_RPC_URL`) required.
 * Pool PDA, fee payer, per-mint fee ATAs (Classic SPL & Token-2022), and deterministic `36,048 B`
 * `CreateAccountWithSeed` proof buffers derive and provision automatically!
 */

import http from "node:http";
import {
  buildCorsHeaders,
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
  type OperatorSignerScheme,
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
  maxTxSize?: number;
  signerScheme?: OperatorSignerScheme;
  trustProxy?: boolean;
  configBlockers?: string[];
  fetch?: typeof fetch;
}): GatewayRouterDeps & { preopenSubmitter?: PreopenSubmitter } {
  const cluster = opts.cluster ?? "mainnet-beta";
  const programId = opts.programId ?? DEFAULT_PROGRAM_ID;
  const signerScheme: OperatorSignerScheme = opts.signerScheme ?? "ed25519";
  const maxTxSize = opts.maxTxSize ?? 4_096;
  const txVersion: 1 | 2 = signerScheme === "ml-dsa-44" ? 2 : 1;
  const operatorSigner = opts.relayerSecretKey
    ? parseOperatorSecretKey(opts.relayerSecretKey, signerScheme)
    : undefined;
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
    maxTxSize,
    txVersion,
    signerScheme,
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
    maxTxSize: signerScheme === "ml-dsa-44" && maxTxSize < 8_192 ? 8_192 : maxTxSize,
    txVersion,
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
    trustProxy: opts.trustProxy ?? false,
    preopenSubmitter: executor.createPreopenSubmitter(addrs.poolPda),
  };
}

export function startNodeGatewayServer(
  deps: GatewayRouterDeps,
  port = 8787,
  opts?: { host?: string; preopenSubmitter?: PreopenSubmitter; preopenIntervalMs?: number },
): Promise<{ server: http.Server; url: string; stop: () => void }> {
  const bindHost = opts?.host ?? "127.0.0.1";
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
      const sanitizedHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(req.headers)) {
        if (k.toLowerCase() === "x-audren-remote-addr") continue;
        if (typeof v === "string") sanitizedHeaders[k] = v;
        else if (Array.isArray(v)) sanitizedHeaders[k] = v.join(", ");
      }
      sanitizedHeaders["x-audren-remote-addr"] = req.socket.remoteAddress ?? "local";

      const MAX_BODY_BYTES = 512 * 1024;
      const chunks: Buffer[] = [];
      let totalBytes = 0;
      let tooLarge = false;
      for await (const c of req) {
        const bufChunk = Buffer.from(c);
        totalBytes += bufChunk.length;
        if (totalBytes > MAX_BODY_BYTES) {
          tooLarge = true;
          chunks.length = 0;
          continue; // Drain remaining request stream cleanly so HTTP clients receive 413 instead of EPIPE
        }
        chunks.push(bufChunk);
      }
      if (tooLarge) {
        const probeReq = new Request(url, { method: req.method, headers: sanitizedHeaders });
        const corsHeaders = buildCorsHeaders(probeReq, deps.policy.config.corsOrigins);
        res.writeHead(413, corsHeaders);
        res.end(JSON.stringify({ error: "PAYLOAD_TOO_LARGE", message: "Request body exceeds 512 KiB limit." }));
        return;
      }
      const body =
        chunks.length > 0 && req.method !== "GET" && req.method !== "HEAD" ? Buffer.concat(chunks) : undefined;
      const webReq = new Request(url, {
        method: req.method,
        headers: sanitizedHeaders,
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
    server.listen(port, bindHost, () => {
      const addr = server.address();
      const actualPort = typeof addr === "object" && addr ? addr.port : port;
      const displayHost = bindHost === "0.0.0.0" ? "127.0.0.1" : bindHost;
      resolve({
        server,
        url: `http://${displayHost}:${actualPort}`,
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

function parseNodeFiniteNumberEnv(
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

export function createNodeGatewayDepsFromEnv(
  env: NodeJS.ProcessEnv,
  fetchImpl?: typeof fetch,
): GatewayRouterDeps & { preopenSubmitter?: PreopenSubmitter } {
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
  const programId = env.PROGRAM_ID?.trim() || DEFAULT_PROGRAM_ID;
  const usdcMint = defaultUsdcMintForCluster(cluster);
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
  const maxDailySol = parseNodeFiniteNumberEnv(
    env.MAX_DAILY_SPONSORED_SOL,
    "MAX_DAILY_SPONSORED_SOL",
    { fallback: 0.25, min: 0, max: 1000 },
    configBlockers,
  );
  const maxDailySponsoredLamports = BigInt(Math.max(0, Math.round(maxDailySol * 1e9)));
  let solPriceUsd: number | undefined;
  if (env.SOL_PRICE_USD?.trim()) {
    const parsed = Number(env.SOL_PRICE_USD.trim());
    if (Number.isFinite(parsed) && parsed > 0) {
      solPriceUsd = parsed;
    } else {
      configBlockers.push(`SOL_PRICE_USD must be a positive number (got "${env.SOL_PRICE_USD.trim()}").`);
    }
  }
  const marginBps = parseNodeFiniteNumberEnv(
    env.MARGIN_BPS,
    "MARGIN_BPS",
    { fallback: 500, min: 0, max: 5000, integer: true },
    configBlockers,
  );
  const poolBufferCount = parseNodeFiniteNumberEnv(
    env.POOL_BUFFER_COUNT,
    "POOL_BUFFER_COUNT",
    { fallback: 2, min: 1, max: 16, integer: true },
    configBlockers,
  );
  const rawScheme = env.RELAYER_SIGNER_SCHEME?.trim().toLowerCase();
  let signerScheme: OperatorSignerScheme = "ed25519";
  if (rawScheme) {
    if (rawScheme === "ed25519" || rawScheme === "ml-dsa-44") {
      signerScheme = rawScheme;
    } else {
      configBlockers.push(`Invalid RELAYER_SIGNER_SCHEME "${rawScheme}". Expected "ed25519" or "ml-dsa-44".`);
    }
  }
  const maxTxSize = parseNodeFiniteNumberEnv(
    env.MAX_TX_SIZE,
    "MAX_TX_SIZE",
    { fallback: 4_096, min: 4_096, max: 32_768, integer: true },
    configBlockers,
  );
  if (signerScheme === "ml-dsa-44" && maxTxSize < 8_192) {
    configBlockers.push(`RELAYER_SIGNER_SCHEME=ml-dsa-44 requires MAX_TX_SIZE >= 8192 (got ${maxTxSize}).`);
  }

  return createNodeGatewayDeps({
    rpcUrl:
      env.SOLANA_RPC_URL?.trim() ||
      (cluster === "devnet"
        ? "https://api.devnet.solana.com"
        : cluster === "localnet"
          ? "http://127.0.0.1:8899"
          : "https://api.mainnet-beta.solana.com"),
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
    maxTxSize,
    signerScheme,
    trustProxy: parseNodeBoolEnv(env.TRUST_PROXY, false),
    corsOrigins: env.CORS_ORIGINS ? env.CORS_ORIGINS.split(",").map((s) => s.trim()).filter(Boolean) : undefined,
    configBlockers,
    fetch: fetchImpl,
  });
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const deps = createNodeGatewayDepsFromEnv(process.env);
  const port = Number(process.env.PORT ?? "8787");
  const host = process.env.HOST?.trim() || "0.0.0.0";
  startNodeGatewayServer(deps, port, { host, preopenSubmitter: deps.preopenSubmitter }).then(({ url }) =>
    console.log(
      `Audren Gateway (zero-indexer gMA, ${deps.executor.isOperatorSigned ? "operator-signed" : "passthrough"}, ${deps.policy.config.pricingMode}, mints=${deps.policy.config.mintPolicy}) listening on ${host}:${port} (${url})`,
    ),
  );
}
