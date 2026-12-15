/**
 * Self-Hosted Node 22+ HTTP Server for Audren Gateway (Zero Database / Zero Indexer!).
 * Supports full operator-signed Solana Tx v1 (`0x81`) relay + `0x03 OpenPage` pre-opening when `RELAYER_SECRET_KEY` is set.
 */

import http from "node:http";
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
  type GatewayRouterDeps,
  type PreopenSubmitter,
} from "@audren-xyz/gateway-core";

export function createNodeGatewayDeps(opts: {
  rpcUrl: string;
  cluster?: "mainnet-beta" | "devnet" | "localnet";
  programId?: string;
  poolPda?: string;
  feePayer?: string;
  feeAta?: string;
  feeAtas?: Record<string, string>;
  pooledBuffers?: string[];
  relayerSecretKey?: string;
  solPriceUsd?: number;
  fetch?: typeof fetch;
}): GatewayRouterDeps & { preopenSubmitter?: PreopenSubmitter } {
  const cluster = opts.cluster ?? "mainnet-beta";
  const programId = opts.programId ?? DEFAULT_PROGRAM_ID;
  const operatorSigner = opts.relayerSecretKey ? parseOperatorSecretKey(opts.relayerSecretKey) : undefined;
  const feePayer = operatorSigner?.publicKey ?? opts.feePayer ?? "11111111111111111111111111111111";
  const feeAta = opts.feeAta ?? feePayer;
  const usdcMint = defaultUsdcMintForCluster(cluster);
  const addrs = createGmaAddressDeriver(programId, opts.poolPda);
  const sync = new GmaSyncEngine(new SolanaRpcGmaProvider(opts.rpcUrl, opts.fetch), addrs);
  const pool = new ProofBufferPool((opts.pooledBuffers ?? []).map((s) => s.trim()).filter(Boolean));
  const policy = new GatewayPolicyEngine({
    cluster,
    programId,
    poolPda: addrs.poolPda,
    feePayer,
    feeAta,
    feeAtas: opts.feeAtas,
    supportedMints: [WSOL_MINT, usdcMint],
    solPriceUsd: opts.solPriceUsd ?? 180,
  });
  const executor = new SolanaRpcRelayExecutor({
    rpcUrl: opts.rpcUrl,
    programId,
    operatorSigner,
    fetch: opts.fetch,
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
  const feeAtas: Record<string, string> = {};
  if (process.env.FEE_ATA_WSOL) feeAtas[WSOL_MINT] = process.env.FEE_ATA_WSOL;
  if (process.env.FEE_ATA_USDC) feeAtas[usdcMint] = process.env.FEE_ATA_USDC;
  const deps = createNodeGatewayDeps({
    rpcUrl: process.env.SOLANA_RPC_URL ?? (cluster === "devnet" ? "https://api.devnet.solana.com" : "https://api.mainnet-beta.solana.com"),
    cluster,
    programId,
    poolPda: process.env.POOL_PDA,
    feePayer: process.env.FEE_PAYER,
    feeAta: process.env.FEE_ATA,
    feeAtas,
    pooledBuffers: (process.env.POOLED_BUFFERS ?? "").split(",").filter(Boolean),
    relayerSecretKey: process.env.RELAYER_SECRET_KEY,
    solPriceUsd: Number(process.env.SOL_PRICE_USD ?? "180") || 180,
  });
  const port = Number(process.env.PORT ?? "8787");
  startNodeGatewayServer(deps, port, { preopenSubmitter: deps.preopenSubmitter }).then(({ url }) =>
    console.log(`Audren Gateway (zero-indexer gMA, ${deps.executor.isOperatorSigned ? "operator-signed" : "passthrough"}) listening on ${url}`),
  );
}
