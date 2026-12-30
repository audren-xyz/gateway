/**
 * Self-Hosted Node 22+ HTTP Server for Audren Gateway (one process, no database or indexer to run).
 *
 * Minimal startup: only `RELAYER_SECRET_KEY` (and optionally `SOLANA_RPC_URL`) is required.
 */

import { randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import { pathToFileURL } from "node:url";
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
  rateLimitKeyForAddress,
  resolveClientAddress,
  SolanaRpcGmaProvider,
  SolanaRpcMintInspector,
  SolanaRpcRelayExecutor,
  UpstreamBudget,
  WSOL_MINT,
  type ClientAddressSource,
  type CustomMintRate,
  envChoice,
  envFlag,
  envMintPolicy,
  envNumber,
  envPositiveNumber,
  type GatewayMintPolicy,
  type GatewayPricingMode,
  type GatewayProofVerifyInput,
  type GatewayRouterDeps,
  type OperatorSigner,
  type OperatorSignerScheme,
  maintainLedger,
  refundExpiredSwaps,
  sweepProofAccounts,
} from "@audren-xyz/gateway-core";
import {
  answerDeadlineMs,
  BytesInFlight,
  HEADERS_TIMEOUT_MS,
  KEEP_ALIVE_TIMEOUT_MS,
  MAX_BODY_BYTES,
  MAX_CONNECTIONS,
  MAX_CONNECTIONS_PER_CLIENT,
  REQUEST_TIMEOUT_MS,
  Tally,
  TIMEOUT_CHECK_INTERVAL_MS,
} from "./limits.js";

const nodeRequire = createRequire(import.meta.url);
let nodeProverPromise: Promise<AudrenWasmProver> | null = null;
function getNodeWasmProver(): Promise<AudrenWasmProver> {
  if (!nodeProverPromise) {
    const wasmPath = nodeRequire.resolve("@audren-xyz/sdk/wasm/audren_prover.wasm");
    nodeProverPromise = AudrenWasmProver.fromBytes(new Uint8Array(readFileSync(wasmPath)), true);
    // A start that failed is not kept, so the next request tries again.
    nodeProverPromise.catch(() => (nodeProverPromise = null));
  }
  return nodeProverPromise;
}

/** Price-oracle calls per minute across all quotes (prices are cached for 60 seconds per mint). */
const PRICE_ORACLE_CALLS_PER_MINUTE = 30;
/** How often the ledger is checked for pages to open and a checkpoint to pin. */
const LEDGER_MAINTENANCE_INTERVAL_MS = 15_000;
/** How often expired swaps are looked for and refunded to their owners. */
const SWAP_REFUND_INTERVAL_MS = 2 * 60_000;
/** How often stale operator `ProofBuf` / `ProofState` accounts are swept. */
const PROOF_ACCOUNT_SWEEP_INTERVAL_MS = 10 * 60_000;
/** How often connections that ended early are reported, in one line. */
const DISCONNECT_REPORT_INTERVAL_MS = 60_000;

type NodeGatewayDeps = GatewayRouterDeps & {
  /** Where the client address used for rate limiting comes from (the TCP peer by default). */
  clientAddressSource: ClientAddressSource;
  /** Ledger upkeep to run on a timer (an operator-signed gateway only). */
  maintenance?: GatewayMaintenance;
};

interface GatewayMaintenance {
  /** Opens the ledger pages the next relays need and pins checkpoints. */
  ledger: () => Promise<unknown>;
  /** Returns the funds of swaps that expired unsettled to their owners. */
  expiredSwaps: () => Promise<unknown>;
  /** Closes proof accounts no relay uses any more. */
  proofAccounts: () => Promise<unknown>;
}

function createNodeGatewayDeps(opts: {
  rpcUrl: string;
  cluster?: "mainnet-beta" | "devnet" | "localnet";
  programId?: string;
  epoch?: number;
  poolPda?: string;
  feePayer?: string;
  feeOwner?: string;
  feeAtas?: Record<string, string>;
  maxConcurrentProofs?: number;
  relayerSecretKey?: string;
  pricingMode?: GatewayPricingMode;
  mintPolicy?: GatewayMintPolicy;
  supportedMints?: string[];
  mintRates?: Record<string, CustomMintRate>;
  priceOracle?: "jupiter" | "static";
  solPriceUsd?: number;
  marginBps?: number;
  maxDailySponsoredLamports?: bigint;
  livePriceMints?: string[];
  solPriceBandBps?: number;
  maxRpcCallsPerMinute?: number;
  corsOrigins?: string[];
  autoCreateAtas?: boolean;
  maxTxSize?: number;
  signerScheme?: OperatorSignerScheme;
  clientAddressSource?: ClientAddressSource;
  configBlockers?: string[];
  verifyProof?: (req: GatewayProofVerifyInput) => Promise<boolean> | boolean;
  fetch?: typeof fetch;
}): NodeGatewayDeps {
  const cluster = opts.cluster ?? "mainnet-beta";
  const programId = opts.programId ?? DEFAULT_PROGRAM_ID;
  const epoch = opts.epoch ?? 0;
  const signerScheme: OperatorSignerScheme = opts.signerScheme ?? "ed25519";
  // An ML-DSA-44 signature does not fit a transaction under 8,192 bytes, so that is the least such a
  // gateway signs; the same value is what `/v1/info` advertises and what quotes are sized against.
  const maxTxSize = signerScheme === "ml-dsa-44" ? Math.max(8_192, opts.maxTxSize ?? 8_192) : (opts.maxTxSize ?? 4_096);
  const txVersion: 1 | 2 = signerScheme === "ml-dsa-44" ? 2 : 1;
  const configBlockers = [...(opts.configBlockers ?? [])];
  let operatorSigner: OperatorSigner | undefined;
  if (opts.relayerSecretKey) {
    try {
      operatorSigner = parseOperatorSecretKey(opts.relayerSecretKey, signerScheme);
    } catch {
      // The parser's message is fixed and carries nothing derived from the secret.
      configBlockers.push("RELAYER_SECRET_KEY is malformed (expected a 32- or 64-byte key as base58, hex, or a JSON byte array).");
    }
  }
  const feePayer = operatorSigner?.publicKey ?? opts.feePayer ?? "11111111111111111111111111111111";
  const feeOwner = opts.feeOwner?.trim() || feePayer;
  const addrs = createGmaAddressDeriver(programId, { epoch, poolPdaOverride: opts.poolPda });
  const rpcBudget = new UpstreamBudget({ name: "rpc", callsPerMinute: opts.maxRpcCallsPerMinute ?? 600 });
  const sync = new GmaSyncEngine(
    new SolanaRpcGmaProvider(opts.rpcUrl, opts.fetch, { budget: rpcBudget, expectedOwner: programId }),
    addrs,
    { cluster },
  );
  const pool = new ProofBufSlotAllocator({ programId, feePayer, maxConcurrent: opts.maxConcurrentProofs ?? 4 });

  const inspector = new SolanaRpcMintInspector(opts.rpcUrl, opts.fetch, {
    budget: rpcBudget,
    knownMints: [...Object.keys(opts.mintRates ?? {}), ...Object.keys(opts.feeAtas ?? {}), ...(opts.livePriceMints ?? []), ...(opts.supportedMints ?? [])],
  });
  const oracleMode = opts.priceOracle ?? (cluster === "mainnet-beta" ? "jupiter" : "static");
  const priceOracle =
    oracleMode === "jupiter"
      ? new JupiterPriceOracle({
          fetch: opts.fetch,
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
    feeAtas: opts.feeAtas,
    supportedMints: opts.supportedMints,
    mintPolicy: opts.mintPolicy ?? (opts.supportedMints && opts.supportedMints.length > 0 ? "allowlist" : "any"),
    pricingMode: opts.pricingMode ?? "cost-recovery",
    mintRates: opts.mintRates,
    solPriceUsd: opts.solPriceUsd ?? (cluster !== "mainnet-beta" ? 150 : undefined),
    marginBps: opts.marginBps,
    maxDailySponsoredLamports: opts.maxDailySponsoredLamports,
    livePriceMints: opts.livePriceMints,
    solPriceBandBps: opts.solPriceBandBps,
    corsOrigins: opts.corsOrigins,
    autoCreateAtas: opts.autoCreateAtas ?? true,
    maxTxSize,
    txVersion,
    signerScheme,
    configBlockers,
    inspector,
    priceOracle,
    quoteKey: operatorSigner?.quoteKey,
  });

  const executor = new SolanaRpcRelayExecutor({
    rpcUrl: opts.rpcUrl,
    programId,
    epoch,
    operatorSigner,
    feeOwner,
    fetch: opts.fetch,
    rpcBudget,
    autoCreateAtas: opts.autoCreateAtas ?? true,
    maxTxSize,
    txVersion,
    refreshWitness: (nullifiers) => sync.freshWitnesses(nullifiers),
  });

  return {
    sync,
    pool,
    policy,
    executor,
    clientAddressSource: opts.clientAddressSource ?? { kind: "socket" },
    verifyProof:
      opts.verifyProof ??
      (async (req) => {
        const prover = await getNodeWasmProver();
        return prover.verifySpend(req);
      }),
    maintenance: executor.isOperatorSigned
      ? {
          ledger: () => maintainLedger({ sync, policy, executor }),
          expiredSwaps: () => refundExpiredSwaps({ sync, policy, executor }),
          proofAccounts: () => sweepProofAccounts({ policy, executor }),
        }
      : undefined,
  };
}

/** How much more of a refused oversized body is read and thrown away, and for how long, before the connection is cut. */
const OVERSIZE_DISCARD_BYTES = 8 * 1024 * 1024;
const OVERSIZE_DISCARD_MS = 5_000;
/** Methods the gateway routes; anything else is answered by the adapter without building a request. */
const ADAPTER_METHODS = new Set(["GET", "HEAD", "POST", "OPTIONS"]);

/** Longest error message the adapter writes to its log. */
const MAX_LOGGED_MESSAGE_CHARS = 300;

/** Reads and throws away what a client still sends after its answer, so that it can finish and read it, up to a limit. */
function discardRest(req: http.IncomingMessage): void {
  let discarded = 0;
  const cutOff = setTimeout(() => req.destroy(), OVERSIZE_DISCARD_MS).unref();
  req.on("data", (chunk: Buffer) => {
    discarded += chunk.length;
    if (discarded > OVERSIZE_DISCARD_BYTES) req.destroy();
  });
  req.on("end", () => clearTimeout(cutOff));
  req.on("close", () => clearTimeout(cutOff));
  req.resume();
}

/** The Fetch form of a request, whose body is received when it is first read. `null` when the request makes no valid URL. */
function toWebRequest(
  req: http.IncomingMessage,
  headers: Record<string, string>,
  port: number,
  receive: () => Promise<Uint8Array>,
): Request | null {
  const host = req.headers.host ?? `127.0.0.1:${port}`;
  const url = `http://${host}${req.url ?? "/"}`;
  // A Host is a name and a port: credentials, a path or a query in it are refused.
  if (/[/?#\\@]/.test(host) || !URL.canParse(url)) return null;
  const init: RequestInit & { duplex?: "half" } = { method: req.method, headers };
  if (req.method === "POST") {
    init.duplex = "half";
    init.body = new ReadableStream<Uint8Array>(
      {
        async pull(controller) {
          controller.enqueue(await receive());
          controller.close();
        },
      },
      { highWaterMark: 0 },
    );
  }
  return new Request(url, init);
}

/** Closes connections beyond `MAX_CONNECTIONS_PER_CLIENT` from one address. */
function limitConnectionsPerClient(server: http.Server): void {
  const open = new Map<string, number>();
  server.on("connection", (socket) => {
    const client = rateLimitKeyForAddress(socket.remoteAddress);
    const count = (open.get(client) ?? 0) + 1;
    if (count > MAX_CONNECTIONS_PER_CLIENT) {
      socket.destroy();
      return;
    }
    open.set(client, count);
    socket.once("close", () => {
      const left = (open.get(client) ?? 1) - 1;
      if (left > 0) open.set(client, left);
      else open.delete(client);
    });
  });
}

export function startNodeGatewayServer(
  deps: GatewayRouterDeps,
  port = 8787,
  opts?: {
    host?: string;
    clientAddressSource?: ClientAddressSource;
    maintenance?: GatewayMaintenance;
    ledgerIntervalMs?: number;
    refundIntervalMs?: number;
    sweepIntervalMs?: number;
    disconnectReportIntervalMs?: number;
  },
): Promise<{ server: http.Server; url: string; stop: () => void }> {
  const bindHost = opts?.host ?? "127.0.0.1";
  const handler = createGatewayHandler(deps);
  const clientAddressSource: ClientAddressSource =
    opts?.clientAddressSource ?? (deps as Partial<NodeGatewayDeps>).clientAddressSource ?? { kind: "socket" };
  /** Runs `task` every `intervalMs`, skipping a tick while the previous run is still going. */
  const every = (intervalMs: number, what: string, task: () => Promise<unknown>): NodeJS.Timeout => {
    let running = false;
    const timer = setInterval(async () => {
      if (running) return;
      running = true;
      try {
        await task();
      } catch (err) {
        console.warn(`[audren-gateway] ${what} failed:`, err instanceof Error ? err.message : String(err));
      } finally {
        running = false;
      }
    }, intervalMs);
    timer.unref();
    return timer;
  };
  const timers = opts?.maintenance
    ? [
        every(opts.ledgerIntervalMs ?? LEDGER_MAINTENANCE_INTERVAL_MS, "ledger maintenance", opts.maintenance.ledger),
        every(opts.refundIntervalMs ?? SWAP_REFUND_INTERVAL_MS, "expired swap refund", opts.maintenance.expiredSwaps),
        every(opts.sweepIntervalMs ?? PROOF_ACCOUNT_SWEEP_INTERVAL_MS, "proof account sweep", opts.maintenance.proofAccounts),
      ]
    : [];

  const inFlight = new BytesInFlight();
  const disconnects = new Tally(opts?.disconnectReportIntervalMs ?? DISCONNECT_REPORT_INTERVAL_MS, (count) =>
    console.warn(
      JSON.stringify({ level: "warn", route: "node-adapter", message: `${count} requests ended because the client disconnected or was too slow.` }),
    ),
  );

  const server = http.createServer(
    {
      headersTimeout: HEADERS_TIMEOUT_MS,
      requestTimeout: REQUEST_TIMEOUT_MS,
      keepAliveTimeout: KEEP_ALIVE_TIMEOUT_MS,
      connectionsCheckingInterval: TIMEOUT_CHECK_INTERVAL_MS,
    },
    async (req, res) => {
      const send = (status: number, headers: Record<string, string>, body: string | Buffer): void => {
        // A client that does not read its answer in time is disconnected, which frees the answer.
        const cutOff = setTimeout(() => res.destroy(), answerDeadlineMs(body.length)).unref();
        res.on("close", () => clearTimeout(cutOff));
        res.writeHead(status, headers);
        res.end(body);
        if (!req.complete) discardRest(req);
      };
      const refuse = (status: number, error: string, message: string, extraHeaders: Record<string, string> = {}, details?: { errorId: string }): void =>
        send(
          status,
          { "content-type": "application/json", "x-content-type-options": "nosniff", "cache-control": "no-store", ...extraHeaders },
          JSON.stringify({ error, message, ...(details ? { details } : {}) }),
        );
      /** Logs a failure of the gateway itself and returns the id its answer names it by. */
      const logFailure = (name: string, message: string): { errorId: string } => {
        const errorId = randomBytes(8).toString("hex");
        console.error(JSON.stringify({ level: "error", errorId, route: "node-adapter", name, message: message.slice(0, MAX_LOGGED_MESSAGE_CHARS) }));
        return { errorId };
      };
      // A client that goes away is not a failure of the gateway, and anybody can do it thousands of times.
      req.on("error", () => {});
      res.on("error", () => {});
      res.on("close", () => {
        if (!res.writableFinished) disconnects.add();
      });
      try {
        if (!ADAPTER_METHODS.has(req.method ?? "")) {
          refuse(405, "METHOD_NOT_ALLOWED", "This gateway answers GET, HEAD, POST and OPTIONS.", { allow: "GET, HEAD, POST, OPTIONS" });
          return;
        }
        const headers: Record<string, string> = {};
        for (const [k, v] of Object.entries(req.headers)) {
          if (typeof v === "string") headers[k] = v;
          else if (Array.isArray(v)) headers[k] = v.join(", ");
        }
        // The rate-limit identity is resolved here, from the socket or from the one proxy header this
        // deployment was configured to trust, and handed to the router out of band.
        const clientAddress = resolveClientAddress(
          { get: (name) => headers[name] ?? null },
          req.socket.remoteAddress,
          clientAddressSource,
        );
        const memory = inFlight.open(rateLimitKeyForAddress(clientAddress));
        res.on("close", () => memory.release());

        // The router reads the body after it has checked the client's rate limit: until then nothing of it is kept.
        let unread: "PAYLOAD_TOO_LARGE" | "GATEWAY_BUSY" | undefined;
        const receive = (): Promise<Uint8Array> =>
          new Promise((resolve, reject) => {
            const body = new ByteCollector(MAX_BODY_BYTES);
            const giveUp = (why: typeof unread): void => {
              unread = why;
              req.removeAllListeners("data");
              reject(new Error(why));
            };
            if (Number(req.headers["content-length"]) > MAX_BODY_BYTES) return giveUp("PAYLOAD_TOO_LARGE");
            // Its "close" has been and gone, so nothing below would ever end the wait.
            if (req.destroyed) return reject(new Error("The client disconnected"));
            req.on("close", () => reject(new Error("The client disconnected")));
            req.on("end", () => resolve(body.bytes()));
            req.on("data", (chunk: Buffer) => {
              if (!body.push(chunk)) giveUp("PAYLOAD_TOO_LARGE");
              else if (!memory.resize(body.heldBytes)) giveUp("GATEWAY_BUSY");
            });
          });
        const webReq = toWebRequest(req, headers, port, receive);
        if (!webReq) {
          refuse(400, "INVALID_REQUEST", "Malformed Host header or request target.");
          return;
        }
        const webRes = await handler(webReq, { clientAddress });
        const answer = Buffer.from(await webRes.arrayBuffer());
        if (res.destroyed) return;
        if (unread === "PAYLOAD_TOO_LARGE") {
          send(413, buildCorsHeaders(webReq, deps.policy.config.corsOrigins), JSON.stringify({ error: unread, message: "Request body exceeds 512 KiB limit." }));
        } else if (unread === "GATEWAY_BUSY" || !memory.resize(answer.length)) {
          const message = "This gateway is sending or receiving as much as it can hold right now. Retry in a few seconds.";
          refuse(503, "GATEWAY_BUSY", message, { ...buildCorsHeaders(webReq, deps.policy.config.corsOrigins), "retry-after": "5" }, logFailure("GATEWAY_BUSY", message));
        } else {
          send(webRes.status, Object.fromEntries(webRes.headers.entries()), answer);
        }
      } catch (err) {
        // A failure outside the router (building the Fetch request, writing the response) answers with
        // the router's own error contract: a generic body whose `details.errorId` names the log line
        // that carries the cause.
        const failure = logFailure(err instanceof Error ? err.name : typeof err, err instanceof Error ? err.message : String(err));
        if (res.headersSent) res.destroy();
        else refuse(500, "INTERNAL_ERROR", `Internal gateway error (ref ${failure.errorId}).`, {}, failure);
      }
    },
  );
  server.maxConnections = MAX_CONNECTIONS;
  if (clientAddressSource.kind === "socket") limitConnectionsPerClient(server);

  return new Promise((resolve) => {
    server.listen(port, bindHost, () => {
      const addr = server.address();
      const actualPort = typeof addr === "object" && addr ? addr.port : port;
      const displayHost = bindHost === "0.0.0.0" ? "127.0.0.1" : bindHost;
      resolve({
        server,
        url: `http://${displayHost}:${actualPort}`,
        stop: () => {
          for (const timer of timers) clearInterval(timer);
          disconnects.flush();
          server.close();
        },
      });
    });
  });
}

function parseNodeJsonRecord<T>(raw: string | undefined, name: string, blockers: string[]): Record<string, T> {
  if (!raw?.trim()) return {};
  try {
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) return parsed as Record<string, T>;
    blockers.push(`${name} must be a JSON object.`);
  } catch {
    blockers.push(`${name} contains invalid JSON.`);
  }
  return {};
}

export function createNodeGatewayDepsFromEnv(env: NodeJS.ProcessEnv, fetchImpl?: typeof fetch): NodeGatewayDeps {
  const configBlockers: string[] = [];
  const rawCluster = env.CLUSTER?.trim();
  let cluster: "mainnet-beta" | "devnet" | "localnet" = "mainnet-beta";
  if (rawCluster) {
    if (rawCluster === "mainnet-beta" || rawCluster === "devnet" || rawCluster === "localnet") cluster = rawCluster;
    else configBlockers.push(`Invalid CLUSTER. Expected "mainnet-beta", "devnet", or "localnet".`);
  }
  const programId = env.PROGRAM_ID?.trim() || DEFAULT_PROGRAM_ID;
  const epoch = envNumber(env.EPOCH, "EPOCH", { fallback: 0, min: 0, max: 1_000_000, integer: true }, configBlockers);
  const usdcMint = defaultUsdcMintForCluster(cluster);
  const feeAtas = parseNodeJsonRecord<string>(env.FEE_ATAS_JSON, "FEE_ATAS_JSON", configBlockers);
  if (env.FEE_ATA_WSOL?.trim()) feeAtas[WSOL_MINT] = env.FEE_ATA_WSOL.trim();
  if (env.FEE_ATA_USDC?.trim()) feeAtas[usdcMint] = env.FEE_ATA_USDC.trim();
  const supportedMints = (env.SUPPORTED_MINTS ?? "").split(",").map((s) => s.trim()).filter((s) => s.length > 0 && s !== "*");
  const mintPolicy = envMintPolicy(env.MINT_POLICY, supportedMints.length, configBlockers);
  const maxDailySol = envNumber(env.MAX_DAILY_SPONSORED_SOL, "MAX_DAILY_SPONSORED_SOL", { fallback: 0.25, min: 0, max: 1000 }, configBlockers);
  const maxDailySponsoredLamports = BigInt(Math.max(0, Math.round(maxDailySol * 1e9)));
  const solPriceUsd = envPositiveNumber(env.SOL_PRICE_USD, "SOL_PRICE_USD", configBlockers);
  const marginBps = envNumber(env.MARGIN_BPS, "MARGIN_BPS", { fallback: 500, min: 0, max: 5000, integer: true }, configBlockers);
  const maxConcurrentProofs = envNumber(env.MAX_CONCURRENT_PROOFS, "MAX_CONCURRENT_PROOFS", { fallback: 4, min: 1, max: 32, integer: true }, configBlockers);
  const rawScheme = env.RELAYER_SIGNER_SCHEME?.trim().toLowerCase();
  let signerScheme: OperatorSignerScheme = "ed25519";
  if (rawScheme) {
    if (rawScheme === "ed25519" || rawScheme === "ml-dsa-44") signerScheme = rawScheme;
    else configBlockers.push(`Invalid RELAYER_SIGNER_SCHEME. Expected "ed25519" or "ml-dsa-44".`);
  }
  const maxTxSize = envNumber(env.MAX_TX_SIZE, "MAX_TX_SIZE", { fallback: 4_096, min: 4_096, max: 32_768, integer: true }, configBlockers);
  if (signerScheme === "ml-dsa-44" && maxTxSize < 8_192) {
    configBlockers.push("RELAYER_SIGNER_SCHEME=ml-dsa-44 requires MAX_TX_SIZE >= 8192.");
  }

  const rawSource = env.CLIENT_IP_SOURCE?.trim().toLowerCase() || "socket";
  let clientAddressSource: ClientAddressSource = { kind: "socket" };
  if (rawSource === "x-forwarded-for") {
    clientAddressSource = {
      kind: "x-forwarded-for",
      trustedHops: envNumber(env.TRUSTED_PROXY_HOPS, "TRUSTED_PROXY_HOPS", { fallback: 1, min: 1, max: 16, integer: true }, configBlockers),
    };
  } else if (rawSource === "cf-connecting-ip") {
    clientAddressSource = { kind: "cf-connecting-ip" };
  } else if (rawSource !== "socket") {
    configBlockers.push(`Invalid CLIENT_IP_SOURCE. Expected "socket", "x-forwarded-for", or "cf-connecting-ip".`);
  }
  const livePriceMints = (env.LIVE_PRICE_MINTS ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  const solPriceBandBps = envNumber(env.SOL_PRICE_BAND_BPS, "SOL_PRICE_BAND_BPS", { fallback: 2_500, min: 0, max: 10_000, integer: true }, configBlockers);
  const maxRpcCallsPerMinute = envNumber(env.MAX_RPC_CALLS_PER_MINUTE, "MAX_RPC_CALLS_PER_MINUTE", { fallback: 600, min: 10, max: 1_000_000, integer: true }, configBlockers);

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
    epoch,
    poolPda: env.POOL_PDA?.trim() || undefined,
    feePayer: env.FEE_PAYER?.trim() || undefined,
    feeOwner: env.FEE_OWNER?.trim() || undefined,
    feeAtas,
    maxConcurrentProofs,
    relayerSecretKey: env.RELAYER_SECRET_KEY?.trim() || undefined,
    pricingMode: envChoice<"cost-recovery" | "subsidized">(
      env.PRICING_MODE,
      "PRICING_MODE",
      ["cost-recovery", "subsidized"] as const,
      { fallback: "cost-recovery", whenInvalid: "cost-recovery" },
      configBlockers,
    ),
    mintPolicy,
    supportedMints: supportedMints.length > 0 ? supportedMints : undefined,
    mintRates: parseNodeJsonRecord<CustomMintRate>(env.MINT_RATES_JSON, "MINT_RATES_JSON", configBlockers),
    priceOracle: envChoice<"jupiter" | "static">(
      env.PRICE_ORACLE,
      "PRICE_ORACLE",
      ["jupiter", "static"] as const,
      { fallback: cluster === "mainnet-beta" ? "jupiter" : "static", whenInvalid: cluster === "mainnet-beta" ? "jupiter" : "static" },
      configBlockers,
    ),
    solPriceUsd,
    marginBps,
    maxDailySponsoredLamports,
    livePriceMints,
    solPriceBandBps,
    maxRpcCallsPerMinute,
    autoCreateAtas: envFlag(env.AUTO_CREATE_ATAS, "AUTO_CREATE_ATAS", { fallback: true, whenInvalid: false }, configBlockers),
    maxTxSize,
    signerScheme,
    clientAddressSource,
    corsOrigins: env.CORS_ORIGINS !== undefined ? env.CORS_ORIGINS.split(",").map((s) => s.trim()).filter(Boolean) : undefined,
    configBlockers,
    fetch: fetchImpl,
  });
}

/** Whether Node was started with this module: `argv[1]` is a path as typed, or not a module at all. */
function isMainModule(): boolean {
  try {
    return import.meta.url === pathToFileURL(nodeRequire.resolve(process.argv[1])).href;
  } catch {
    return false;
  }
}

if (isMainModule()) {
  const deps = createNodeGatewayDepsFromEnv(process.env);
  const port = Number(process.env.PORT?.trim() || "8787");
  const host = process.env.HOST?.trim() || "0.0.0.0";
  startNodeGatewayServer(deps, port, {
    host,
    clientAddressSource: deps.clientAddressSource,
    maintenance: deps.maintenance,
  }).then(({ url }) =>
    console.log(
      `Audren Gateway (zero-indexer gMA, ${deps.executor.isOperatorSigned ? "operator-signed" : "passthrough"}, ${deps.policy.config.pricingMode}, mints=${deps.policy.config.mintPolicy}) listening on ${host}:${port} (${url})`,
    ),
  );
}
