/**
 * Runtime-Agnostic Fetch-API `audren-gateway/v1` HTTP Router (Cloudflare Workers + Node 22+).
 *
 * Features:
 * - Zero-indexer pure `gMA` sync (`MaspPool` + `LeafPage` + `NullifierPage` + `CompactMemoPage` + `CiphertextPage` + `ImtShard`)
 * - Zero permanent buffer capital lockup (`0x09 WriteProofChunk` auto-creates & auto-closes `ProofBuf` PDAs!)
 * - Real `CORS_ORIGINS` enforcement, rich `GET /v1/health` readiness checklist, dynamic SPL/Token-2022 quotes
 * - Pre-upload fee & fee-account policy enforcement BEFORE chunk 0
 * - Variable-length 256-shard Depth-30 IMT witness endpoint (`POST /v1/witness`, supports 1-in & 2-in)
 * - Idempotent `operationId` tracking (`GET /v1/operations/:operationId`)
 */

import {
  bytesToHex,
  hexToBytes,
  IX_TAG,
  SUITE_1IN_UNION,
  SUITE_2IN_UNION,
  type AssetIdKb,
  type DigestKb,
} from "@audren-xyz/sdk";
import type { GmaSyncEngine } from "./gma-sync.js";
import { deriveAssociatedTokenAddress, SPL_TOKEN_PROGRAM_ID, SYSTEM_PROGRAM_ID } from "./pda.js";
import {
  GatewayHttpError,
  type GatewayOperation,
  type GatewayPolicyEngine,
  type ProofBufSlotAllocator,
} from "./pool-and-policy.js";
import { ConfirmationTimeoutError, parseSettlementPlan } from "./rpc-executor.js";

export interface RelayAccountMeta {
  pubkey: string;
  isSigner: boolean;
  isWritable: boolean;
}

export interface EnsureAtaSpec {
  owner: string;
  mint: string;
  tokenProgram?: string;
}

export interface RelayVaultParams {
  kind: "spend" | "resumable_spend" | "transact" | "escrow" | "heavy_open" | "heavy_settle" | "exit";
  suiteId: number;
  bufNonce: bigint;
  bufferAddress: string;
  bufferBump: number;
  sessionId: number;
  proofBytes: Uint8Array;
  settlementIxBytes: Uint8Array;
  settlementAccounts?: RelayAccountMeta[];
  startIxBytes?: Uint8Array;
  startAccounts?: RelayAccountMeta[];
  startProofBufAccountIndex?: number;
  startProofStateAccountIndex?: number;
  proofStateAccountIndex?: number;
  setupInstructions?: Array<{ programId: string; keys: RelayAccountMeta[]; data: Uint8Array }>;
  computeUnitLimit?: number;
  ensureAtas?: EnsureAtaSpec[];
  quoteId?: string;
}

export interface RelayResult {
  status: "confirmed" | "submitted";
  signatures: string[];
  finalSignature: string;
  slot?: number;
  uploadTxCount?: number;
}

export interface RelayExecutor {
  readonly isOperatorSigned?: boolean;
  getOperatorBalanceLamports?(): Promise<bigint | undefined>;
  getSlot?(): Promise<bigint>;
  getAccountInfo?(address: string): Promise<{ owner: string; lamports: bigint; data: Uint8Array } | null>;
  findMissingAccounts?(addresses: string[]): Promise<string[]>;
  checkSignatureStatus?(
    signature: string,
  ): Promise<{ status: "confirmed" | "failed" | "submitted"; slot?: number; error?: string }>;
  relayVault(params: RelayVaultParams): Promise<RelayResult>;
  relayCard(params: {
    serializedTxBytes: Uint8Array;
    accounts?: RelayAccountMeta[];
    computeUnitLimit?: number;
    ensureAtas?: EnsureAtaSpec[];
  }): Promise<RelayResult>;
}

export interface GatewayOperationRecord {
  operationId: string;
  kind: "spend" | "resumable_spend" | "transact" | "escrow" | "heavy_open" | "heavy_settle" | "exit" | "card";
  status: "in_progress" | "submitted" | "confirmed" | "failed";
  signatures: string[];
  finalSignature?: string;
  slot?: number;
  uploadTxCount?: number;
  error?: string;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface GatewayOperationStore {
  get(operationId: string): Promise<GatewayOperationRecord | null> | GatewayOperationRecord | null;
  set(record: GatewayOperationRecord): Promise<void> | void;
}

export class InMemoryOperationStore implements GatewayOperationStore {
  private readonly records = new Map<string, GatewayOperationRecord>();
  private readonly maxEntries: number;
  private readonly ttlMs: number;

  constructor(opts?: { maxEntries?: number; ttlMs?: number }) {
    this.maxEntries = opts?.maxEntries ?? 512;
    this.ttlMs = opts?.ttlMs ?? 3_600_000;
  }

  private prune(nowMs: number): void {
    for (const [k, v] of this.records) {
      if (nowMs - v.updatedAtMs > this.ttlMs) this.records.delete(k);
    }
    while (this.records.size > this.maxEntries) {
      const oldest = this.records.keys().next().value;
      if (oldest === undefined) break;
      this.records.delete(oldest);
    }
  }

  get(operationId: string): GatewayOperationRecord | null {
    const rec = this.records.get(operationId);
    if (!rec) return null;
    if (Date.now() - rec.updatedAtMs > this.ttlMs) {
      this.records.delete(operationId);
      return null;
    }
    return rec;
  }

  set(record: GatewayOperationRecord): void {
    const now = Date.now();
    this.records.set(record.operationId, record);
    this.prune(now);
  }
}

export interface GatewayProofVerifyInput {
  suiteId: 1 | 3;
  forestRoots: readonly DigestKb[];
  forestBasePos: Uint32Array;
  domainCtx: Uint8Array;
  nf1: Uint8Array;
  nf2?: Uint8Array;
  cmChg?: Uint8Array;
  hasChg: boolean;
  cmBob?: Uint8Array;
  hasBob: boolean;
  pubTotal: bigint;
  pubAsset: AssetIdKb;
  proofBytes: Uint8Array;
}

export interface GatewayRouterDeps {
  sync: GmaSyncEngine;
  pool: ProofBufSlotAllocator;
  policy: GatewayPolicyEngine;
  executor: RelayExecutor;
  operations?: GatewayOperationStore;
  trustProxy?: boolean;
  /** Optional local SmallWood+GKR verifier (wired by default in Node & Cloudflare Workers) that rejects invalid proofs BEFORE chunk 0! */
  verifyProof?: (req: GatewayProofVerifyInput) => Promise<boolean> | boolean;
}

export function buildCorsHeaders(req: Request, allowedOrigins: string[]): Record<string, string> {
  const base: Record<string, string> = {
    "access-control-allow-methods": "GET,POST,OPTIONS",
    "access-control-allow-headers": "content-type,x-api-key",
    "content-type": "application/json",
  };
  if (allowedOrigins.includes("*")) {
    base["access-control-allow-origin"] = "*";
    return base;
  }
  const origin = req.headers.get("origin");
  if (origin && allowedOrigins.includes(origin)) {
    base["access-control-allow-origin"] = origin;
    base["vary"] = "Origin";
  } else if (allowedOrigins.length > 0) {
    base["access-control-allow-origin"] = allowedOrigins[0];
    base["vary"] = "Origin";
  }
  return base;
}

function fromB64(s: string): Uint8Array {
  if (typeof s !== "string") {
    throw new GatewayHttpError(400, "INVALID_BASE64", "Expected base64 string payload.");
  }
  try {
    return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
  } catch {
    throw new GatewayHttpError(400, "INVALID_BASE64", "Malformed base64 payload.");
  }
}

async function parseJsonBody<T extends Record<string, unknown>>(req: Request): Promise<T> {
  let raw: unknown;
  try {
    raw = await req.json();
  } catch {
    throw new GatewayHttpError(400, "INVALID_JSON", "Request body must be valid JSON.");
  }
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    throw new GatewayHttpError(400, "INVALID_JSON", "Request body must be a JSON object.");
  }
  return raw as T;
}

function toB64(b: Uint8Array): string {
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s);
}

const VALID_CARD_OPCODES = new Set<number>([IX_TAG.CardPay, IX_TAG.CardReclaim, IX_TAG.CardSwap]);

export function createGatewayHandler(deps: GatewayRouterDeps): (req: Request) => Promise<Response> {
  const opStore: GatewayOperationStore = deps.operations ?? new InMemoryOperationStore();
  const inFlightOps = new Set<string>();
  const validOpId = (id: unknown): string | undefined => {
    if (typeof id !== "string" || id.length === 0) return undefined;
    const trimmed = id.trim();
    if (!/^[A-Za-z0-9_.:-]{4,96}$/.test(trimmed)) {
      throw new GatewayHttpError(
        400,
        "INVALID_OPERATION_ID",
        "operationId must be 4..96 URL-safe ASCII characters ([A-Za-z0-9_.:-])",
      );
    }
    return trimmed;
  };

  return async (req: Request): Promise<Response> => {
    const cors = buildCorsHeaders(req, deps.policy.config.corsOrigins);
    const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: cors });

    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });

    const reqOrigin = req.headers.get("origin");
    if (
      reqOrigin &&
      !deps.policy.config.corsOrigins.includes("*") &&
      !deps.policy.config.corsOrigins.includes(reqOrigin)
    ) {
      return json(
        {
          error: "ORIGIN_NOT_ALLOWED",
          message: `Origin ${reqOrigin} is not in this gateway's CORS_ORIGINS allowlist.`,
        },
        403,
      );
    }

    const forwarded = deps.trustProxy
      ? req.headers.get("x-forwarded-for")?.split(",")[0]?.trim()
      : undefined;
    const clientKey =
      req.headers.get("cf-connecting-ip") ??
      forwarded ??
      req.headers.get("x-audren-remote-addr") ??
      "local";
    if (!deps.policy.checkRateLimit(clientKey)) {
      return json({ error: "RATE_LIMITED", message: "Too many requests; retry shortly." }, 429);
    }

    const url = new URL(req.url);
    const path = url.pathname;

    try {
      if (req.method === "GET" && path === "/v1/info") {
        if (!deps.sync.getLedger()) {
          await deps.sync.sync().catch(() => {});
        }
        const snap = deps.sync.snapshot();
        return json({
          protocol: "audren-gateway/v1",
          protocolVersion: 1,
          cluster: deps.policy.config.cluster,
          epoch: deps.policy.config.epoch,
          programId: deps.policy.config.programId,
          poolPda: deps.policy.config.poolPda,
          maspPoolPda: deps.policy.config.poolPda,
          poolConfigPda: deps.policy.config.poolConfigPda ?? deps.sync.addrs.poolConfigPda,
          ...(deps.sync.addrs.checkpointRingPda ? { checkpointRingPda: deps.sync.addrs.checkpointRingPda } : {}),
          feePayer: deps.policy.config.feePayer,
          feeOwner: deps.policy.config.feeOwner,
          feeAtas: deps.policy.config.feeAtas,
          supportedMints: deps.policy.config.supportedMints,
          mintPolicy: deps.policy.config.mintPolicy,
          pricingMode: deps.policy.config.pricingMode,
          autoCreateAtas: deps.policy.config.autoCreateAtas,
          maxTxSize: deps.policy.config.maxTxSize,
          txVersion: deps.policy.config.txVersion,
          signerScheme: deps.policy.config.signerScheme,
          maxConcurrentProofs: deps.pool.totalCount(),
          availableProofSlots: deps.pool.availableCount(),
          nextSeq: snap.nextSeq,
          nfCount: snap.nfCount,
          leafPageSeq: snap.leafPageSeq,
          nfPageSeq: snap.nfPageSeq,
          memoPageSeq: snap.memoPageSeq,
          ctPageSeq: snap.ctPageSeq,
          activeLeafPage: snap.leafPageSeq,
          activeMemoPage: snap.memoPageSeq,
          activeCtPage: snap.ctPageSeq,
          checkpointSeqs: snap.checkpointSeqs,
          paused: snap.paused,
          zeroIndexerGma: true,
          proofExpirySupported: true,
          relayMode: deps.executor.isOperatorSigned ? "operator-signed" : "passthrough",
        });
      }

      if (req.method === "GET" && path === "/v1/health") {
        const blockers: string[] = [...deps.policy.config.configBlockers];
        let snap: ReturnType<GmaSyncEngine["snapshot"]>;
        let syncFailed = false;
        try {
          snap = await deps.sync.syncWithTtl(2_000);
        } catch (err) {
          syncFailed = true;
          snap = deps.sync.snapshot();
          blockers.push(
            `Unable to sync pool state from Solana RPC: ${err instanceof Error ? err.message : String(err)}`,
          );
        }
        let opBalance: bigint | undefined;
        if (deps.executor.getOperatorBalanceLamports) {
          try {
            opBalance = await deps.executor.getOperatorBalanceLamports();
          } catch (err) {
            blockers.push(
              `Unable to verify operator SOL balance from RPC: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        }
        if (!deps.executor.isOperatorSigned) {
          blockers.push("RELAYER_SECRET_KEY is not configured (gateway is running in passthrough/read-only mode).");
        }
        // Transient ProofBuf rent (~0.043 SOL, auto-refunded) + lazy ImtShard (~0.009) + lazy NullifierPage (~0.022) + gas = 0.10 SOL minimum working balance!
        const minWorkingLamports = 100_000_000n;
        if (opBalance !== undefined && opBalance < minWorkingLamports) {
          const haveSol = (Number(opBalance) / 1e9).toFixed(4);
          blockers.push(
            `Operator fee-payer ${deps.policy.config.feePayer} has ${haveSol} SOL, below the 0.100 SOL working balance needed for transient ProofBuf rent (auto-refunded on settle), lazy IMT/nullifier page init, and gas.`,
          );
        }
        return json(
          {
            ok: !syncFailed,
            ready: blockers.length === 0,
            blockers,
            relayMode: deps.executor.isOperatorSigned ? "operator-signed" : "passthrough",
            pricingMode: deps.policy.config.pricingMode,
            mintPolicy: deps.policy.config.mintPolicy,
            maxConcurrentProofs: deps.pool.totalCount(),
            availableProofSlots: deps.pool.availableCount(),
            ...(opBalance !== undefined ? { operatorBalanceLamports: opBalance.toString() } : {}),
            epoch: snap.epoch,
            forestRootHex: snap.forestRootHex,
            cmRootHex: snap.cmRootHex,
            nfRootHex: snap.nfRootHex,
            nextSeq: snap.nextSeq,
            nfCount: snap.nfCount,
            leafPageSeq: snap.leafPageSeq,
            nfPageSeq: snap.nfPageSeq,
            memoPageSeq: snap.memoPageSeq,
            ctPageSeq: snap.ctPageSeq,
            activeLeafPage: snap.leafPageSeq,
            activeMemoPage: snap.memoPageSeq,
            activeCtPage: snap.ctPageSeq,
            leafPageFillPct: snap.leafPageFillPct,
            memoPageFillPct: snap.memoPageFillPct,
            ctPageFillPct: snap.ctPageFillPct,
            checkpointSeqs: snap.checkpointSeqs,
            paused: snap.paused,
            preopenActionsPending: snap.preopenActions.length,
          },
          syncFailed ? 503 : 200,
        );
      }

      if (req.method === "GET" && path === "/v1/ledger/pages") {
        const parseNonNegInt = (raw: string | null, fallback: number): number | null => {
          if (raw === null || raw === "") return fallback;
          if (!/^\d+$/.test(raw)) return null;
          const n = Number(raw);
          return Number.isSafeInteger(n) && n >= 0 ? n : null;
        };
        const fromLeafPage = parseNonNegInt(url.searchParams.get("fromLeafPage"), 0);
        const fromNfPage = parseNonNegInt(url.searchParams.get("fromNfPage"), 0);
        const fromMemoPage = parseNonNegInt(url.searchParams.get("fromMemoPage"), 0);
        const fromCtPage = parseNonNegInt(url.searchParams.get("fromCtPage"), 0);
        const limitRaw = parseNonNegInt(url.searchParams.get("limit"), 50);
        const snapParam = url.searchParams.get("snapshotNextSeq");
        const requestedSnapSeq =
          snapParam === null || snapParam === "" ? undefined : parseNonNegInt(snapParam, -1);
        if (
          fromLeafPage === null ||
          fromNfPage === null ||
          fromMemoPage === null ||
          fromCtPage === null ||
          limitRaw === null ||
          limitRaw < 1 ||
          limitRaw > 100 ||
          requestedSnapSeq === null
        ) {
          return json(
            {
              error: "INVALID_REQUEST",
              message:
                "fromLeafPage, fromNfPage, fromMemoPage, fromCtPage, and optional snapshotNextSeq must be >= 0; limit must be 1..100.",
            },
            400,
          );
        }
        const limit = limitRaw;
        let snap: ReturnType<GmaSyncEngine["snapshot"]>;
        try {
          const syncFn = deps.sync as GmaSyncEngine & {
            syncWithTtl?: (maxAgeMs?: number) => Promise<ReturnType<GmaSyncEngine["snapshot"]>>;
          };
          snap = await (typeof syncFn.syncWithTtl === "function" ? syncFn.syncWithTtl(2_000) : deps.sync.sync());
        } catch (err) {
          return json(
            {
              error: "RPC_UNAVAILABLE",
              message: `Unable to sync ledger pages from Solana RPC: ${err instanceof Error ? err.message : String(err)}`,
            },
            503,
          );
        }
        if (requestedSnapSeq !== undefined && snap.nextSeq !== requestedSnapSeq) {
          return json(
            {
              error: "SNAPSHOT_CHANGED",
              message: `Ledger snapshot advanced from nextSeq=${requestedSnapSeq} to nextSeq=${snap.nextSeq}; restart pagination from page 0.`,
              snapshotNextSeq: snap.nextSeq,
            },
            409,
          );
        }
        const raw = deps.sync.getRawPages();
        if (!raw) {
          return json({ error: "RPC_UNAVAILABLE", message: "Ledger pages cache unavailable." }, 503);
        }
        const sliceLeafEnd = Math.min(raw.leafPages.length, fromLeafPage + limit);
        const sliceNfEnd = Math.min(raw.nfPages.length, fromNfPage + limit);
        const sliceMemoEnd = Math.min(raw.memoPages.length, fromMemoPage + limit);
        const sliceCtEnd = Math.min(raw.ctPages.length, fromCtPage + limit);

        const leafPages = [];
        for (let i = fromLeafPage; i < sliceLeafEnd; i++) {
          leafPages.push({ pageId: i, dataBase64: toB64(raw.leafPages[i]) });
        }
        const nfPages = [];
        for (let i = fromNfPage; i < sliceNfEnd; i++) {
          nfPages.push({ pageId: i, dataBase64: toB64(raw.nfPages[i]) });
        }
        const memoPages = [];
        for (let i = fromMemoPage; i < sliceMemoEnd; i++) {
          const d = raw.memoPages[i];
          memoPages.push({ pageId: i, dataBase64: d ? toB64(d) : null });
        }
        const ctPages = [];
        for (let i = fromCtPage; i < sliceCtEnd; i++) {
          const d = raw.ctPages[i];
          ctPages.push({ pageId: i, dataBase64: d ? toB64(d) : null });
        }

        const nextCursor = {
          fromLeafPage: sliceLeafEnd,
          fromNfPage: sliceNfEnd,
          fromMemoPage: sliceMemoEnd,
          fromCtPage: sliceCtEnd,
        };
        const hasMore =
          nextCursor.fromLeafPage < raw.leafPages.length ||
          nextCursor.fromNfPage < raw.nfPages.length ||
          nextCursor.fromMemoPage < raw.memoPages.length ||
          nextCursor.fromCtPage < raw.ctPages.length;

        return new Response(
          JSON.stringify({
            protocol: "audren-gateway/v1",
            epoch: raw.epoch,
            programId: deps.policy.config.programId,
            cluster: deps.policy.config.cluster,
            snapshotNextSeq: snap.nextSeq,
            nextSeq: snap.nextSeq,
            nfCount: snap.nfCount,
            leafPageCount: raw.leafPages.length,
            nfPageCount: raw.nfPages.length,
            memoPageCount: raw.memoPages.length,
            ctPageCount: raw.ctPages.length,
            poolBase64: toB64(raw.poolData),
            configBase64: toB64(raw.cfgData),
            checkpointRingBase64: raw.ckptData ? toB64(raw.ckptData) : null,
            leafPages,
            nfPages,
            memoPages,
            ctPages,
            hasMore,
            nextCursor,
          }),
          {
            status: 200,
            headers: {
              ...cors,
              "content-type": "application/json",
              "cache-control": "public, max-age=2",
            },
          },
        );
      }

      if (req.method === "POST" && path === "/v1/quote") {
        const body = await parseJsonBody<{
          operation?: GatewayOperation;
          mint?: string;
          isNativeSol?: boolean;
          isResumable?: boolean;
          suiteId?: number;
          kemCount?: number;
          hasXwing?: boolean;
          nOut?: 0 | 1 | 2 | 3;
          createRecipientAta?: boolean;
          createEscrowAta?: boolean;
          extraAtaCount?: number;
        }>(req);
        if (!body.operation || !body.mint) {
          return json({ error: "INVALID_REQUEST", message: "operation and mint are required" }, 400);
        }
        const quote = await deps.policy.quoteAsync({
          operation: body.operation,
          mint: body.mint,
          isNativeSol: body.isNativeSol,
          isResumable: body.isResumable,
          suiteId: body.suiteId,
          kemCount: body.kemCount,
          hasXwing: body.hasXwing,
          nOut: body.nOut,
          createRecipientAta: body.createRecipientAta,
          createEscrowAta: body.createEscrowAta,
          extraAtaCount: body.extraAtaCount,
        });
        return json(quote);
      }

      if (req.method === "POST" && path === "/v1/witness") {
        const body = await parseJsonBody<{ nf0Hex?: string; nf1Hex?: string; nf2Hex?: string }>(req);
        const firstHex = body.nf0Hex ?? body.nf1Hex;
        const secondHex = body.nf0Hex !== undefined ? body.nf1Hex : body.nf2Hex;
        if (!firstHex || !/^[0-9a-fA-F]{64}$/.test(firstHex)) {
          return json({ error: "INVALID_REQUEST", message: "nf0Hex (64 hex chars) required" }, 400);
        }
        if (secondHex !== undefined && !/^[0-9a-fA-F]{64}$/.test(secondHex)) {
          return json({ error: "INVALID_REQUEST", message: "nf1Hex must be 64 hex chars when provided" }, 400);
        }
        const snap = await deps.sync.syncWithTtl(2_000);
        const imt = deps.sync.getImt();
        const nf0 = hexToBytes(firstHex);
        const s0 = nf0[0];
        if (secondHex) {
          const nf1 = hexToBytes(secondHex);
          const s1 = nf1[0];
          let w0: Uint8Array;
          let w1: Uint8Array;
          try {
            [w0, w1] = deps.sync.prepareWitnessPair(nf0, nf1);
          } catch (err) {
            const msg = err instanceof Error ? err.message : String(err);
            if (/already present|already spent|duplicate/i.test(msg)) {
              throw new GatewayHttpError(400, "NULLIFIER_ALREADY_SPENT", msg);
            }
            throw err;
          }
          return json({
            epoch: snap.epoch,
            forestRootHex: snap.forestRootHex,
            cmRootHex: snap.cmRootHex,
            nfRootHex: snap.nfRootHex,
            nextSeq: snap.nextSeq,
            nfCount: snap.nfCount,
            leafPageSeq: snap.leafPageSeq,
            nfPageSeq: snap.nfPageSeq,
            memoPageSeq: snap.memoPageSeq,
            ctPageSeq: snap.ctPageSeq,
            activeLeafPage: snap.leafPageSeq,
            activeMemoPage: snap.memoPageSeq,
            activeCtPage: snap.ctPageSeq,
            checkpointSeqs: snap.checkpointSeqs,
            paused: snap.paused,
            shard0: s0,
            shard0RootHex: bytesToHex(imt.shards[s0].root()),
            shard1: s1,
            shard1RootHex: bytesToHex(imt.shards[s1].root()),
            witness0Base64: toB64(w0),
            witness1Base64: toB64(w1),
          });
        }
        let w0: Uint8Array;
        try {
          w0 = imt.buildWitness(nf0);
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          if (/already present|already spent/i.test(msg)) {
            throw new GatewayHttpError(400, "NULLIFIER_ALREADY_SPENT", msg);
          }
          throw err;
        }
        return json({
          epoch: snap.epoch,
          forestRootHex: snap.forestRootHex,
          cmRootHex: snap.cmRootHex,
          nfRootHex: snap.nfRootHex,
          nextSeq: snap.nextSeq,
          nfCount: snap.nfCount,
          leafPageSeq: snap.leafPageSeq,
          nfPageSeq: snap.nfPageSeq,
          memoPageSeq: snap.memoPageSeq,
          ctPageSeq: snap.ctPageSeq,
          activeLeafPage: snap.leafPageSeq,
          activeMemoPage: snap.memoPageSeq,
          activeCtPage: snap.ctPageSeq,
          checkpointSeqs: snap.checkpointSeqs,
          paused: snap.paused,
          shard0: s0,
          shard0RootHex: bytesToHex(imt.shards[s0].root()),
          witness0Base64: toB64(w0),
        });
      }

      if (req.method === "GET" && path.startsWith("/v1/operations/")) {
        const opId = validOpId(decodeURIComponent(path.slice("/v1/operations/".length)));
        if (!opId) return json({ error: "INVALID_REQUEST", message: "operationId required" }, 400);
        const rec = await opStore.get(opId);
        if (!rec) return json({ error: "NOT_FOUND", message: `Unknown operationId ${opId}` }, 404);
        if (rec.status === "submitted" && rec.finalSignature && deps.executor.checkSignatureStatus) {
          try {
            const live = await deps.executor.checkSignatureStatus(rec.finalSignature);
            if (live.status === "confirmed" || live.status === "failed") {
              const updated: GatewayOperationRecord = {
                ...rec,
                status: live.status,
                slot: live.slot ?? rec.slot,
                error: live.error ?? rec.error,
                updatedAtMs: Date.now(),
              };
              await opStore.set(updated);
              return json({ ok: true, ...updated });
            }
          } catch {
            // Keep stored submitted state on transient RPC error
          }
        }
        return json({ ok: true, ...rec });
      }

      if (req.method === "POST" && path === "/v1/relay/vault") {
        const body = await parseJsonBody<{
          operationId?: string;
          quoteId?: string;
          kind?: "spend" | "resumable_spend" | "transact" | "escrow" | "heavy_open" | "heavy_settle" | "exit";
          suiteId?: number;
          proofBase64?: string;
          settlementIxBase64?: string;
          settlementAccounts?: RelayAccountMeta[];
          startIxBase64?: string;
          startAccounts?: RelayAccountMeta[];
          startProofBufAccountIndex?: number;
          startProofStateAccountIndex?: number;
          proofStateAccountIndex?: number;
          setupInstructions?: Array<{ programId: string; keys: RelayAccountMeta[]; dataBase64: string }>;
          computeUnitLimit?: number;
          ensureAtas?: EnsureAtaSpec[];
        }>(req);
        if (
          !body.kind ||
          !body.settlementIxBase64 ||
          (body.kind !== "heavy_settle" && !body.proofBase64) ||
          (body.kind === "resumable_spend" && (!body.startIxBase64 || !body.startAccounts?.length))
        ) {
          return json(
            {
              error: "INVALID_REQUEST",
              message:
                "Missing required vault relay fields (kind, proofBase64, settlementIxBase64; plus startIxBase64/startAccounts for resumable_spend)",
            },
            400,
          );
        }
        const suiteId = body.suiteId ?? SUITE_1IN_UNION;
        if (body.kind !== "heavy_settle" && suiteId !== SUITE_1IN_UNION && suiteId !== SUITE_2IN_UNION) {
          return json(
            {
              error: "INVALID_REQUEST",
              message: `Unsupported suiteId ${String(suiteId)}. Expected 1 (SUITE_1IN_UNION) or 3 (SUITE_2IN_UNION).`,
            },
            400,
          );
        }

        const opId = validOpId(body.operationId);
        let reservedOpId = false;
        if (opId) {
          if (inFlightOps.has(opId)) {
            return json({ ok: true, operationId: opId, status: "in_progress", signatures: [] }, 202);
          }
          inFlightOps.add(opId);
          reservedOpId = true;
          try {
            const existing = await opStore.get(opId);
            if (existing) {
              if (existing.status === "confirmed" || existing.status === "submitted") {
                inFlightOps.delete(opId);
                reservedOpId = false;
                return json({
                  ok: true,
                  operationId: opId,
                  idempotentReplay: true,
                  status: existing.status,
                  signatures: existing.signatures,
                  finalSignature: existing.finalSignature ?? "",
                  slot: existing.slot,
                  uploadTxCount: existing.uploadTxCount,
                });
              }
              if (existing.status === "in_progress") {
                inFlightOps.delete(opId);
                reservedOpId = false;
                return json({ ok: true, operationId: opId, status: "in_progress", signatures: existing.signatures }, 202);
              }
            }
          } catch (err) {
            inFlightOps.delete(opId);
            reservedOpId = false;
            throw err;
          }
        }

        try {
          const proofBytes = body.proofBase64 ? fromB64(body.proofBase64) : new Uint8Array(0);
          const settlementIxBytes = fromB64(body.settlementIxBase64);
          const startIxBytes = body.startIxBase64 ? fromB64(body.startIxBase64) : undefined;
          if (body.setupInstructions && body.setupInstructions.length > 0) {
            throw new GatewayHttpError(
              400,
              "SETUP_INSTRUCTIONS_NOT_ALLOWED",
              "Arbitrary caller setupInstructions are rejected for operator key safety. Gateways pre-open ledger pages automatically and create allowlisted token accounts via ensureAtas.",
            );
          }

          const maxProofForSuite = suiteId === SUITE_2IN_UNION ? 20_480 : 16_384;
          if (body.kind !== "heavy_settle" && proofBytes.length > maxProofForSuite) {
            throw new GatewayHttpError(
              400,
              "PAYLOAD_TOO_LARGE",
              `Proof (${proofBytes.length} B) exceeds ${maxProofForSuite} B limit for suiteId=${suiteId}.`,
            );
          }

          let reservedVaultLamports = 0n;
          if (deps.executor.isOperatorSigned && body.kind === "heavy_settle") {
            if (settlementIxBytes.length < 2 || settlementIxBytes[0] !== IX_TAG.SettleDefiEscrow) {
              throw new GatewayHttpError(
                400,
                "INVALID_SETTLEMENT_IX",
                "heavy_settle requires a valid 0x0E SettleDefiEscrow instruction.",
              );
            }
            reservedVaultLamports = 10_000n;
            deps.policy.reserveSponsoredLamports(reservedVaultLamports);
          }

          if (
            deps.executor.isOperatorSigned &&
            body.kind !== "heavy_settle" &&
            body.settlementAccounts &&
            body.settlementAccounts.length > 0
          ) {
            const plan = parseSettlementPlan({
              kind: body.kind,
              settlementIxBytes,
              settlementAccounts: body.settlementAccounts,
              startIxBytes,
              startAccounts: body.startAccounts,
              feeOwner: deps.policy.config.feeOwner,
              programId: deps.policy.config.programId,
              epoch: deps.policy.config.epoch,
            });
            if (!deps.sync.getLedger()) {
              await deps.sync.sync().catch(() => {});
            }
            if (deps.sync.isNullifierSpent(plan.nf1) || (plan.nf2 && deps.sync.isNullifierSpent(plan.nf2))) {
              throw new GatewayHttpError(
                409,
                "NULLIFIER_ALREADY_SPENT",
                "One or more input nullifiers are already spent on-chain; refusing to upload or stage proof.",
              );
            }
            if (plan.validUntilSlot !== undefined && deps.executor.getSlot) {
              let curSlot: bigint;
              try {
                curSlot = await deps.executor.getSlot();
              } catch (err) {
                throw new GatewayHttpError(
                  503,
                  "RPC_UNAVAILABLE",
                  `Unable to verify current Solana slot for proof expiry check: ${err instanceof Error ? err.message : String(err)}`,
                );
              }
              if (curSlot > plan.validUntilSlot) {
                throw new GatewayHttpError(
                  422,
                  "PROOF_EXPIRED",
                  `Proof validUntilSlot (${plan.validUntilSlot}) is already behind current Solana slot (${curSlot}); regenerate with a fresh deadline.`,
                );
              }
            }
            const nonFeeAtas = new Set<string>();
            for (const a of plan.autoAtas) {
              if (a.role !== "fee_ata") nonFeeAtas.add(a.ata);
            }
            for (const spec of (body.ensureAtas ?? []).slice(0, 4)) {
              if (!spec?.owner || !spec?.mint) continue;
              try {
                const ata = deriveAssociatedTokenAddress(spec.owner, spec.mint, spec.tokenProgram ?? SPL_TOKEN_PROGRAM_ID);
                if (ata !== plan.feeDest && plan.allowedRecipientOrTokenAccounts.has(ata)) {
                  nonFeeAtas.add(ata);
                }
              } catch {
                // Ignored
              }
            }
            let missingAtaCount = nonFeeAtas.size;
            const vaultProbeAtas = [
              ...nonFeeAtas,
              ...(plan.feeDest && plan.feeMint && plan.feeMint !== SYSTEM_PROGRAM_ID && !nonFeeAtas.has(plan.feeDest)
                ? [plan.feeDest]
                : []),
            ];
            if (vaultProbeAtas.length > 0 && deps.executor.findMissingAccounts) {
              try {
                const missingVaultSet = new Set(await deps.executor.findMissingAccounts(vaultProbeAtas));
                missingAtaCount = [...nonFeeAtas].filter((a) => missingVaultSet.has(a)).length;
              } catch (err) {
                throw new GatewayHttpError(
                  503,
                  "RPC_UNAVAILABLE",
                  `Unable to inspect token account existence on Solana RPC: ${err instanceof Error ? err.message : String(err)}`,
                );
              }
            }
            const runProofVerify = async (): Promise<void> => {
              if (!deps.verifyProof) return;
              if (!plan.proofVerify) {
                throw new GatewayHttpError(
                  400,
                  "INVALID_SETTLEMENT_IX",
                  "Settlement instruction is missing a verifiable proof context; refusing to upload.",
                );
              }
              const pv = plan.proofVerify;
              const fullProof =
                proofBytes.length > 0
                  ? proofBytes
                  : settlementIxBytes.subarray(
                      plan.offsets.proofInlineStart,
                      plan.offsets.proofInlineStart + plan.offsets.proofInlineLen,
                    );
              if (fullProof.length === 0) {
                throw new GatewayHttpError(422, "INVALID_PROOF", "Empty proof payload; refusing to upload.");
              }
              let forestSnap = deps.sync.getForestSnapshotAt(pv.targetSeq);
              if (!forestSnap) {
                await deps.sync.sync().catch(() => {});
                forestSnap = deps.sync.getForestSnapshotAt(pv.targetSeq);
              }
              if (!forestSnap) {
                throw new GatewayHttpError(
                  422,
                  "INVALID_PROOF",
                  `Target forest snapshot (targetSeq=${pv.targetSeq}) is not available on-chain; refresh pool state and re-prove.`,
                );
              }
              const verified = await deps.verifyProof({
                suiteId: pv.suiteId,
                forestRoots: forestSnap.forestRoots,
                forestBasePos: forestSnap.forestBasePos,
                domainCtx: pv.domainCtx,
                nf1: pv.nf1,
                nf2: pv.nf2,
                cmChg: pv.cmChg,
                hasChg: pv.hasChg,
                cmBob: pv.cmBob,
                hasBob: pv.hasBob,
                pubTotal: pv.pubTotal,
                pubAsset: pv.pubAsset,
                proofBytes: fullProof,
              });
              if (!verified) {
                throw new GatewayHttpError(
                  422,
                  "INVALID_PROOF",
                  "SmallWood+GKR proof failed local verification against on-chain forest roots; refusing to upload or spend operator SOL.",
                );
              }
            };

            // In subsidized mode, verify proof BEFORE charging daily sponsorship budget (so junk proofs spend 0 budget & 0 RPC!).
            // In cost-recovery mode, check fee policy first (rejecting underpaid requests with 402 without WASM CPU) then verify proof before chunk 0.
            if (deps.policy.config.pricingMode === "subsidized") {
              await runProofVerify();
              reservedVaultLamports = await deps.policy.enforceVaultRelayPolicy({
                operation: plan.operation,
                suiteId: plan.suiteId,
                isResumable: body.kind === "resumable_spend",
                quoteId: body.quoteId,
                feeMint: plan.feeMint,
                feeDest: plan.feeDest,
                feeTokenProgram: plan.feeTokenProgram,
                feeAmount: plan.feeAmount,
                nOut: plan.nOut,
                kemCount: plan.kemCount,
                missingAtaCount,
              });
            } else {
              reservedVaultLamports = await deps.policy.enforceVaultRelayPolicy({
                operation: plan.operation,
                suiteId: plan.suiteId,
                isResumable: body.kind === "resumable_spend",
                quoteId: body.quoteId,
                feeMint: plan.feeMint,
                feeDest: plan.feeDest,
                feeTokenProgram: plan.feeTokenProgram,
                feeAmount: plan.feeAmount,
                nOut: plan.nOut,
                kemCount: plan.kemCount,
                missingAtaCount,
              });
              await runProofVerify();
            }
          }

          const lease = deps.pool.acquire();
          if (!lease) {
            if (reservedVaultLamports > 0n) {
              deps.policy.releaseSponsoredLamports(reservedVaultLamports);
            }
            return json(
              {
                error: "SLOTS_BUSY",
                message: "All concurrent proof relay slots are busy; retry in a few seconds or increase MAX_CONCURRENT_PROOFS.",
              },
              503,
            );
          }
          const startedAt = Date.now();
          if (opId) {
            await opStore.set({
              operationId: opId,
              kind: body.kind,
              status: "in_progress",
              signatures: [],
              createdAtMs: startedAt,
              updatedAtMs: startedAt,
            });
          }
          try {
            const res = await deps.executor.relayVault({
              kind: body.kind,
              suiteId,
              bufNonce: lease.bufNonce,
              bufferAddress: lease.bufferAddress,
              bufferBump: lease.bufferBump,
              sessionId: lease.sessionId,
              proofBytes,
              settlementIxBytes,
              settlementAccounts: body.settlementAccounts,
              startIxBytes,
              startAccounts: body.startAccounts,
              startProofBufAccountIndex: body.startProofBufAccountIndex,
              startProofStateAccountIndex: body.startProofStateAccountIndex,
              proofStateAccountIndex: body.proofStateAccountIndex,
              computeUnitLimit: body.computeUnitLimit,
              ensureAtas: body.ensureAtas,
              quoteId: body.quoteId,
            });
            if (opId) {
              await opStore.set({
                operationId: opId,
                kind: body.kind,
                status: res.status,
                signatures: res.signatures,
                finalSignature: res.finalSignature,
                slot: res.slot,
                uploadTxCount: res.uploadTxCount,
                createdAtMs: startedAt,
                updatedAtMs: Date.now(),
              });
            }
            return json({ ok: true, ...(opId ? { operationId: opId } : {}), ...res });
          } catch (err) {
            const broadcastCount = (err as { broadcastCount?: number })?.broadcastCount ?? 0;
            if (reservedVaultLamports > 0n && !(err instanceof ConfirmationTimeoutError) && broadcastCount === 0) {
              deps.policy.releaseSponsoredLamports(reservedVaultLamports);
            }
            if (opId) {
              const cur = await opStore.get(opId);
              if (cur?.status !== "confirmed") {
                await opStore.set({
                  operationId: opId,
                  kind: body.kind,
                  status: "failed",
                  signatures: cur?.signatures ?? [],
                  finalSignature: cur?.finalSignature,
                  error: err instanceof Error ? err.message : String(err),
                  createdAtMs: startedAt,
                  updatedAtMs: Date.now(),
                });
              }
            }
            throw err;
          } finally {
            deps.pool.release(lease.slotId, lease.sessionId);
          }
        } finally {
          if (reservedOpId && opId) inFlightOps.delete(opId);
        }
      }

      if (req.method === "POST" && path === "/v1/relay/card") {
        const body = await parseJsonBody<{
          operationId?: string;
          instructionBase64?: string;
          serializedTxBase64?: string;
          accounts?: RelayAccountMeta[];
          computeUnitLimit?: number;
          ensureAtas?: EnsureAtaSpec[];
          quoteId?: string;
        }>(req);
        const hasIx = typeof body.instructionBase64 === "string" && body.instructionBase64.length > 0;
        const hasSer = typeof body.serializedTxBase64 === "string" && body.serializedTxBase64.length > 0;
        if (hasIx && hasSer) {
          return json(
            {
              error: "INVALID_REQUEST",
              message: "Provide either instructionBase64 (with non-empty accounts) or serializedTxBase64, not both.",
            },
            400,
          );
        }
        if (hasIx && (!Array.isArray(body.accounts) || body.accounts.length === 0)) {
          return json(
            {
              error: "INVALID_REQUEST",
              message: "instructionBase64 requires a non-empty accounts array (or provide a complete serializedTxBase64).",
            },
            400,
          );
        }
        const rawB64 = hasIx ? body.instructionBase64 : hasSer ? body.serializedTxBase64 : undefined;
        if (!rawB64) {
          return json({ error: "INVALID_REQUEST", message: "instructionBase64 or serializedTxBase64 required" }, 400);
        }
        const opId = validOpId(body.operationId);
        let reservedOpId = false;
        if (opId) {
          if (inFlightOps.has(opId)) {
            return json({ ok: true, operationId: opId, status: "in_progress", signatures: [] }, 202);
          }
          inFlightOps.add(opId);
          reservedOpId = true;
          try {
            const existing = await opStore.get(opId);
            if (existing) {
              if (existing.status === "confirmed" || existing.status === "submitted") {
                inFlightOps.delete(opId);
                reservedOpId = false;
                return json({
                  ok: true,
                  operationId: opId,
                  idempotentReplay: true,
                  status: existing.status,
                  signatures: existing.signatures,
                  finalSignature: existing.finalSignature ?? "",
                  slot: existing.slot,
                });
              }
              if (existing.status === "in_progress") {
                inFlightOps.delete(opId);
                reservedOpId = false;
                return json({ ok: true, operationId: opId, status: "in_progress", signatures: existing.signatures }, 202);
              }
            }
          } catch (err) {
            inFlightOps.delete(opId);
            reservedOpId = false;
            throw err;
          }
        }

        try {
          const cardBytes = fromB64(rawB64);
          if (deps.executor.isOperatorSigned && body.accounts && body.accounts.length > 0) {
            if (cardBytes.length === 0 || !VALID_CARD_OPCODES.has(cardBytes[0])) {
              throw new GatewayHttpError(
                400,
                "INVALID_CARD_INSTRUCTION",
                "Card relay only signs Audren Spending Card instructions (0x0F CardPay, 0x11 CardReclaim, 0x12 CardSwap).",
              );
            }
          }
          // For 0x0F CardPay, read the on-chain CardAccount (accounts[1]) to verify its real asset_kind
          // (byte 72: 0 = Native SOL, 1/2 = SPL/Token-2022) and enforce exact account count & fee index
          // matching program/src/card.rs:274-316 (prevents both trailing-account & native-vs-token layout spoofing).
          let cardFeeFromIx = 0n;
          let cardFeeMint: string | undefined;
          let cardFeeDest: string | undefined;
          let opFeeAtaSpec: EnsureAtaSpec | null = null;
          const allowedCardAccountSet = new Set((body.accounts ?? []).map((a) => a.pubkey));
          if (
            deps.executor.isOperatorSigned &&
            body.accounts &&
            body.accounts.length > 0 &&
            cardBytes[0] === IX_TAG.CardPay &&
            cardBytes.length >= 20
          ) {
            const dv = new DataView(cardBytes.buffer, cardBytes.byteOffset, cardBytes.byteLength);
            cardFeeFromIx = dv.getBigUint64(12, true);
            const accLen = body.accounts.length;
            const cardPdaKey = body.accounts[1]?.pubkey;
            if (!cardPdaKey) {
              throw new GatewayHttpError(400, "INVALID_CARD_ACCOUNTS", "0x0F CardPay requires CardAccount at index 1.");
            }
            let rawCardInfo: { owner: string; data: Uint8Array } | null | undefined;
            if (deps.executor.getAccountInfo) {
              try {
                rawCardInfo = await deps.executor.getAccountInfo(cardPdaKey);
              } catch (err) {
                throw new GatewayHttpError(
                  503,
                  "RPC_UNAVAILABLE",
                  `Unable to inspect CardAccount on Solana RPC: ${err instanceof Error ? err.message : String(err)}`,
                );
              }
            }
            let cardAssetKind: number;
            if (rawCardInfo !== undefined) {
              if (!rawCardInfo) {
                throw new GatewayHttpError(
                  400,
                  "INVALID_CARD_ACCOUNT",
                  "CardAccount at index 1 does not exist on-chain.",
                );
              }
              const magic = new TextDecoder().decode(rawCardInfo.data.subarray(0, 8));
              if (
                rawCardInfo.owner !== deps.policy.config.programId ||
                rawCardInfo.data.length !== 288 ||
                magic !== "AUDRCRD1"
              ) {
                throw new GatewayHttpError(
                  400,
                  "INVALID_CARD_ACCOUNT",
                  "CardAccount at index 1 is missing, closed, or not a valid active 288-byte Audren CardAccount.",
                );
              }
              cardAssetKind = rawCardInfo.data[72];
              if (cardAssetKind !== 0 && cardAssetKind !== 1 && cardAssetKind !== 2) {
                throw new GatewayHttpError(400, "INVALID_CARD_ACCOUNT", `Unsupported CardAccount asset_kind ${cardAssetKind}.`);
              }
            } else {
              // Offline unit mock without account reader: infer strictly from exact count
              cardAssetKind = accLen === 3 || accLen === 4 ? 0 : 1;
            }
            const isNativeCard = cardAssetKind === 0;
            const expectedLen = isNativeCard ? (cardFeeFromIx > 0n ? 4 : 3) : (cardFeeFromIx > 0n ? 7 : 6);
            if (accLen !== expectedLen) {
              throw new GatewayHttpError(
                400,
                "INVALID_CARD_ACCOUNTS",
                `0x0F CardPay (${isNativeCard ? "Native SOL" : "SPL/Token-2022"}) requires exactly ${expectedLen} accounts; received ${accLen}.`,
              );
            }
            if (cardFeeFromIx > 0n) {
              if (!isNativeCard) {
                cardFeeMint = body.accounts[3]?.pubkey;
                const tokProgAcc = body.accounts[4]?.pubkey;
                cardFeeDest = body.accounts[6]?.pubkey;
                if (cardFeeMint && cardFeeDest && deps.policy.config.autoCreateAtas !== false) {
                  const opOwner = deps.policy.config.feeOwner;
                  const expectedFeeAta = deriveAssociatedTokenAddress(opOwner, cardFeeMint, tokProgAcc ?? SPL_TOKEN_PROGRAM_ID);
                  if (expectedFeeAta === cardFeeDest) {
                    opFeeAtaSpec = { owner: opOwner, mint: cardFeeMint, tokenProgram: tokProgAcc ?? SPL_TOKEN_PROGRAM_ID };
                  }
                }
              } else {
                cardFeeMint = SYSTEM_PROGRAM_ID;
                cardFeeDest = body.accounts[3]?.pubkey;
              }
            }
          }
          // Validate caller-supplied ensureAtas strictly against body.accounts (excluding operator feeAta, max 1 non-fee ATA)
          const nonFeeCardAtaMap = new Map<string, EnsureAtaSpec>();
          for (const spec of (body.ensureAtas ?? []).slice(0, 2)) {
            if (!spec?.owner || !spec?.mint) continue;
            try {
              const ata = deriveAssociatedTokenAddress(spec.owner, spec.mint, spec.tokenProgram ?? SPL_TOKEN_PROGRAM_ID);
              if (ata === cardFeeDest) continue;
              if (allowedCardAccountSet.size > 0 && !allowedCardAccountSet.has(ata)) continue;
              if (!nonFeeCardAtaMap.has(ata) && nonFeeCardAtaMap.size < 1) {
                nonFeeCardAtaMap.set(ata, spec);
              }
            } catch {
              // Ignored
            }
          }
          let missingNonFeeAtaCount = nonFeeCardAtaMap.size;
          let missingOpFeeAta = Boolean(opFeeAtaSpec);
          const toProbe = [
            ...nonFeeCardAtaMap.keys(),
            ...(opFeeAtaSpec && cardFeeDest ? [cardFeeDest] : []),
          ];
          if (toProbe.length > 0 && deps.executor.findMissingAccounts) {
            try {
              const missingSet = new Set(await deps.executor.findMissingAccounts(toProbe));
              missingNonFeeAtaCount = [...nonFeeCardAtaMap.keys()].filter((a) => missingSet.has(a)).length;
              missingOpFeeAta = Boolean(opFeeAtaSpec && cardFeeDest && missingSet.has(cardFeeDest));
            } catch (err) {
              throw new GatewayHttpError(
                503,
                "RPC_UNAVAILABLE",
                `Unable to inspect card token accounts on Solana RPC: ${err instanceof Error ? err.message : String(err)}`,
              );
            }
          }
          // Only enforce cost-recovery CardPay token fee & auto-create operator fee ATA when at least 1 missing non-fee ATA is being sponsored.
          // For 0-ATA CardPay taps, NEVER auto-create an unsolicited operator fee ATA and ALWAYS deduct gas from MAX_DAILY_SPONSORED_SOL!
          const isCostRecovery = deps.policy.config.pricingMode !== "subsidized";
          let paidForAta = false;
          if (deps.executor.isOperatorSigned && body.accounts && body.accounts.length > 0 && isCostRecovery && missingNonFeeAtaCount > 0) {
            if (cardBytes[0] === IX_TAG.CardPay && cardBytes.length >= 20 && cardFeeFromIx > 0n && cardFeeDest && cardFeeMint) {
              await deps.policy.enforceVaultRelayPolicy({
                operation: "card_pay",
                suiteId: 1,
                quoteId: body.quoteId,
                feeMint: cardFeeMint,
                feeDest: cardFeeDest,
                feeAmount: cardFeeFromIx,
                kemCount: 0,
                nOut: 0,
                missingAtaCount: missingNonFeeAtaCount,
              });
              paidForAta = true;
            } else {
              throw new GatewayHttpError(
                402,
                "CARD_ATA_SPONSORSHIP_DISABLED",
                "This cost-recovery gateway requires a quoted card_pay fee to cover missing ATA creation. Call POST /v1/quote with createRecipientAta=true and include its fee in 0x0F CardPay, or create the missing ATA directly.",
              );
            }
          }
          // Pass validated non-fee ATA + (ONLY when paid in cost-recovery mode AND missing) operator fee ATA separately so fee ATA is never sliced off
          const finalCardAtaSpecs: EnsureAtaSpec[] = [
            ...nonFeeCardAtaMap.values(),
            ...(paidForAta && opFeeAtaSpec && missingOpFeeAta ? [opFeeAtaSpec] : []),
          ];
          let reservedCardLamports = 0n;
          if (deps.executor.isOperatorSigned && !paidForAta && body.accounts && body.accounts.length > 0) {
            const perAtaRent = BigInt(165 + 128) * BigInt(deps.policy.config.lamportsPerByte);
            reservedCardLamports = 10_000n + BigInt(missingNonFeeAtaCount) * perAtaRent;
            deps.policy.reserveSponsoredLamports(reservedCardLamports);
          }
          const startedAt = Date.now();
          if (opId) {
            await opStore.set({
              operationId: opId,
              kind: "card",
              status: "in_progress",
              signatures: [],
              createdAtMs: startedAt,
              updatedAtMs: startedAt,
            });
          }
          try {
            const res = await deps.executor.relayCard({
              serializedTxBytes: cardBytes,
              accounts: body.accounts,
              computeUnitLimit: body.computeUnitLimit,
              ensureAtas: finalCardAtaSpecs,
            });
            if (opId) {
              await opStore.set({
                operationId: opId,
                kind: "card",
                status: res.status,
                signatures: res.signatures,
                finalSignature: res.finalSignature,
                slot: res.slot,
                createdAtMs: startedAt,
                updatedAtMs: Date.now(),
              });
            }
            return json({ ok: true, ...(opId ? { operationId: opId } : {}), ...res });
          } catch (err) {
            const broadcastCount = (err as { broadcastCount?: number })?.broadcastCount ?? 0;
            if (reservedCardLamports > 0n && !(err instanceof ConfirmationTimeoutError) && broadcastCount === 0) {
              deps.policy.releaseSponsoredLamports(reservedCardLamports);
            }
            if (opId) {
              const cur = await opStore.get(opId);
              if (cur?.status !== "confirmed") {
                await opStore.set({
                  operationId: opId,
                  kind: "card",
                  status: "failed",
                  signatures: cur?.signatures ?? [],
                  finalSignature: cur?.finalSignature,
                  error: err instanceof Error ? err.message : String(err),
                  createdAtMs: startedAt,
                  updatedAtMs: Date.now(),
                });
              }
            }
            throw err;
          }
        } finally {
          if (reservedOpId && opId) inFlightOps.delete(opId);
        }
      }

      return json({ error: "NOT_FOUND", message: `Unknown route ${req.method} ${path}` }, 404);
    } catch (err) {
      if (err instanceof GatewayHttpError) {
        return json({ error: err.code, message: err.message, ...(err.details ? { details: err.details } : {}) }, err.status);
      }
      if (err instanceof ConfirmationTimeoutError) {
        return json({ error: "CONFIRMATION_TIMEOUT", message: err.message, signature: err.signature }, 504);
      }
      return json({ error: "INTERNAL_ERROR", message: err instanceof Error ? err.message : String(err) }, 500);
    }
  };
}
