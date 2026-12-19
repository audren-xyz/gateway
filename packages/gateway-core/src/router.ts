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

import { bytesToHex, hexToBytes, IX_TAG, SUITE_1IN_UNION, SUITE_2IN_UNION } from "@audren-xyz/sdk";
import type { GmaSyncEngine } from "./gma-sync.js";
import { deriveAssociatedTokenAddress, SPL_TOKEN_PROGRAM_ID } from "./pda.js";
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

export interface GatewayRouterDeps {
  sync: GmaSyncEngine;
  pool: ProofBufSlotAllocator;
  policy: GatewayPolicyEngine;
  executor: RelayExecutor;
  operations?: GatewayOperationStore;
  trustProxy?: boolean;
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
  return Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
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
          relayMode: deps.executor.isOperatorSigned ? "operator-signed" : "passthrough",
        });
      }

      if (req.method === "GET" && path === "/v1/health") {
        const blockers: string[] = [...deps.policy.config.configBlockers];
        let snap: ReturnType<GmaSyncEngine["snapshot"]>;
        let syncFailed = false;
        try {
          snap = await deps.sync.sync();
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

      if (req.method === "POST" && path === "/v1/quote") {
        const body = (await req.json()) as {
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
        };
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
        const body = (await req.json()) as { nf0Hex?: string; nf1Hex?: string; nf2Hex?: string };
        const firstHex = body.nf0Hex ?? body.nf1Hex;
        const secondHex = body.nf0Hex !== undefined ? body.nf1Hex : body.nf2Hex;
        if (!firstHex || !/^[0-9a-fA-F]{64}$/.test(firstHex)) {
          return json({ error: "INVALID_REQUEST", message: "nf0Hex (64 hex chars) required" }, 400);
        }
        if (secondHex !== undefined && !/^[0-9a-fA-F]{64}$/.test(secondHex)) {
          return json({ error: "INVALID_REQUEST", message: "nf1Hex must be 64 hex chars when provided" }, 400);
        }
        const snap = await deps.sync.sync();
        const imt = deps.sync.getImt();
        const nf0 = hexToBytes(firstHex);
        const s0 = nf0[0];
        if (secondHex) {
          const nf1 = hexToBytes(secondHex);
          const s1 = nf1[0];
          const [w0, w1] = deps.sync.prepareWitnessPair(nf0, nf1);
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
        const w0 = imt.buildWitness(nf0);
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
        const body = (await req.json()) as {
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
        };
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

          if (proofBytes.length > 32_768) {
            throw new GatewayHttpError(400, "PAYLOAD_TOO_LARGE", `Proof (${proofBytes.length} B) exceeds 32,768 B limit.`);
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
            if (nonFeeAtas.size > 0 && deps.executor.findMissingAccounts) {
              try {
                missingAtaCount = (await deps.executor.findMissingAccounts([...nonFeeAtas])).length;
              } catch (err) {
                throw new GatewayHttpError(
                  503,
                  "RPC_UNAVAILABLE",
                  `Unable to inspect token account existence on Solana RPC: ${err instanceof Error ? err.message : String(err)}`,
                );
              }
            }
            await deps.policy.enforceVaultRelayPolicy({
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
          }

          const lease = deps.pool.acquire();
          if (!lease) {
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
        const body = (await req.json()) as {
          operationId?: string;
          instructionBase64?: string;
          serializedTxBase64?: string;
          accounts?: RelayAccountMeta[];
          computeUnitLimit?: number;
          ensureAtas?: EnsureAtaSpec[];
          quoteId?: string;
        };
        const rawB64 = body.instructionBase64 ?? body.serializedTxBase64;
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
          const cardAtaSpecs = (body.ensureAtas ?? []).slice(0, 2).filter((s) => Boolean(s?.owner && s?.mint));
          let cardAtaCount = cardAtaSpecs.length;
          if (cardAtaCount > 0 && deps.executor.findMissingAccounts) {
            const derived = new Set<string>();
            for (const spec of cardAtaSpecs) {
              try {
                derived.add(deriveAssociatedTokenAddress(spec.owner, spec.mint, spec.tokenProgram ?? SPL_TOKEN_PROGRAM_ID));
              } catch {
                // Ignored
              }
            }
            if (derived.size > 0) {
              try {
                cardAtaCount = (await deps.executor.findMissingAccounts([...derived])).length;
              } catch (err) {
                throw new GatewayHttpError(
                  503,
                  "RPC_UNAVAILABLE",
                  `Unable to inspect card recipient token account on Solana RPC: ${err instanceof Error ? err.message : String(err)}`,
                );
              }
            } else {
              cardAtaCount = 0;
            }
          }
          if (deps.executor.isOperatorSigned && body.accounts && body.accounts.length > 0) {
            if (cardBytes.length === 0 || !VALID_CARD_OPCODES.has(cardBytes[0])) {
              throw new GatewayHttpError(
                400,
                "INVALID_CARD_INSTRUCTION",
                "Card relay only signs Audren Spending Card instructions (0x0F CardPay, 0x11 CardReclaim, 0x12 CardSwap).",
              );
            }
            if (cardAtaCount > 0 && deps.policy.config.pricingMode !== "subsidized") {
              let paidForAta = false;
              if (cardBytes[0] === IX_TAG.CardPay && cardBytes.length >= 20 && body.quoteId) {
                const dv = new DataView(cardBytes.buffer, cardBytes.byteOffset, cardBytes.byteLength);
                const cardFee = dv.getBigUint64(12, true);
                const feeDestAcc = body.accounts[body.accounts.length - 1]?.pubkey;
                const mintAcc = body.accounts.length >= 7 ? body.accounts[3]?.pubkey : undefined;
                if (cardFee > 0n && feeDestAcc && mintAcc) {
                  await deps.policy.enforceVaultRelayPolicy({
                    operation: "card_pay",
                    suiteId: 1,
                    quoteId: body.quoteId,
                    feeMint: mintAcc,
                    feeDest: feeDestAcc,
                    feeAmount: cardFee,
                    kemCount: 0,
                    nOut: 0,
                    missingAtaCount: cardAtaCount,
                  });
                  paidForAta = true;
                }
              }
              if (!paidForAta) {
                throw new GatewayHttpError(
                  402,
                  "CARD_ATA_SPONSORSHIP_DISABLED",
                  "This cost-recovery gateway requires a quoted card_pay fee to cover missing recipient ATA creation. Call POST /v1/quote with createRecipientAta=true and include its fee in 0x0F CardPay, or create the recipient ATA directly.",
                );
              }
            }
          }
          if (deps.executor.isOperatorSigned) {
            const perAtaRent = BigInt(165 + 128) * BigInt(deps.policy.config.lamportsPerByte);
            deps.policy.reserveSponsoredLamports(10_000n + BigInt(cardAtaCount) * perAtaRent);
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
              ensureAtas: body.ensureAtas,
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
