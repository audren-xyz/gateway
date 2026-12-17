/**
 * Runtime-Agnostic Fetch-API `audren-gateway/v1` HTTP Router (Cloudflare Workers + Node 22+).
 *
 * Features:
 * - Real `CORS_ORIGINS` enforcement (`*` or allowlisted origin echo with `Vary: Origin`)
 * - Rich `GET /v1/health` readiness checklist (`ready`, `blockers[]`, `operatorBalanceLamports`)
 * - Async `POST /v1/quote` with live on-chain SPL/Token-2022 inspection, ATA rent & oracle pricing
 * - Pre-upload fee & fee-account policy enforcement on `POST /v1/relay/vault` (blocks fee-bypass DoS before chunk 0!)
 * - Typed `ensureAtas` + deterministic `bufferSeedSpec` forwarding for zero-manual-setup operator relays
 * - Optional idempotent `operationId` tracking (`GET /v1/operations/:operationId`)
 */

import type { GmaSyncEngine } from "./gma-sync.js";
import { hexToBytes } from "./imt.js";
import { deriveAssociatedTokenAddress, SPL_TOKEN_PROGRAM_ID, type DeterministicProofBuffer } from "./pda.js";
import {
  GatewayHttpError,
  type GatewayOperation,
  type GatewayPolicyEngine,
  type ProofBufferPool,
} from "./pool-and-policy.js";
import { parseSettlementPlan } from "./rpc-executor.js";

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
  kind: "transact" | "escrow" | "exit";
  mode: number;
  bufferAddress: string;
  bufferSeedSpec?: DeterministicProofBuffer;
  sessionId: number;
  proofBytes: Uint8Array;
  pubInputsBytes: Uint8Array;
  auxBytes?: Uint8Array;
  settlementIxBytes: Uint8Array;
  settlementAccounts?: RelayAccountMeta[];
  ticketAccountIndex?: number;
  bufferAccountIndex?: number;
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
  countMissingBuffers?(addresses: string[]): Promise<number | undefined>;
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
  kind: "transact" | "escrow" | "exit" | "card";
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

/** Bounded zero-database in-memory operation store (512 entries, 1h TTL) for idempotent relay retries. */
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
  pool: ProofBufferPool;
  policy: GatewayPolicyEngine;
  executor: RelayExecutor;
  operations?: GatewayOperationStore;
  /** Trust `X-Forwarded-For` header for rate limiting (only enable behind a trusted reverse proxy). */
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

export function createGatewayHandler(deps: GatewayRouterDeps): (req: Request) => Promise<Response> {
  const opStore: GatewayOperationStore = deps.operations ?? new InMemoryOperationStore();
  // Synchronous in-flight reservation set eliminates TOCTOU races between concurrent requests sharing an operationId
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

    // Enforce origin allowlist when configured (non-wildcard)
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
        const snap = deps.sync.snapshot();
        return json({
          protocol: "audren-gateway/v1",
          protocolVersion: 1,
          cluster: deps.policy.config.cluster,
          programId: deps.policy.config.programId,
          poolPda: deps.policy.config.poolPda,
          feePayer: deps.policy.config.feePayer,
          feeOwner: deps.policy.config.feeOwner,
          feeAtas: deps.policy.config.feeAtas,
          supportedMints: deps.policy.config.supportedMints,
          mintPolicy: deps.policy.config.mintPolicy,
          pricingMode: deps.policy.config.pricingMode,
          autoCreateAtas: deps.policy.config.autoCreateAtas,
          autoProvisionBuffers: deps.policy.config.autoProvisionBuffers,
          maxTxSize: deps.policy.config.maxTxSize,
          txVersion: deps.policy.config.txVersion,
          signerScheme: deps.policy.config.signerScheme,
          pooledBuffersTotal: deps.pool.totalCount(),
          pooledBuffersAvailable: deps.pool.availableCount(),
          ledgerPageSeq: snap.ledgerPageSeq,
          kemPageSeq: snap.kemPageSeq,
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
        const bufferAddrs = deps.pool.getBufferAddresses();
        let missingBuffers: number | undefined;
        let missingSeededBuffers = 0;
        let missingExplicitBuffers = 0;
        if (deps.executor.findMissingAccounts) {
          try {
            const missingList = await deps.executor.findMissingAccounts(bufferAddrs);
            missingBuffers = missingList.length;
            for (const addr of missingList) {
              if (deps.pool.getSeedSpec(addr)) missingSeededBuffers += 1;
              else missingExplicitBuffers += 1;
            }
          } catch (err) {
            blockers.push(
              `Unable to verify pooled proof buffers from RPC: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        } else if (deps.executor.countMissingBuffers) {
          try {
            missingBuffers = await deps.executor.countMissingBuffers(bufferAddrs);
            if (missingBuffers !== undefined && missingBuffers > 0) {
              const seededCount = bufferAddrs.filter((a) => Boolean(deps.pool.getSeedSpec(a))).length;
              if (seededCount === 0) {
                missingExplicitBuffers = missingBuffers;
              } else {
                missingSeededBuffers = Math.min(missingBuffers, seededCount);
                missingExplicitBuffers = Math.max(0, missingBuffers - seededCount);
              }
            }
          } catch (err) {
            blockers.push(
              `Unable to verify pooled proof buffers from RPC: ${err instanceof Error ? err.message : String(err)}`,
            );
          }
        }
        if (!deps.executor.isOperatorSigned) {
          blockers.push("RELAYER_SECRET_KEY is not configured (gateway is running in passthrough/read-only mode).");
        }
        if (deps.pool.totalCount() === 0) {
          blockers.push("No pooled 36 KB ProofBuffers configured or derived (set RELAYER_SECRET_KEY or POOLED_BUFFERS).");
        }
        if (missingExplicitBuffers > 0) {
          blockers.push(
            `${missingExplicitBuffers} explicit POOLED_BUFFERS account(s) do not exist on-chain and cannot be auto-provisioned; initialize them on-chain or remove POOLED_BUFFERS to use automatic seeded buffers.`,
          );
        }
        if (missingSeededBuffers > 0 && !deps.policy.config.autoProvisionBuffers) {
          blockers.push(
            `${missingSeededBuffers} seeded proof buffer(s) do not exist on-chain while AUTO_PROVISION_BUFFERS is disabled.`,
          );
        }
        const bufferRentEach = 93_153_200n;
        const autoProvCount = deps.policy.config.autoProvisionBuffers ? missingSeededBuffers : 0;
        const requiredLamports = BigInt(autoProvCount) * bufferRentEach + 20_000_000n;
        if (opBalance !== undefined && opBalance < requiredLamports) {
          const neededSol = (Number(requiredLamports) / 1e9).toFixed(3);
          const haveSol = (Number(opBalance) / 1e9).toFixed(4);
          blockers.push(
            autoProvCount > 0
              ? `Operator fee-payer ${deps.policy.config.feePayer} has ${haveSol} SOL, below the ${neededSol} SOL needed to auto-provision ${autoProvCount} proof buffer(s) (~0.0932 SOL refundable rent each) plus gas.`
              : `Operator fee-payer ${deps.policy.config.feePayer} has low SOL balance (${haveSol} SOL). Fund at least ${neededSol} SOL for working gas and page rent.`,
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
            pooledBuffersTotal: deps.pool.totalCount(),
            pooledBuffersAvailable: deps.pool.availableCount(),
            ...(missingBuffers !== undefined ? { unprovisionedBuffers: missingBuffers } : {}),
            ...(opBalance !== undefined ? { operatorBalanceLamports: opBalance.toString() } : {}),
            cmRootHex: snap.cmRootHex,
            nfRootHex: snap.nfRootHex,
            nextBundleIdx: snap.nextBundleIdx.toString(),
            ledgerPageSeq: snap.ledgerPageSeq,
            kemPageSeq: snap.kemPageSeq,
            ledgerPageFillPct: snap.ledgerPageFillPct,
            kemPageFillPct: snap.kemPageFillPct,
            preopenActionsPending: snap.preopenActions.length,
          },
          syncFailed ? 503 : 200,
        );
      }

      if (req.method === "POST" && path === "/v1/quote") {
        const body = (await req.json()) as {
          operation?: GatewayOperation;
          mint?: string;
          kemCount?: number;
          nOut?: 1 | 2 | 3;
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
          kemCount: body.kemCount,
          nOut: body.nOut,
          createRecipientAta: body.createRecipientAta,
          createEscrowAta: body.createEscrowAta,
          extraAtaCount: body.extraAtaCount,
        });
        return json(quote);
      }

      if (req.method === "POST" && path === "/v1/witness") {
        const body = (await req.json()) as { nf0Hex?: string; nf1Hex?: string };
        if (!body.nf0Hex || !body.nf1Hex || body.nf0Hex.length !== 64 || body.nf1Hex.length !== 64) {
          return json({ error: "INVALID_REQUEST", message: "nf0Hex and nf1Hex (64 hex chars) required" }, 400);
        }
        const snap = await deps.sync.sync();
        const [w0, w1] = deps.sync.getImt().preparePair(hexToBytes(body.nf0Hex), hexToBytes(body.nf1Hex));
        return json({
          cmRootHex: snap.cmRootHex,
          nfRootHex: snap.nfRootHex,
          ledgerPageSeq: snap.ledgerPageSeq,
          kemPageSeq: snap.kemPageSeq,
          witness0Base64: toB64(w0),
          witness1Base64: toB64(w1),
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
            if (live.status === "confirmed") {
              const updated: GatewayOperationRecord = {
                ...rec,
                status: "confirmed",
                slot: live.slot ?? rec.slot,
                updatedAtMs: Date.now(),
              };
              await opStore.set(updated);
              return json({ ok: true, ...updated });
            }
            if (live.status === "failed") {
              const updated: GatewayOperationRecord = {
                ...rec,
                status: "failed",
                slot: live.slot ?? rec.slot,
                error: live.error ?? rec.error,
                updatedAtMs: Date.now(),
              };
              await opStore.set(updated);
              return json({ ok: true, ...updated });
            }
          } catch {
            // Keep stored "submitted" record if RPC is momentarily unavailable
          }
        }
        return json({ ok: true, ...rec });
      }

      if (req.method === "POST" && path === "/v1/relay/vault") {
        const body = (await req.json()) as {
          operationId?: string;
          quoteId?: string;
          kind?: "transact" | "escrow" | "exit";
          mode?: number;
          proofBase64?: string;
          pubInputsBase64?: string;
          auxBase64?: string;
          settlementIxBase64?: string;
          settlementAccounts?: RelayAccountMeta[];
          ticketAccountIndex?: number;
          bufferAccountIndex?: number;
          computeUnitLimit?: number;
          ensureAtas?: EnsureAtaSpec[];
        };
        if (!body.kind || body.mode === undefined || !body.proofBase64 || !body.pubInputsBase64 || !body.settlementIxBase64) {
          return json({ error: "INVALID_REQUEST", message: "Missing required vault relay fields" }, 400);
        }
        if (body.mode !== 2 && body.mode !== 3 && body.mode !== 4) {
          return json(
            {
              error: "INVALID_REQUEST",
              message: `Unsupported on-chain SmallWood mode ${String(body.mode)}. Expected 2 (SW128_DB), 3 (SW160_DB), or 4 (SW128_N16_DB).`,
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
          const proofBytes = fromB64(body.proofBase64);
          const pubInputsBytes = fromB64(body.pubInputsBase64);
          const auxBytes = body.auxBase64 ? fromB64(body.auxBase64) : undefined;
          const settlementIxBytes = fromB64(body.settlementIxBase64);

          if (proofBytes.length + (auxBytes?.length ?? 0) > 36_000) {
            throw new GatewayHttpError(
              400,
              "PAYLOAD_TOO_LARGE",
              `Proof + aux payload (${proofBytes.length + (auxBytes?.length ?? 0)} B) exceeds 36,000 B pooled buffer limit.`,
            );
          }

          // Enforce fee policy BEFORE acquiring a buffer or spending a single lamport on chunk 0!
          if (deps.executor.isOperatorSigned && body.settlementAccounts && body.settlementAccounts.length > 0) {
            const plan = parseSettlementPlan({
              kind: body.kind,
              settlementIxBytes,
              settlementAccounts: body.settlementAccounts,
              pubInputsBytes,
              feeOwner: deps.policy.config.feeOwner,
            });
            // Count ONLY non-fee ATAs that do NOT already exist on-chain (fee ATA is already inspected inside quoteAsync!)
            const nonFeeAtas = new Set<string>();
            for (const a of plan.autoAtas) {
              if (a.role !== "fee_ata") nonFeeAtas.add(a.ata);
            }
            for (const spec of (body.ensureAtas ?? []).slice(0, 4)) {
              if (!spec?.owner || !spec?.mint) continue;
              try {
                const ata = deriveAssociatedTokenAddress(spec.owner, spec.mint, spec.tokenProgram ?? SPL_TOKEN_PROGRAM_ID);
                if (ata !== plan.feeAta && plan.allowedRecipientOrTokenAccounts.has(ata)) {
                  nonFeeAtas.add(ata);
                }
              } catch {
                // Ignored during execution too
              }
            }
            let missingAtaCount = nonFeeAtas.size;
            if (nonFeeAtas.size > 0 && deps.executor.findMissingAccounts) {
              try {
                const missingAtas = await deps.executor.findMissingAccounts([...nonFeeAtas]);
                missingAtaCount = missingAtas.length;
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
              quoteId: body.quoteId,
              feeMint: plan.feeMint,
              feeAta: plan.feeAta,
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
                error: "BUFFERS_BUSY",
                message:
                  "All pooled 36 KB ProofBuffers are currently busy; retry in a few seconds or increase POOL_BUFFER_COUNT.",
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
              mode: body.mode,
              bufferAddress: lease.bufferAddress,
              bufferSeedSpec: lease.seedSpec,
              sessionId: lease.sessionId,
              proofBytes,
              pubInputsBytes,
              auxBytes,
              settlementIxBytes,
              settlementAccounts: body.settlementAccounts,
              ticketAccountIndex: body.ticketAccountIndex,
              bufferAccountIndex: body.bufferAccountIndex,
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
            deps.pool.release(lease.bufferAddress, lease.sessionId);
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
                // Ignored during execution too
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
            const opByte = cardBytes[0];
            if (cardBytes.length === 0 || (opByte !== 0x13 && opByte !== 0x14 && opByte !== 0x15 && opByte !== 0x16)) {
              throw new GatewayHttpError(
                400,
                "INVALID_CARD_INSTRUCTION",
                "Card relay only signs Audren Spending Card instructions (0x13 CardPay, 0x14 CardSwap, 0x15 CardSweepClose, 0x16 EmergencySweepCard).",
              );
            }
            if (cardAtaCount > 0 && deps.policy.config.pricingMode !== "subsidized") {
              throw new GatewayHttpError(
                402,
                "CARD_ATA_SPONSORSHIP_DISABLED",
                "This cost-recovery gateway does not sponsor free ATA creation on 0-fee card relays. Create the recipient ATA directly or use a subsidized gateway.",
              );
            }
          }
          // Enforce daily operator sponsorship cap on ALL operator-signed 0-fee card relays (both subsidized & cost-recovery modes)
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
        return json(
          {
            error: err.code,
            message: err.message,
            ...(err.details ? { details: err.details } : {}),
          },
          err.status,
        );
      }
      const msg = err instanceof Error ? err.message : String(err);
      return json({ error: "GATEWAY_ERROR", message: msg }, 400);
    }
  };
}
