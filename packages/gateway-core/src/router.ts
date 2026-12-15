/**
 * Runtime-Agnostic Fetch-API `audren-gateway/v1` HTTP Router (Cloudflare Workers + Node 22+).
 */

import type { GmaSyncEngine } from "./gma-sync.js";
import { hexToBytes } from "./imt.js";
import type { GatewayOperation, GatewayPolicyEngine, ProofBufferPool } from "./pool-and-policy.js";

export interface RelayAccountMeta {
  pubkey: string;
  isSigner: boolean;
  isWritable: boolean;
}

export interface RelayVaultParams {
  kind: "transact" | "escrow" | "exit";
  mode: number;
  bufferAddress: string;
  sessionId: number;
  proofBytes: Uint8Array;
  pubInputsBytes: Uint8Array;
  auxBytes?: Uint8Array;
  settlementIxBytes: Uint8Array;
  settlementAccounts?: RelayAccountMeta[];
  ticketAccountIndex?: number;
  bufferAccountIndex?: number;
  computeUnitLimit?: number;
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
  relayVault(params: RelayVaultParams): Promise<RelayResult>;
  relayCard(params: {
    serializedTxBytes: Uint8Array;
    accounts?: RelayAccountMeta[];
    computeUnitLimit?: number;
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
}

const CORS_HEADERS: Record<string, string> = {
  "access-control-allow-origin": "*",
  "access-control-allow-methods": "GET,POST,OPTIONS",
  "access-control-allow-headers": "content-type,x-api-key",
  "content-type": "application/json",
};

function json(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), { status, headers: CORS_HEADERS });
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
  const validOpId = (id: unknown): string | undefined => {
    if (typeof id !== "string" || id.length === 0) return undefined;
    const trimmed = id.trim();
    if (!/^[A-Za-z0-9_.:-]{4,96}$/.test(trimmed)) {
      throw new Error("operationId must be 4..96 URL-safe ASCII characters ([A-Za-z0-9_.:-])");
    }
    return trimmed;
  };
  return async (req: Request): Promise<Response> => {
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: CORS_HEADERS });

    const clientKey = req.headers.get("cf-connecting-ip") ?? req.headers.get("x-forwarded-for") ?? "local";
    if (!deps.policy.checkRateLimit(clientKey)) {
      return json({ error: "RATE_LIMITED", message: "Too many requests" }, 429);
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
          feeAtas: deps.policy.config.feeAtas,
          supportedMints: deps.policy.config.supportedMints,
          pooledBuffersAvailable: deps.pool.availableCount(),
          ledgerPageSeq: snap.ledgerPageSeq,
          kemPageSeq: snap.kemPageSeq,
          zeroIndexerGma: true,
          relayMode: deps.executor.isOperatorSigned ? "operator-signed" : "passthrough",
        });
      }

      if (req.method === "GET" && path === "/v1/health") {
        const snap = await deps.sync.sync();
        return json({
          ok: true,
          cmRootHex: snap.cmRootHex,
          nfRootHex: snap.nfRootHex,
          nextBundleIdx: snap.nextBundleIdx.toString(),
          ledgerPageSeq: snap.ledgerPageSeq,
          kemPageSeq: snap.kemPageSeq,
          ledgerPageFillPct: snap.ledgerPageFillPct,
          kemPageFillPct: snap.kemPageFillPct,
          preopenActionsPending: snap.preopenActions.length,
        });
      }

      if (req.method === "POST" && path === "/v1/quote") {
        const body = (await req.json()) as {
          operation?: GatewayOperation;
          mint?: string;
          kemCount?: number;
          nOut?: 1 | 2 | 3;
        };
        if (!body.operation || !body.mint) {
          return json({ error: "INVALID_REQUEST", message: "operation and mint are required" }, 400);
        }
        return json(
          deps.policy.quote({
            operation: body.operation,
            mint: body.mint,
            kemCount: body.kemCount,
            nOut: body.nOut,
          }),
        );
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
        return json({ ok: true, ...rec });
      }

      if (req.method === "POST" && path === "/v1/relay/vault") {
        const body = (await req.json()) as {
          operationId?: string;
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
        };
        if (!body.kind || body.mode === undefined || !body.proofBase64 || !body.pubInputsBase64 || !body.settlementIxBase64) {
          return json({ error: "INVALID_REQUEST", message: "Missing required vault relay fields" }, 400);
        }
        const opId = validOpId(body.operationId);
        if (opId) {
          const existing = await opStore.get(opId);
          if (existing) {
            if (existing.status === "confirmed" || existing.status === "submitted") {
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
              return json({ ok: true, operationId: opId, status: "in_progress", signatures: existing.signatures }, 202);
            }
          }
        }
        const lease = deps.pool.acquire();
        if (!lease) {
          return json({ error: "BUFFERS_BUSY", message: "No pooled 36 KB ProofBuffers available; retry shortly or configure POOLED_BUFFERS" }, 503);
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
            sessionId: lease.sessionId,
            proofBytes: fromB64(body.proofBase64),
            pubInputsBytes: fromB64(body.pubInputsBase64),
            auxBytes: body.auxBase64 ? fromB64(body.auxBase64) : undefined,
            settlementIxBytes: fromB64(body.settlementIxBase64),
            settlementAccounts: body.settlementAccounts,
            ticketAccountIndex: body.ticketAccountIndex,
            bufferAccountIndex: body.bufferAccountIndex,
            computeUnitLimit: body.computeUnitLimit,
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
            await opStore.set({
              operationId: opId,
              kind: body.kind,
              status: "failed",
              signatures: [],
              error: err instanceof Error ? err.message : String(err),
              createdAtMs: startedAt,
              updatedAtMs: Date.now(),
            });
          }
          throw err;
        } finally {
          deps.pool.release(lease.bufferAddress, lease.sessionId);
        }
      }

      if (req.method === "POST" && path === "/v1/relay/card") {
        const body = (await req.json()) as {
          operationId?: string;
          instructionBase64?: string;
          serializedTxBase64?: string;
          accounts?: RelayAccountMeta[];
          computeUnitLimit?: number;
        };
        const rawB64 = body.instructionBase64 ?? body.serializedTxBase64;
        if (!rawB64) {
          return json({ error: "INVALID_REQUEST", message: "instructionBase64 or serializedTxBase64 required" }, 400);
        }
        const opId = validOpId(body.operationId);
        if (opId) {
          const existing = await opStore.get(opId);
          if (existing) {
            if (existing.status === "confirmed" || existing.status === "submitted") {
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
              return json({ ok: true, operationId: opId, status: "in_progress", signatures: existing.signatures }, 202);
            }
          }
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
            serializedTxBytes: fromB64(rawB64),
            accounts: body.accounts,
            computeUnitLimit: body.computeUnitLimit,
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
            await opStore.set({
              operationId: opId,
              kind: "card",
              status: "failed",
              signatures: [],
              error: err instanceof Error ? err.message : String(err),
              createdAtMs: startedAt,
              updatedAtMs: Date.now(),
            });
          }
          throw err;
        }
      }

      return json({ error: "NOT_FOUND", message: `Unknown route ${req.method} ${path}` }, 404);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      return json({ error: "GATEWAY_ERROR", message: msg }, 400);
    }
  };
}
