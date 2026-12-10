import { DurableObject } from 'cloudflare:workers'
import {
  RelayGuardCore,
  type CancelPendingBroadcastRequest,
  type GuardAuthorizeRequest,
  type GuardBeginRequest,
  type GuardCommitRequest,
  type GuardDecision,
  type GuardReleaseRequest,
  type GuardSponsorCheckRequest,
  type GuardSponsorEligibility,
  type GuardStatsResponse,
  type ListPendingBroadcastsOptions,
  type MarkPendingBroadcastSentRequest,
  type OpenPageLockAcquireRequest,
  type OpenPageLockAcquireResult,
  type OpenPageLockReleaseRequest,
  type PendingBroadcastRecord,
  type ReconcileCursor,
  type RecordPendingBroadcastRequest,
  type SqlStorageLike,
} from './guard-core'
import type { GatewayEnv } from './types'

export class RelayGuard extends DurableObject<GatewayEnv> {
  private core!: RelayGuardCore

  constructor(ctx: DurableObjectState, env: GatewayEnv) {
    super(ctx, env)
    ctx.blockConcurrencyWhile(async () => {
      const sqlAdapter: SqlStorageLike = {
        exec: (query: string, ...bindings: unknown[]) => ctx.storage.sql.exec(query, ...bindings),
        transaction: <T>(fn: () => T): T => ctx.storage.transactionSync(fn),
      }
      this.core = new RelayGuardCore(sqlAdapter, (tsMs) => ctx.storage.setAlarm(tsMs))
      this.core.runUtcRolloverMaintenance(Date.now())
    })
  }

  async alarm(): Promise<void> {
    this.core.runUtcRolloverMaintenance(Date.now())
  }

  async hashClientIp(clientIp: string): Promise<string> {
    return this.core.hashClientIp(clientIp)
  }

  async checkSponsorEligibility(req: GuardSponsorCheckRequest): Promise<GuardSponsorEligibility> {
    return this.core.checkSponsorEligibility(req)
  }

  async begin(req: GuardBeginRequest): Promise<GuardDecision> {
    return this.core.begin(req)
  }

  async authorizeSpend(req: GuardAuthorizeRequest): Promise<GuardDecision> {
    return this.core.authorizeSpend(req)
  }

  async commit(req: GuardCommitRequest): Promise<void> {
    this.core.commit(req)
  }

  async release(req: GuardReleaseRequest): Promise<void> {
    this.core.release(req)
  }

  async recordPendingBroadcast(req: RecordPendingBroadcastRequest): Promise<void> {
    this.core.recordPendingBroadcast(req)
  }

  async markPendingBroadcastSent(req: MarkPendingBroadcastSentRequest): Promise<void> {
    this.core.markPendingBroadcastSent(req)
  }

  async cancelPendingBroadcast(req: CancelPendingBroadcastRequest): Promise<void> {
    this.core.cancelPendingBroadcast(req)
  }

  async listPendingBroadcasts(opts?: ListPendingBroadcastsOptions): Promise<PendingBroadcastRecord[]> {
    return this.core.listPendingBroadcasts(opts)
  }

  async getReconcileCursor(): Promise<ReconcileCursor | null> {
    return this.core.getReconcileCursor()
  }

  async setReconcileCursor(cursor: ReconcileCursor | null): Promise<void> {
    this.core.setReconcileCursor(cursor)
  }

  async settlePendingBroadcast(req: {
    signature: string
    outcome: 'confirmed' | 'failed' | 'expired'
  }): Promise<boolean> {
    return this.core.settlePendingBroadcast(req)
  }

  async pruneExpiredNullifiers(currentBlockHeight: number): Promise<void> {
    this.core.pruneExpiredNullifiers(currentBlockHeight)
  }

  async acquireOpenPageLock(req: OpenPageLockAcquireRequest): Promise<OpenPageLockAcquireResult> {
    return this.core.acquireOpenPageLock(req)
  }

  async renewOpenPageLock(req: OpenPageLockAcquireRequest): Promise<OpenPageLockAcquireResult> {
    return this.core.renewOpenPageLock(req)
  }

  async releaseOpenPageLock(req: OpenPageLockReleaseRequest): Promise<void> {
    this.core.releaseOpenPageLock(req)
  }

  async acquireRefillLock(req: { lockKey: string; leaseId: string; ttlMs?: number }): Promise<boolean> {
    return this.core.acquireRefillLock(req)
  }

  async releaseRefillLock(req: { lockKey: string; leaseId: string; graceTtlMs?: number }): Promise<void> {
    this.core.releaseRefillLock(req)
  }

  async stats(dailyBudgetLamports: string): Promise<GuardStatsResponse> {
    return this.core.stats(BigInt(dailyBudgetLamports))
  }
}
