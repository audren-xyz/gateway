import type { GatewayConfig } from '../config'
import type { RelayGuardRpc } from '../guard-core'
import { rpcCall } from '../solana/rpc'

export interface ReconcileSummary {
  checked: number
  confirmed: number
  failed: number
  expired: number
  stillPending: number
}

const PENDING_MAX_AGE_MS = 180_000
/** Minimum WAL age before cron polls/settles a pending broadcast so it never races inline `confirmSignature` (25s timeout). */
export const RECONCILE_MIN_AGE_MS = 30_000

/**
 * Reconcile ambiguous HTTP `202 sent_unconfirmed` broadcasts tracked in `pending_broadcasts`.
 *
 * Returns immediately with ZERO RPC calls when `pending_broadcasts` is empty or all rows are
 * younger than `RECONCILE_MIN_AGE_MS` (`30_000 ms`).
 */
export async function reconcilePendingBroadcasts(
  cfg: GatewayConfig,
  guard: RelayGuardRpc,
  nowMs = Date.now(),
): Promise<ReconcileSummary> {
  const pending = await guard.listPendingBroadcasts()
  if (pending.length === 0 || !cfg.rpcUrl) {
    return { checked: 0, confirmed: 0, failed: 0, expired: 0, stillPending: 0 }
  }

  const eligible: typeof pending = []
  let skippedYoung = 0
  for (const rec of pending) {
    if (nowMs - rec.createdAtMs < RECONCILE_MIN_AGE_MS) {
      skippedYoung++
    } else {
      eligible.push(rec)
    }
  }
  if (eligible.length === 0) {
    return { checked: 0, confirmed: 0, failed: 0, expired: 0, stillPending: skippedYoung }
  }

  const sigs = eligible.map((p) => p.signature)
  const [statuses, currentHeight] = await Promise.all([
    rpcCall<{
      value: Array<{ confirmationStatus?: string | null; err?: unknown } | null>
    }>(cfg.rpcUrl, 'getSignatureStatuses', [sigs, { searchTransactionHistory: true }]),
    rpcCall<number>(cfg.rpcUrl, 'getBlockHeight', [{ commitment: 'confirmed' }]),
  ])

  const validHeight =
    typeof currentHeight === 'number' && Number.isSafeInteger(currentHeight) && currentHeight > 0
      ? currentHeight
      : null

  let confirmed = 0
  let failed = 0
  let expired = 0
  let stillPending = skippedYoung

  for (let i = 0; i < eligible.length; i++) {
    const rec = eligible[i]!
    const status = statuses.value?.[i] ?? null

    if (status) {
      const isConfirmed =
        status.confirmationStatus === 'confirmed' || status.confirmationStatus === 'finalized'
      if (isConfirmed) {
        if (status.err) {
          const settled = await guard.settlePendingBroadcast({
            signature: rec.signature,
            outcome: 'failed',
          })
          if (settled) failed++
          continue
        }
        const settled = await guard.settlePendingBroadcast({
          signature: rec.signature,
          outcome: 'confirmed',
        })
        if (settled) confirmed++
        continue
      }
      // Still `'processed'` on a candidate fork — wait for confirmation/finalization or drop
      stillPending++
      continue
    }

    const blockExpired =
      validHeight !== null && rec.lastValidBlockHeight > 0 && validHeight > rec.lastValidBlockHeight + 8
    const ageExpired = nowMs - rec.createdAtMs >= PENDING_MAX_AGE_MS
    if (blockExpired || ageExpired) {
      const settled = await guard.settlePendingBroadcast({
        signature: rec.signature,
        outcome: 'expired',
      })
      if (settled) expired++
    } else {
      stillPending++
    }
  }

  // Evict block-height-expired unconfirmed nullifiers AFTER settling statuses so confirmed-before-expiry
  // rows transition to `tx_status = 'confirmed'` first, and any row still present in `pending_broadcasts`
  // (including `< 30_000 ms` young rows) is never prematurely pruned.
  if (validHeight !== null) {
    await guard.pruneExpiredNullifiers(validHeight).catch(() => {})
  }

  return {
    checked: eligible.length,
    confirmed,
    failed,
    expired,
    stillPending,
  }
}
