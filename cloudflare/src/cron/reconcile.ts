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

/**
 * Reconcile ambiguous HTTP `202 sent_unconfirmed` broadcasts tracked in `pending_broadcasts`.
 *
 * Returns immediately with ZERO RPC calls when `pending_broadcasts` is empty.
 */
export async function reconcilePendingBroadcasts(
  cfg: GatewayConfig,
  guard: RelayGuardRpc,
): Promise<ReconcileSummary> {
  const pending = await guard.listPendingBroadcasts()
  if (pending.length === 0 || !cfg.rpcUrl) {
    return { checked: 0, confirmed: 0, failed: 0, expired: 0, stillPending: 0 }
  }

  const sigs = pending.map((p) => p.signature)
  const [statuses, currentHeight] = await Promise.all([
    rpcCall<{
      value: Array<{ confirmationStatus?: string | null; err?: unknown } | null>
    }>(cfg.rpcUrl, 'getSignatureStatuses', [sigs, { searchTransactionHistory: true }]),
    rpcCall<number>(cfg.rpcUrl, 'getBlockHeight', [{ commitment: 'confirmed' }]),
  ])

  // Immediately evict any block-height-expired unconfirmed nullifiers (lastValidBlockHeight + 8 < currentHeight)
  if (typeof currentHeight === 'number' && Number.isSafeInteger(currentHeight) && currentHeight > 0) {
    await guard.pruneExpiredNullifiers(currentHeight).catch(() => {})
  }

  const nowMs = Date.now()
  let confirmed = 0
  let failed = 0
  let expired = 0
  let stillPending = 0

  for (let i = 0; i < pending.length; i++) {
    const rec = pending[i]!
    const status = statuses.value?.[i] ?? null

    if (status) {
      const isConfirmed =
        status.confirmationStatus === 'confirmed' || status.confirmationStatus === 'finalized'
      if (isConfirmed) {
        if (status.err) {
          await guard.settlePendingBroadcast({ signature: rec.signature, outcome: 'failed' })
          failed++
          continue
        }
        await guard.settlePendingBroadcast({ signature: rec.signature, outcome: 'confirmed' })
        confirmed++
        continue
      }
      // Still `'processed'` on a candidate fork — wait for confirmation/finalization or drop
      stillPending++
      continue
    }

    const blockExpired =
      rec.lastValidBlockHeight > 0 && currentHeight > rec.lastValidBlockHeight + 8
    const ageExpired = nowMs - rec.createdAtMs >= PENDING_MAX_AGE_MS
    if (blockExpired || ageExpired) {
      await guard.settlePendingBroadcast({ signature: rec.signature, outcome: 'expired' })
      expired++
    } else {
      stillPending++
    }
  }

  return {
    checked: pending.length,
    confirmed,
    failed,
    expired,
    stillPending,
  }
}
