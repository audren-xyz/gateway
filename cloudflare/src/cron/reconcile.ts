import type { GatewayConfig } from '../config'
import type { RelayGuardRpc } from '../guard-core'
import { rpcCall, verifyRpcGenesisHash } from '../solana/rpc'

export interface ReconcileSummary {
  checked: number
  confirmed: number
  failed: number
  expired: number
  stillPending: number
}

const PENDING_FALLBACK_MAX_AGE_MS = 10 * 60_000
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

  // Fail closed if the configured RPC endpoint does not match the gateway's declared cluster genesis,
  // preventing wrong-cluster absence or block heights from prematurely releasing valid holds.
  try {
    await verifyRpcGenesisHash(cfg.rpcUrl, cfg.cluster)
  } catch {
    return { checked: eligible.length, confirmed: 0, failed: 0, expired: 0, stillPending: pending.length }
  }

  // Query epochInfo (`absoluteSlot` + `blockHeight` from one atomic bank snapshot) FIRST, then
  // `getSignatureStatuses` SECOND (reading `context.slot`), and suppress block-height expiry
  // whenever `statusContextSlot` is missing or behind `epochAbsoluteSlot` (prevents load-balanced
  // lagging status replicas from falsely expiring confirmed broadcasts).
  let epochBlockHeight: number | null = null
  let epochAbsoluteSlot: number | null = null
  try {
    const epochInfo = await rpcCall<{ absoluteSlot?: number; blockHeight?: number }>(
      cfg.rpcUrl,
      'getEpochInfo',
      [{ commitment: 'confirmed' }],
    )
    if (
      typeof epochInfo?.blockHeight === 'number' &&
      Number.isSafeInteger(epochInfo.blockHeight) &&
      epochInfo.blockHeight > 0 &&
      typeof epochInfo?.absoluteSlot === 'number' &&
      Number.isSafeInteger(epochInfo.absoluteSlot) &&
      epochInfo.absoluteSlot > 0
    ) {
      epochBlockHeight = epochInfo.blockHeight
      epochAbsoluteSlot = epochInfo.absoluteSlot
    }
  } catch {
    epochBlockHeight = null
    epochAbsoluteSlot = null
  }
  const sigs = eligible.map((p) => p.signature)
  let statusesRes: {
    context?: { slot?: number }
    value: Array<{ confirmationStatus?: string | null; err?: unknown; slot?: number } | null>
  }
  try {
    statusesRes = await rpcCall<{
      context?: { slot?: number }
      value: Array<{ confirmationStatus?: string | null; err?: unknown; slot?: number } | null>
    }>(cfg.rpcUrl, 'getSignatureStatuses', [sigs, { searchTransactionHistory: true }])
  } catch {
    return { checked: eligible.length, confirmed: 0, failed: 0, expired: 0, stillPending: pending.length }
  }
  const statusValues = statusesRes?.value
  if (!Array.isArray(statusValues) || statusValues.length !== eligible.length) {
    return { checked: eligible.length, confirmed: 0, failed: 0, expired: 0, stillPending: pending.length }
  }
  const statusContextSlot =
    typeof statusesRes.context?.slot === 'number' &&
    Number.isSafeInteger(statusesRes.context.slot) &&
    statusesRes.context.slot > 0
      ? statusesRes.context.slot
      : null

  // Require an explicit status context slot at or ahead of the atomic epochInfo absoluteSlot;
  // fail closed (suppress block-height expiry this tick) if statusContextSlot is missing or lagging.
  const validHeight =
    epochBlockHeight !== null &&
    epochAbsoluteSlot !== null &&
    statusContextSlot !== null &&
    statusContextSlot >= epochAbsoluteSlot
      ? epochBlockHeight
      : null

  let confirmed = 0
  let failed = 0
  let expired = 0
  let stillPending = skippedYoung

  for (let i = 0; i < eligible.length; i++) {
    const rec = eligible[i]!
    const status = statusValues[i]

    // Codex R8 #3: Only a literal `null` row means the RPC has no record of the signature;
    // malformed non-null rows (e.g. `false` / primitive) must NEVER fall through into expiry.
    if (status !== null) {
      if (typeof status !== 'object' || Array.isArray(status)) {
        stillPending++
        continue
      }
      const isConfirmed =
        status.confirmationStatus === 'confirmed' || status.confirmationStatus === 'finalized'
      if (isConfirmed) {
        if (
          !('err' in status) ||
          typeof status.slot !== 'number' ||
          !Number.isSafeInteger(status.slot) ||
          status.slot <= 0
        ) {
          stillPending++
          continue
        }
        if (status.err !== null) {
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

    const hasValidBlockBound = validHeight !== null && rec.lastValidBlockHeight > 0
    const blockExpired = hasValidBlockBound && validHeight > rec.lastValidBlockHeight + 8
    // Never expire a pending broadcast that recorded a positive `lastValidBlockHeight` solely on
    // wall-clock age (even if `getBlockHeight` transiently failed); only fallback rows with
    // `lastValidBlockHeight <= 0` fall back to the 10-minute wall-clock horizon.
    const ageExpired =
      rec.lastValidBlockHeight <= 0 && nowMs - rec.createdAtMs >= PENDING_FALLBACK_MAX_AGE_MS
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
