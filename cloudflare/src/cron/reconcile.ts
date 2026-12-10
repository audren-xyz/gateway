import type { GatewayConfig } from '../config'
import type { ReconcileCursor, RelayGuardRpc } from '../guard-core'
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
const RECONCILE_PAGE_SIZE = 64
const RECONCILE_MAX_PAGES_PER_TICK = 16
// Codex R11 #11: Fallback in-memory cursor map for custom `RelayGuardRpc` implementations that
// omit the optional `getReconcileCursor`/`setReconcileCursor` methods so they still sweep across
// > 1,024 unresolved pending broadcasts without starving later rows.
const fallbackCursorByGuard = new WeakMap<RelayGuardRpc, ReconcileCursor | null>()

// Codex R12 #21: Use custom guard cursor methods ONLY when BOTH getter and setter are provided;
// if a custom guard implements only one, route both reads and writes to `fallbackCursorByGuard`
// so cursor state never splits across two stores.
function hasPersistentCursorPair(guard: RelayGuardRpc): boolean {
  return (
    typeof guard.getReconcileCursor === 'function' &&
    typeof guard.setReconcileCursor === 'function'
  )
}

async function loadReconcileCursor(guard: RelayGuardRpc): Promise<ReconcileCursor | null> {
  if (hasPersistentCursorPair(guard)) {
    return (await guard.getReconcileCursor!()) ?? null
  }
  return fallbackCursorByGuard.get(guard) ?? null
}

async function saveReconcileCursor(
  guard: RelayGuardRpc,
  cursor: ReconcileCursor | null,
): Promise<void> {
  if (hasPersistentCursorPair(guard)) {
    await guard.setReconcileCursor!(cursor)
  } else {
    fallbackCursorByGuard.set(guard, cursor)
  }
}

/**
 * Reconcile ambiguous HTTP `202 sent_unconfirmed` broadcasts tracked in `pending_broadcasts`.
 *
 * Paginates across up to `RECONCILE_MAX_PAGES_PER_TICK * RECONCILE_PAGE_SIZE` (`1,024`) pending
 * broadcasts per tick using deterministic keyset cursors so >64 unresolved rows never starve
 * newer confirmed transactions behind them.
 *
 * Returns immediately with ZERO RPC calls when `pending_broadcasts` is empty or all rows are
 * younger than `RECONCILE_MIN_AGE_MS` (`30_000 ms`).
 */
export async function reconcilePendingBroadcasts(
  cfg: GatewayConfig,
  guard: RelayGuardRpc,
  nowMs = Date.now(),
): Promise<ReconcileSummary> {
  if (!cfg.rpcUrl) {
    return { checked: 0, confirmed: 0, failed: 0, expired: 0, stillPending: 0 }
  }

  const eligible: Awaited<ReturnType<RelayGuardRpc['listPendingBroadcasts']>> = []
  const seenSigs = new Set<string>()
  let skippedYoung = 0
  // Codex R10 #12 & #19: Resume bounded cross-tick sweeps pinned to a fixed `sweepMaxCreatedAtMs`
  // snapshot (`nowMs` at sweep start). Pinning the upper bound ensures a continuous arrival stream
  // of >= 1,024 newer rows/tick can NEVER prevent the cursor from reaching the sweep tail and
  // wrapping back to revisit older unresolved rows, while still counting `<30s` young rows.
  const savedCursor: ReconcileCursor | null = await loadReconcileCursor(guard)
  let sweepMaxCreatedAtMs =
    savedCursor?.sweepMaxCreatedAtMs && savedCursor.sweepMaxCreatedAtMs > 0
      ? Math.min(savedCursor.sweepMaxCreatedAtMs, nowMs)
      : nowMs
  let cursor: ReconcileCursor | undefined = savedCursor
    ? {
        afterCreatedAtMs: savedCursor.afterCreatedAtMs,
        afterSignature: savedCursor.afterSignature,
        sweepMaxCreatedAtMs,
      }
    : undefined
  let wrappedThisTick = false
  let nextCursorToPersist: ReconcileCursor | null = null

  for (let pageIdx = 0; pageIdx < RECONCILE_MAX_PAGES_PER_TICK; pageIdx++) {
    let page = await guard.listPendingBroadcasts({
      ...(cursor
        ? { afterCreatedAtMs: cursor.afterCreatedAtMs, afterSignature: cursor.afterSignature }
        : {}),
      maxCreatedAtMs: sweepMaxCreatedAtMs,
      limit: RECONCILE_PAGE_SIZE,
    })
    if (page.length === 0) {
      if (cursor !== undefined && !wrappedThisTick) {
        // Bounded sweep drained — wrap immediately back to the oldest pending rows in a fresh sweep.
        wrappedThisTick = true
        cursor = undefined
        nextCursorToPersist = null
        sweepMaxCreatedAtMs = nowMs
        await saveReconcileCursor(guard, null)
        page = await guard.listPendingBroadcasts({
          maxCreatedAtMs: sweepMaxCreatedAtMs,
          limit: RECONCILE_PAGE_SIZE,
        })
        if (page.length === 0) break
      } else {
        break
      }
    }

    let addedThisPage = 0
    let hitYoungRow = false
    for (const rec of page) {
      if (seenSigs.has(rec.signature)) continue
      seenSigs.add(rec.signature)
      addedThisPage++
      if (nowMs - rec.createdAtMs < RECONCILE_MIN_AGE_MS) {
        skippedYoung++
        hitYoungRow = true
      } else {
        eligible.push(rec)
      }
    }
    if (addedThisPage === 0 || hitYoungRow) {
      nextCursorToPersist = null
      break
    }
    if (page.length < RECONCILE_PAGE_SIZE) {
      // Reached end of the current bounded sweep (`created_at_ms <= sweepMaxCreatedAtMs`).
      // Reset cursor so the next tick starts cleanly from the oldest pending row (`created_at_ms ASC`).
      nextCursorToPersist = null
      break
    }
    const last = page[page.length - 1]!
    cursor = {
      afterCreatedAtMs: last.createdAtMs,
      afterSignature: last.signature,
      sweepMaxCreatedAtMs,
    }
    if (pageIdx === RECONCILE_MAX_PAGES_PER_TICK - 1) {
      nextCursorToPersist = cursor
    }
  }

  if (eligible.length === 0) {
    // Count young pending rows (created within `RECONCILE_MIN_AGE_MS`) accurately for `stillPending`.
    if (skippedYoung === 0) {
      const youngProbe = await guard.listPendingBroadcasts({ limit: RECONCILE_PAGE_SIZE })
      for (const rec of youngProbe) {
        if (nowMs - rec.createdAtMs < RECONCILE_MIN_AGE_MS) skippedYoung++
      }
    }
    if (savedCursor !== null) {
      await saveReconcileCursor(guard, null)
    }
    return { checked: 0, confirmed: 0, failed: 0, expired: 0, stillPending: skippedYoung }
  }

  // Fail closed if the configured RPC endpoint does not match the gateway's declared cluster genesis,
  // preventing wrong-cluster absence or block heights from prematurely releasing valid holds.
  try {
    await verifyRpcGenesisHash(cfg.rpcUrl, cfg.cluster)
  } catch {
    return {
      checked: eligible.length,
      confirmed: 0,
      failed: 0,
      expired: 0,
      stillPending: eligible.length + skippedYoung,
    }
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

  let confirmed = 0
  let failed = 0
  let expired = 0
  let stillPending = skippedYoung
  let allChunksValidHeight = epochBlockHeight !== null && epochAbsoluteSlot !== null

  for (let start = 0; start < eligible.length; start += RECONCILE_PAGE_SIZE) {
    const chunk = eligible.slice(start, start + RECONCILE_PAGE_SIZE)
    const sigs = chunk.map((p) => p.signature)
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
      allChunksValidHeight = false
      stillPending += chunk.length
      continue
    }
    const statusValues = statusesRes?.value
    if (!Array.isArray(statusValues) || statusValues.length !== chunk.length) {
      allChunksValidHeight = false
      stillPending += chunk.length
      continue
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
    if (validHeight === null) {
      allChunksValidHeight = false
    }

    for (let i = 0; i < chunk.length; i++) {
      const rec = chunk[i]!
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
  }

  // Evict block-height-expired unconfirmed nullifiers AFTER settling statuses so confirmed-before-expiry
  // rows transition to `tx_status = 'confirmed'` first, and any row still present in `pending_broadcasts`
  // (including `< 30_000 ms` young rows) is never prematurely pruned.
  if (allChunksValidHeight && epochBlockHeight !== null) {
    await guard.pruneExpiredNullifiers(epochBlockHeight).catch(() => {})
  }

  // Advance or reset cross-tick reconciliation cursor ONLY after completing this tick's RPC checks.
  await saveReconcileCursor(guard, nextCursorToPersist).catch(() => {})

  return {
    checked: eligible.length,
    confirmed,
    failed,
    expired,
    stillPending,
  }
}
