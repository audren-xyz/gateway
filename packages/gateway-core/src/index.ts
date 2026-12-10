export * from '../../../cloudflare/src/core'
import {
  RelayGuardCore,
  type RelayGuardRpc,
  type SqlStorageLike,
} from '../../../cloudflare/src/core'

/**
 * Wrap any synchronous `SqlStorageLike` engine (Node `node:sqlite`, `better-sqlite3`, Bun SQLite,
 * Turso/libSQL, or custom Durable Object SQLite) into an async `RelayGuardRpc` compatible with
 * `handleGatewayRequest(request, env, execCtx, { guard })` and `handleGatewayScheduled`.
 *
 * Custom storage adapters MUST implement `SqlStorageLike.transaction()` so multi-statement
 * budget, nullifier, and WAL transitions commit or roll back atomically (enforced fail-closed).
 */
export function createRelayGuardRpc(
  sql: SqlStorageLike,
  scheduleAlarm?: (tsMs: number) => Promise<void> | void,
): { core: RelayGuardCore; guard: RelayGuardRpc } {
  const core = new RelayGuardCore(sql, scheduleAlarm)
  const guard: RelayGuardRpc = {
    hashClientIp: async (ip) => core.hashClientIp(ip),
    checkSponsorEligibility: async (req) => core.checkSponsorEligibility(req),
    begin: async (req) => core.begin(req),
    authorizeSpend: async (req) => core.authorizeSpend(req),
    commit: async (req) => core.commit(req),
    release: async (req) => core.release(req),
    recordPendingBroadcast: async (req) => core.recordPendingBroadcast(req),
    markPendingBroadcastSent: async (req) => core.markPendingBroadcastSent(req),
    cancelPendingBroadcast: async (req) => core.cancelPendingBroadcast(req),
    listPendingBroadcasts: async (opts) => core.listPendingBroadcasts(opts),
    getReconcileCursor: async () => core.getReconcileCursor(),
    setReconcileCursor: async (cursor) => core.setReconcileCursor(cursor),
    settlePendingBroadcast: async (req) => core.settlePendingBroadcast(req),
    pruneExpiredNullifiers: async (h) => core.pruneExpiredNullifiers(h),
    acquireOpenPageLock: async (req) => core.acquireOpenPageLock(req),
    renewOpenPageLock: async (req) => core.renewOpenPageLock(req),
    releaseOpenPageLock: async (req) => core.releaseOpenPageLock(req),
    acquireRefillLock: async (req) => core.acquireRefillLock(req),
    releaseRefillLock: async (req) => core.releaseRefillLock(req),
    stats: async (cap) => core.stats(BigInt(cap)),
  }
  return { core, guard }
}

/**
 * Create a self-contained `RelayGuardRpc` backed by Node.js 22+ built-in `node:sqlite`
 * (`:memory:` or an on-disk SQLite file path), suitable for single-process Node servers,
 * Fastify/Hono/Express gateways, and local integration harnesses.
 *
 * File-backed databases automatically configure WAL mode (`journal_mode = WAL`,
 * `synchronous = NORMAL`, `busy_timeout = 5000`), wrap multi-statement guard mutations in
 * atomic `BEGIN IMMEDIATE` transactions, and arm an `unref()`'d UTC-midnight salt-purge timer
 * cleaned up by `close()`.
 */
export async function createNodeSqliteRelayGuard(
  dbPath = ':memory:',
): Promise<{ core: RelayGuardCore; guard: RelayGuardRpc; close: () => void }> {
  const { DatabaseSync } = await import('node:sqlite')
  const db = new DatabaseSync(dbPath)
  const isMemoryDb =
    dbPath === ':memory:' || dbPath === '' || dbPath.startsWith('file::memory:')
  if (!isMemoryDb) {
    db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL; PRAGMA busy_timeout = 5000;')
  }

  let txDepth = 0
  const sql: SqlStorageLike = {
    exec(query: string, ...bindings: unknown[]) {
      const trimmed = query.trim()
      if (/^(SELECT|PRAGMA)\b/i.test(trimmed)) {
        const stmt = db.prepare(query)
        const rows = stmt.all(...(bindings as never[])) as Array<Record<string, unknown>>
        return {
          toArray: () => rows,
          one: () => rows[0] ?? {},
        }
      }
      if (bindings.length === 0) {
        db.exec(query)
        return { toArray: () => [], one: () => ({}) }
      }
      const stmt = db.prepare(query)
      stmt.run(...(bindings as never[]))
      return { toArray: () => [], one: () => ({}) }
    },
    transaction<T>(fn: () => T): T {
      if (txDepth > 0) {
        txDepth += 1
        try {
          return fn()
        } finally {
          txDepth -= 1
        }
      }
      db.exec('BEGIN IMMEDIATE')
      txDepth = 1
      try {
        const result = fn()
        db.exec('COMMIT')
        return result
      } catch (err) {
        try {
          db.exec('ROLLBACK')
        } catch {
          // Ignore secondary rollback error if SQLite already aborted the transaction.
        }
        throw err
      } finally {
        txDepth = 0
      }
    },
  }

  let closed = false
  let rolloverTimer: ReturnType<typeof setTimeout> | null = null
  const clearRolloverTimer = () => {
    if (rolloverTimer !== null) {
      clearTimeout(rolloverTimer)
      rolloverTimer = null
    }
  }
  const MAX_TIMEOUT_MS = 2_147_483_647
  let coreRef: RelayGuardCore | null = null
  const scheduleAlarm = (tsMs: number) => {
    if (closed) return
    clearRolloverTimer()
    const delayMs = Math.min(MAX_TIMEOUT_MS, Math.max(1_000, Math.ceil(tsMs - Date.now())))
    const timer = setTimeout(() => {
      rolloverTimer = null
      if (closed || !coreRef) return
      try {
        coreRef.runUtcRolloverMaintenance(Date.now())
      } catch {
        if (!closed) scheduleAlarm(Date.now() + 60_000)
      }
    }, delayMs)
    if (typeof timer.unref === 'function') {
      timer.unref()
    }
    rolloverTimer = timer
  }

  const { core, guard } = createRelayGuardRpc(sql, scheduleAlarm)
  coreRef = core
  core.runUtcRolloverMaintenance(Date.now())

  return {
    core,
    guard,
    close: () => {
      if (closed) return
      closed = true
      clearRolloverTimer()
      db.close()
    },
  }
}
