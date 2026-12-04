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
 */
export function createRelayGuardRpc(
  sql: SqlStorageLike,
  scheduleAlarm?: (tsMs: number) => Promise<void> | void,
): { core: RelayGuardCore; guard: RelayGuardRpc } {
  const core = new RelayGuardCore(sql, scheduleAlarm)
  const guard: RelayGuardRpc = {
    hashClientIp: async (ip) => core.hashClientIp(ip),
    begin: async (req) => core.begin(req),
    authorizeSpend: async (req) => core.authorizeSpend(req),
    commit: async (req) => core.commit(req),
    release: async (req) => core.release(req),
    recordPendingBroadcast: async (req) => core.recordPendingBroadcast(req),
    cancelPendingBroadcast: async (req) => core.cancelPendingBroadcast(req),
    listPendingBroadcasts: async () => core.listPendingBroadcasts(),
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
 */
export async function createNodeSqliteRelayGuard(
  dbPath = ':memory:',
): Promise<{ core: RelayGuardCore; guard: RelayGuardRpc; close: () => void }> {
  const { DatabaseSync } = await import('node:sqlite')
  const db = new DatabaseSync(dbPath)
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
  }
  const { core, guard } = createRelayGuardRpc(sql)
  return {
    core,
    guard,
    close: () => db.close(),
  }
}
