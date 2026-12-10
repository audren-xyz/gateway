import { sha256 } from '@noble/hashes/sha2.js'
import { timingSafeEqualStr, toHex, utf8 } from './solana/codec'
import type { AudrenOpKind } from './types'

export const INFLIGHT_NULLIFIER_TTL_MS = 45_000
export const AUTHORIZED_RESERVATION_TTL_MS = 60_000
export const PENDING_BROADCAST_NULLIFIER_TTL_MS = 90_000
export const CONFIRMED_IDEMPOTENCY_GRACE_MS = 60_000
export const BLOCK_HEIGHT_EXPIRY_GRACE = 8
export const OPEN_PAGE_LOCK_TTL_MS = 60_000
export const FAILED_SIM_PER_IP_PER_HOUR = 30
export const POLICY_THROTTLE_PER_IP_PER_MIN = 20
export const REPLAY_PER_IP_PER_MIN = 30
export const MAX_CONCURRENT_SELF_PAY_PER_IP = 3
// Generous 7-day safety-net prune age so multi-day RPC/cron outages never drop unsettled WAL state
const PENDING_BROADCAST_PRUNE_AGE_MS = 7 * 86_400_000

const MINUTE_MS = 60_000
const TEN_MIN_MS = 600_000
const HOUR_MS = 3_600_000
const DAY_MS = 86_400_000
const IP_HASH_DOMAIN_SEP = 'audren/gateway/ip-salt'

export interface SqlCursorLike {
  toArray(): Array<Record<string, unknown>>
  one(): Record<string, unknown>
}

export interface SqlStorageLike {
  exec(query: string, ...bindings: unknown[]): SqlCursorLike
  /**
   * Required synchronous atomic transaction wrapper (`BEGIN IMMEDIATE` / `COMMIT` / `ROLLBACK`
   * on Node SQLite, `ctx.storage.transactionSync` on Cloudflare Durable Objects) so multi-statement
   * budget, nullifier, and WAL transitions commit or roll back atomically without double-counting.
   */
  transaction<T>(fn: () => T): T
}

export interface GuardBeginRequest {
  clientIp?: string
  ipHash?: string
  callerId?: string | null
  callerRateLimitPerMin?: number | null
  nullifiers: string[]
  /** Deterministic SHA-256 hex digest of canonical client-supplied submission inputs (excludes server-chosen payer). */
  payloadHash?: string
  /** Optional confirmed Solana block height for immediate block-height-driven nullifier expiry. */
  currentBlockHeight?: number
  hasUntrustedCpiTarget?: boolean
  limits?: {
    ipCooldownSec: number
    ipMaxSponsoredPerHour: number
    ipMaxSponsoredPerDay: number
    maxDailySponsoredLamports?: number
    maxDailyRevertBurnLamports?: number
  }
}

export interface GuardAuthorizeRequest {
  ipHash: string
  opKind: AudrenOpKind
  nullifiers: string[]
  lockOwner?: string
  sponsoredLamports: number
  selfPaying: boolean
  feeExempt?: boolean
  exemptLamports?: number
  hasUntrustedCpiTarget?: boolean
  maxRevertBurnLamports?: number
  limits: {
    maxDailySponsoredLamports: number
    maxDailyExemptLamports?: number
    maxDailyRevertBurnLamports?: number
    ipMaxSponsoredPerHour: number
    ipMaxSponsoredPerDay: number
    ipCooldownSec: number
    selfPayPerIpPer10m: number
  }
}

export interface GuardIdempotentReplay {
  status: 'confirmed' | 'sent_unconfirmed'
  signature: string
  relayerPubkey: string
  feeMode?: 'sponsored' | 'self_paying' | 'exempt'
}

export interface GuardDecision {
  allowed: boolean
  ipHash?: string
  lockOwner?: string
  callerBucketKey?: string
  hasRecentRevert?: boolean
  hasActiveSelfPay?: boolean
  reservationId?: string
  idempotentReplay?: GuardIdempotentReplay
  status?: number
  code?: string
  reason?: string
  retryAfterSec?: number
}

export interface GuardCommitRequest {
  reservationId?: string
  lockOwner?: string
  ipHash: string
  opKind: AudrenOpKind
  nullifiers: string[]
  /** Optional explicit UTC accounting day (`YYYY-MM-DD`) so rollover commits debit the authorization day. */
  accountingDay?: string
  signature?: string
  relayerPubkey?: string
  lastValidBlockHeight?: number
  sponsoredLamports: number
  exemptLamports?: number
  selfPaying: boolean
  feeExempt?: boolean
  recordFailure?: boolean
}

export interface GuardReleaseRequest {
  reservationId?: string
  lockOwner?: string
  ipHash: string
  nullifiers: string[]
  recordFailure?: boolean
  recordPolicyThrottle?: boolean
  /** Optional caller ID whose 1-minute caller rate-limit increment should be refunded (e.g. operator 503 LOW_BALANCE). */
  refundCallerId?: string | null
  /** Exact caller bucket key returned by `begin()` (preserves salted `holdings:` keys across refund). */
  refundCallerBucketKey?: string | null
}

/**
 * Durable WAL record stored in `pending_broadcasts` on SQLite disk.
 * Strictly zero IP (`ipHash`) and zero `reservationId` columns on disk so no broadcast
 * signature can ever be linked to a client IP snapshot.
 */
export interface PendingBroadcastRecord {
  signature: string
  payerPubkey: string
  opKind: AudrenOpKind
  selfPaying: boolean
  feeExempt?: boolean
  sponsoredLamports: number
  exemptLamports?: number
  burnedFeeLamports: number
  lastValidBlockHeight: number
  createdAtMs: number
}

export interface RecordPendingBroadcastRequest extends Omit<PendingBroadcastRecord, 'createdAtMs'> {
  /** Ephemeral RAM-only IP hash (NEVER written to `pending_broadcasts` on SQLite disk). */
  ipHash?: string
  /** Ephemeral RAM-only reservation ID (NEVER written to `pending_broadcasts` on SQLite disk). */
  reservationId?: string
  nullifiers?: string[]
  lockOwner?: string
  payloadHash?: string
  /**
   * Initial `inflight_nullifiers.tx_status` recorded with this WAL entry:
   * - `'prepared'`: durable WAL & budget hold committed, awaiting policy/settlement hooks (concurrent
   *   retries receive `409 NULLIFIER_IN_FLIGHT`, never `202 sent_unconfirmed` before dispatch).
   * - `'broadcast'` (default when broadcast dispatch has already started): exact-payload
   *   retries may receive `202 IDEMPOTENT_REPLAY`.
   */
  initialStatus?: 'prepared' | 'broadcast'
}

export interface MarkPendingBroadcastSentRequest {
  signature: string
  nullifiers: readonly string[]
  lockOwner?: string
}

export interface CancelPendingBroadcastRequest {
  signature: string
  reservationId?: string
  lockOwner?: string
  ipHash: string
  nullifiers: string[]
  recordFailure?: boolean
}

export interface OpenPageLockAcquireRequest {
  poolId: number
  laneIds: number[]
  leaseId: string
  ttlMs?: number
}

export interface OpenPageLockAcquireResult {
  allowed: boolean
  busyLaneId?: number
  retryAfterSec?: number
}

export interface OpenPageLockReleaseRequest {
  poolId: number
  laneIds: number[]
  leaseId: string
  graceTtlMs?: number
}

export interface GuardStatsResponse {
  utcDay: string
  totalTxs: number
  sponsoredTxs: number
  selfPayingTxs: number
  exemptTxs: number
  sponsoredLamports: string
  exemptLamports: string
  dailyBudgetLamports: string
  burnedRevertLamports: string
  revertCount: number
  activeInflightNullifiers: number
  pendingBroadcasts: number
}

export interface GuardSponsorCheckRequest {
  clientIp?: string
  ipHash?: string
  sponsoredLamports: number
  limits: {
    maxDailySponsoredLamports: number
    ipMaxSponsoredPerHour: number
    ipMaxSponsoredPerDay: number
    ipCooldownSec: number
  }
}

export interface GuardSponsorEligibility {
  eligible: boolean
  reason?: string
  retryAfterSec?: number
}

export interface ListPendingBroadcastsOptions {
  afterCreatedAtMs?: number
  afterSignature?: string
  maxCreatedAtMs?: number
  limit?: number
}

export interface ReconcileCursor {
  afterCreatedAtMs: number
  afterSignature: string
  sweepMaxCreatedAtMs?: number
}

export interface RelayGuardRpc {
  hashClientIp(clientIp: string): Promise<string>
  checkSponsorEligibility(req: GuardSponsorCheckRequest): Promise<GuardSponsorEligibility>
  begin(req: GuardBeginRequest): Promise<GuardDecision>
  authorizeSpend(req: GuardAuthorizeRequest): Promise<GuardDecision>
  commit(req: GuardCommitRequest): Promise<void>
  release(req: GuardReleaseRequest): Promise<void>
  recordPendingBroadcast(req: RecordPendingBroadcastRequest): Promise<void>
  markPendingBroadcastSent(req: MarkPendingBroadcastSentRequest): Promise<void>
  cancelPendingBroadcast(req: CancelPendingBroadcastRequest): Promise<void>
  listPendingBroadcasts(opts?: ListPendingBroadcastsOptions): Promise<PendingBroadcastRecord[]>
  getReconcileCursor?(): Promise<ReconcileCursor | null>
  setReconcileCursor?(cursor: ReconcileCursor | null): Promise<void>
  settlePendingBroadcast(req: {
    signature: string
    outcome: 'confirmed' | 'failed' | 'expired'
  }): Promise<boolean>
  pruneExpiredNullifiers(currentBlockHeight: number): Promise<void>
  acquireOpenPageLock(req: OpenPageLockAcquireRequest): Promise<OpenPageLockAcquireResult>
  renewOpenPageLock(req: OpenPageLockAcquireRequest): Promise<OpenPageLockAcquireResult>
  releaseOpenPageLock(req: OpenPageLockReleaseRequest): Promise<void>
  acquireRefillLock(req: { lockKey: string; leaseId: string; ttlMs?: number }): Promise<boolean>
  releaseRefillLock(req: { lockKey: string; leaseId: string; graceTtlMs?: number }): Promise<void>
  stats(dailyBudgetLamports: string): Promise<GuardStatsResponse>
}

function utcDayKey(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 10)
}

function utcDayBoundsMs(day: string): [number, number] {
  const start = Date.parse(`${day}T00:00:00.000Z`)
  if (!Number.isFinite(start)) return [0, 0]
  return [start, start + DAY_MS]
}

export function nextUtcMidnightMs(nowMs: number): number {
  const d = new Date(nowMs)
  return Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate() + 1, 0, 0, 1)
}

function parseIpv4Octets(raw: string): [number, number, number, number] | null {
  const parts = raw.split('.')
  if (parts.length !== 4) return null
  const out: number[] = []
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null
    const n = Number(part)
    if (!Number.isInteger(n) || n < 0 || n > 255) return null
    out.push(n)
  }
  return [out[0]!, out[1]!, out[2]!, out[3]!]
}

function parseIpv6Hextets(raw: string): number[] | null {
  const doubleColonIdx = raw.indexOf('::')
  if (doubleColonIdx !== -1 && raw.indexOf('::', doubleColonIdx + 2) !== -1) return null
  const parsePart = (part: string, allowIpv4Tail: boolean): number[] | null => {
    if (part === '') return []
    const tokens = part.split(':')
    const out: number[] = []
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!
      if (allowIpv4Tail && i === tokens.length - 1 && tok.includes('.')) {
        const v4 = parseIpv4Octets(tok)
        if (!v4) return null
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3])
      } else {
        if (!/^[0-9a-f]{1,4}$/i.test(tok)) return null
        out.push(Number.parseInt(tok, 16))
      }
    }
    return out
  }
  if (doubleColonIdx === -1) {
    const groups = parsePart(raw, true)
    return groups && groups.length === 8 ? groups : null
  }
  const left = parsePart(raw.slice(0, doubleColonIdx), false)
  const right = parsePart(raw.slice(doubleColonIdx + 2), true)
  if (!left || !right) return null
  const missing = 8 - left.length - right.length
  if (missing < 1) return null
  return [...left, ...new Array<number>(missing).fill(0), ...right]
}

export function normalizeClientIpForRateLimit(rawIp: string): string {
  let s = rawIp.trim().toLowerCase()
  if (!s) return 'unknown'
  if (s.startsWith('[')) {
    const closeIdx = s.indexOf(']')
    if (closeIdx > 1) s = s.slice(1, closeIdx)
  }
  const zoneIdx = s.indexOf('%')
  if (zoneIdx !== -1) s = s.slice(0, zoneIdx)
  if (!s.includes(':')) {
    const v4 = parseIpv4Octets(s)
    return v4 ? `${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}` : s
  }
  const firstColon = s.indexOf(':')
  if (firstColon === s.lastIndexOf(':') && s.includes('.')) {
    const v4 = parseIpv4Octets(s.slice(0, firstColon))
    if (v4) return `${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}`
  }
  const hextets = parseIpv6Hextets(s)
  if (!hextets) return s
  if (
    hextets[0] === 0 &&
    hextets[1] === 0 &&
    hextets[2] === 0 &&
    hextets[3] === 0 &&
    hextets[4] === 0 &&
    hextets[5] === 0xffff
  ) {
    const a = (hextets[6]! >> 8) & 0xff
    const b = hextets[6]! & 0xff
    const c = (hextets[7]! >> 8) & 0xff
    const d = hextets[7]! & 0xff
    return `${a}.${b}.${c}.${d}`
  }
  const prefix = hextets
    .slice(0, 4)
    .map((h) => h.toString(16).padStart(4, '0'))
    .join(':')
  return `${prefix}::/64`
}

const IP_ACCOUNTING_QUANTUM_MS = 60_000
const SETTLED_SIG_QUANTUM_MS = HOUR_MS

function quantizeFloor(ms: number, quantum: number): number {
  return Math.floor(ms / quantum) * quantum
}

function quantizeCeil(ms: number, quantum: number): number {
  return Math.ceil(ms / quantum) * quantum
}

/**
 * Pure SQLite state engine backing `RelayGuard` (10 strictly unjoined tables, RAM-only UTC-day
 * CSPRNG IP salt, coarse bucketed per-IP accounting timestamps on disk, zero IP-nullifier and
 * zero IP-to-signature foreign keys or millisecond timestamp joins).
 */
export class RelayGuardCore {
  private readonly sql: SqlStorageLike
  /** Ephemeral UTC-day-keyed 32-byte random secret salts held STRICTLY in RAM (never on disk). */
  private readonly dailySalts = new Map<string, string>()
  /**
   * Ephemeral RAM-only association from broadcast signature to per-IP accounting metadata.
   * NEVER persisted to SQLite so `pending_broadcasts` on disk contains zero IP or reservation links.
   */
  private readonly ephemeralPendingMeta = new Map<
    string,
    { ipHash?: string; reservationId?: string; createdAtMs: number }
  >()
  /** Ephemeral RAM-only per-IP short cooldown timestamps (never persisted to SQLite). */
  private readonly ephemeralIpLastSponsoredMs = new Map<string, number>()
  private readonly ephemeralIpLastRevertMs = new Map<string, number>()
  private readonly ephemeralActiveRes = new Map<
    string,
    { ipHash: string; tsMs: number; expiresAtMs: number; sponsored: boolean; untrustedRisk: boolean }
  >()

  private getEphemeralActiveResMaxTs(
    ipHash: string,
    nowMs: number,
    includeSponsored: boolean,
    includeUntrustedRisk: boolean,
  ): number {
    let best = 0
    for (const r of this.ephemeralActiveRes.values()) {
      if (r.ipHash !== ipHash || r.expiresAtMs <= nowMs) continue
      if ((includeSponsored && r.sponsored) || (includeUntrustedRisk && r.untrustedRisk)) {
        if (r.tsMs > best) best = r.tsMs
      }
    }
    return best
  }
  private readonly scheduleAlarm?: (tsMs: number) => Promise<void> | void
  private scheduledAlarmAt = 0
  private txDepth = 0

  constructor(sql: SqlStorageLike, scheduleAlarm?: (tsMs: number) => Promise<void> | void) {
    if (!sql || typeof sql.exec !== 'function' || typeof sql.transaction !== 'function') {
      throw new Error(
        'RelayGuardCore requires a transactional SqlStorageLike adapter implementing both exec() and transaction().',
      )
    }
    this.sql = sql
    this.scheduleAlarm = scheduleAlarm
    this.initSchema()
  }

  private runInTransaction<T>(fn: () => T): T {
    if (this.txDepth > 0) {
      return fn()
    }
    this.txDepth += 1
    try {
      return this.sql.transaction(fn)
    } finally {
      this.txDepth -= 1
    }
  }

  private computeCallerBucketKey(callerId: string, nowMs: number): string {
    const trimmed = callerId.trim()
    return trimmed.startsWith('holdings:')
      ? `caller:h:${toHex(sha256(utf8(`audren-gateway/v1/caller-salt|${this.getOrCreateDailySaltHex(nowMs)}|${trimmed}`))).slice(0, 32)}:1m`
      : `caller:${trimmed}:1m`
  }

  private initSchema(): void {
    this.runInTransaction(() => {
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS inflight_nullifiers (
        nf_hex                  TEXT PRIMARY KEY,
        expires_at_ms           INTEGER NOT NULL,
        owner_token             TEXT NOT NULL,
        payload_hash            TEXT NOT NULL DEFAULT '',
        last_valid_block_height INTEGER NOT NULL DEFAULT 0,
        tx_signature            TEXT NOT NULL DEFAULT '',
        relayer_pubkey          TEXT NOT NULL DEFAULT '',
        tx_status               TEXT NOT NULL DEFAULT 'inflight',
        fee_mode                TEXT NOT NULL DEFAULT ''
      );

      CREATE TABLE IF NOT EXISTS open_page_locks (
        lane_key      TEXT PRIMARY KEY,
        lease_id      TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS rate_buckets (
        bucket_key      TEXT PRIMARY KEY,
        window_start_ms INTEGER NOT NULL,
        count           INTEGER NOT NULL,
        last_at_ms      INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS daily_spend (
        utc_day            TEXT PRIMARY KEY,
        sponsored_lamports TEXT NOT NULL,
        exempt_lamports    TEXT NOT NULL DEFAULT '0',
        sponsored_txs      INTEGER NOT NULL DEFAULT 0,
        self_paying_txs    INTEGER NOT NULL DEFAULT 0,
        exempt_txs         INTEGER NOT NULL DEFAULT 0,
        tx_count           INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS daily_revert_burns (
        utc_day         TEXT PRIMARY KEY,
        burned_lamports TEXT NOT NULL,
        revert_count    INTEGER NOT NULL DEFAULT 0
      );

      CREATE TABLE IF NOT EXISTS pending_reservations (
        id                 TEXT PRIMARY KEY,
        utc_day            TEXT NOT NULL,
        ip_hash            TEXT NOT NULL,
        sponsored_lamports INTEGER NOT NULL,
        exempt_lamports    INTEGER NOT NULL DEFAULT 0,
        burn_risk_lamports INTEGER NOT NULL DEFAULT 0,
        untrusted_risk     INTEGER NOT NULL DEFAULT 0,
        self_paying        INTEGER NOT NULL,
        created_at_ms      INTEGER NOT NULL,
        expires_at_ms      INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_pending_day ON pending_reservations (utc_day);
      CREATE INDEX IF NOT EXISTS idx_pending_ip ON pending_reservations (ip_hash);

      CREATE TABLE IF NOT EXISTS pending_broadcasts (
        signature               TEXT PRIMARY KEY,
        utc_day                 TEXT NOT NULL DEFAULT '',
        payer_pubkey            TEXT NOT NULL,
        op_kind                 TEXT NOT NULL,
        self_paying             INTEGER NOT NULL,
        fee_exempt              INTEGER NOT NULL DEFAULT 0,
        sponsored_lamports      INTEGER NOT NULL,
        exempt_lamports         INTEGER NOT NULL DEFAULT 0,
        burned_fee_lamports     INTEGER NOT NULL,
        last_valid_block_height INTEGER NOT NULL,
        created_at_ms           INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS settled_signatures (
        signature     TEXT PRIMARY KEY,
        settled_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS refill_locks (
        lock_key      TEXT PRIMARY KEY,
        lease_id      TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS reconcile_state (
        id                      INTEGER PRIMARY KEY CHECK (id = 1),
        created_at_ms           INTEGER NOT NULL,
        signature               TEXT NOT NULL,
        sweep_max_created_at_ms INTEGER NOT NULL DEFAULT 0
      );
    `)

    const rsCols = this.sql
      .exec('PRAGMA table_info(reconcile_state)')
      .toArray()
      .map((c) => String(c.name ?? ''))
    if (rsCols.length > 0 && !rsCols.includes('sweep_max_created_at_ms')) {
      this.sql.exec(
        'ALTER TABLE reconcile_state ADD COLUMN sweep_max_created_at_ms INTEGER NOT NULL DEFAULT 0',
      )
    }

    // Fail-closed privacy invariant: `pending_broadcasts` MUST NEVER contain IP or reservation
    // correlation columns on disk. Refuse startup rather than silently operating on a non-conforming schema.
    const pbCols = this.sql
      .exec('PRAGMA table_info(pending_broadcasts)')
      .toArray()
      .map((c) => String(c.name ?? ''))
    if (pbCols.includes('ip_hash') || pbCols.includes('reservation_id')) {
      throw new Error(
        'Non-conforming RelayGuard SQLite schema: pending_broadcasts must not contain ip_hash or reservation_id columns.',
      )
    }
    })
  }

  private maybeScheduleMidnightAlarm(nowMs: number): void {
    if (!this.scheduleAlarm) return
    const target = nextUtcMidnightMs(nowMs)
    if (this.scheduledAlarmAt === target) return
    this.scheduledAlarmAt = target
    try {
      const maybePromise = this.scheduleAlarm(target)
      if (maybePromise && typeof (maybePromise as Promise<void>).catch === 'function') {
        void (maybePromise as Promise<void>).catch(() => {
          if (this.scheduledAlarmAt === target) this.scheduledAlarmAt = 0
        })
      }
    } catch {
      if (this.scheduledAlarmAt === target) this.scheduledAlarmAt = 0
    }
  }

  private purgeStaleSalts(day: string): void {
    for (const k of this.dailySalts.keys()) {
      if (k < day) this.dailySalts.delete(k)
    }
  }

  // Privacy-by-design: the per-UTC-day IP salt is kept strictly in volatile RAM (never written
  // to SQLite disk) so an offline database snapshot cannot brute-force hashed client IPs.
  // Durable global `daily_spend` caps in SQLite still bound total operator SOL outflow across
  // Durable Object evictions/restarts.
  private getOrCreateDailySaltHex(nowMs: number): string {
    const day = utcDayKey(nowMs)
    this.purgeStaleSalts(day)
    const existing = this.dailySalts.get(day)
    if (existing && existing.length === 64) {
      this.maybeScheduleMidnightAlarm(nowMs)
      return existing
    }
    const rand = new Uint8Array(32)
    crypto.getRandomValues(rand)
    const saltHex = toHex(rand)
    this.dailySalts.set(day, saltHex)
    this.maybeScheduleMidnightAlarm(nowMs)
    return saltHex
  }

  hashClientIp(clientIp: string, nowMs = Date.now()): string {
    const saltHex = this.getOrCreateDailySaltHex(nowMs)
    const normalized = normalizeClientIpForRateLimit(clientIp || 'unknown')
    return toHex(sha256(utf8(`${IP_HASH_DOMAIN_SEP}|${saltHex}|${normalized}`))).slice(0, 32)
  }

  getActiveSaltDays(): string[] {
    return Array.from(this.dailySalts.keys())
  }

  prune(nowMs = Date.now(), currentBlockHeight?: number): void {
    const day = utcDayKey(nowMs)
    this.purgeStaleSalts(day)
    const settledCutoff = nowMs - PENDING_BROADCAST_PRUNE_AGE_MS
    const staleEphemeralSigs: string[] = []
    this.runInTransaction(() => {
      // Never delete unresolved `pending_broadcasts` purely by age before reconciliation observes a
      // terminal on-chain outcome or block-height expiry. Only age-prune `settled_signatures`.
      this.sql.exec('DELETE FROM settled_signatures WHERE settled_at_ms < ?', settledCutoff)
      // Never prune an inflight_nullifiers row whose tx_signature is still present in pending_broadcasts.
      this.sql.exec(
        "DELETE FROM inflight_nullifiers WHERE expires_at_ms < ? AND (tx_signature = '' OR tx_signature NOT IN (SELECT signature FROM pending_broadcasts))",
        nowMs,
      )
      if (
        typeof currentBlockHeight === 'number' &&
        Number.isSafeInteger(currentBlockHeight) &&
        currentBlockHeight > 0
      ) {
        this.sql.exec(
          "DELETE FROM inflight_nullifiers WHERE last_valid_block_height > 0 AND tx_status != 'confirmed' AND last_valid_block_height + ? < ? AND (tx_signature = '' OR tx_signature NOT IN (SELECT signature FROM pending_broadcasts))",
          BLOCK_HEIGHT_EXPIRY_GRACE,
          currentBlockHeight,
        )
      }
      this.sql.exec('DELETE FROM pending_reservations WHERE expires_at_ms < ?', nowMs)
      this.sql.exec('DELETE FROM open_page_locks WHERE expires_at_ms <= ?', nowMs)
      this.sql.exec('DELETE FROM refill_locks WHERE expires_at_ms <= ?', nowMs)
      this.sql.exec('DELETE FROM rate_buckets WHERE last_at_ms < ?', nowMs - DAY_MS - HOUR_MS)
      // Codex R11 #11 + R12 #20: Bound ephemeral pending-meta reconciliation to at most ONE
      // <= 64-signature SQL batch per `prune()` call (`O(1)` per submit regardless of backlog size)
      // and rotate still-pending entries to the back of the Map for fair round-robin sweeps.
      if (this.ephemeralPendingMeta.size > 0) {
        const CHUNK = 64
        const chunk: string[] = []
        for (const sig of this.ephemeralPendingMeta.keys()) {
          chunk.push(sig)
          if (chunk.length >= CHUNK) break
        }
        const stillPending = new Set<string>()
        const placeholders = chunk.map(() => '?').join(', ')
        const rows = this.sql
          .exec(
            `SELECT signature FROM pending_broadcasts WHERE signature IN (${placeholders})`,
            ...chunk,
          )
          .toArray()
        for (const r of rows) {
          stillPending.add(String(r.signature))
        }
        for (const sig of chunk) {
          if (!stillPending.has(sig)) {
            staleEphemeralSigs.push(sig)
          } else {
            const meta = this.ephemeralPendingMeta.get(sig)
            if (meta) {
              this.ephemeralPendingMeta.delete(sig)
              this.ephemeralPendingMeta.set(sig, meta)
            }
          }
        }
      }
    })
    for (const sig of staleEphemeralSigs) {
      this.ephemeralPendingMeta.delete(sig)
    }
    for (const [k, ts] of this.ephemeralIpLastSponsoredMs) {
      if (nowMs - ts > DAY_MS) this.ephemeralIpLastSponsoredMs.delete(k)
    }
    for (const [k, ts] of this.ephemeralIpLastRevertMs) {
      if (nowMs - ts > DAY_MS) this.ephemeralIpLastRevertMs.delete(k)
    }
    for (const [id, r] of this.ephemeralActiveRes) {
      if (r.expiresAtMs <= nowMs) this.ephemeralActiveRes.delete(id)
    }
  }

  pruneExpiredNullifiers(currentBlockHeight: number, nowMs = Date.now()): void {
    this.prune(nowMs, currentBlockHeight)
  }

  runUtcRolloverMaintenance(nowMs = Date.now()): void {
    this.prune(nowMs)
    this.scheduledAlarmAt = 0
    this.maybeScheduleMidnightAlarm(nowMs)
  }

  private readBucket(
    key: string,
    windowMs: number,
    nowMs: number,
  ): { count: number; windowStartMs: number; lastAtMs: number } {
    const rows = this.sql
      .exec('SELECT window_start_ms, count, last_at_ms FROM rate_buckets WHERE bucket_key = ?', key)
      .toArray()
    const row = rows[0]
    if (!row) return { count: 0, windowStartMs: 0, lastAtMs: 0 }
    const start = Number(row.window_start_ms ?? 0)
    if (nowMs - start >= windowMs) {
      return { count: 0, windowStartMs: 0, lastAtMs: Number(row.last_at_ms ?? 0) }
    }
    return {
      count: Number(row.count ?? 0),
      windowStartMs: start,
      lastAtMs: Number(row.last_at_ms ?? 0),
    }
  }

  private incrementBucket(key: string, windowMs: number, nowMs: number): number {
    // Quantize persisted per-IP bucket timestamps to coarse 1-minute boundaries so SQLite rows
    // never share a unique per-request millisecond clock with `pending_broadcasts` or `settled_signatures`.
    const bucketTs = key.startsWith('ip:')
      ? quantizeFloor(nowMs, IP_ACCOUNTING_QUANTUM_MS)
      : nowMs
    const rows = this.sql
      .exec('SELECT window_start_ms, count FROM rate_buckets WHERE bucket_key = ?', key)
      .toArray()
    const row = rows[0]
    if (!row || nowMs - Number(row.window_start_ms ?? 0) >= windowMs) {
      this.sql.exec(
        `INSERT INTO rate_buckets (bucket_key, window_start_ms, count, last_at_ms)
         VALUES (?, ?, 1, ?)
         ON CONFLICT (bucket_key) DO UPDATE SET
           window_start_ms = excluded.window_start_ms,
           count = 1,
           last_at_ms = excluded.last_at_ms`,
        key,
        bucketTs,
        bucketTs,
      )
      return 1
    }
    const next = Number(row.count ?? 0) + 1
    this.sql.exec(
      'UPDATE rate_buckets SET count = ?, last_at_ms = ? WHERE bucket_key = ?',
      next,
      bucketTs,
      key,
    )
    return next
  }

  private decrementBucket(key: string, windowMs: number, nowMs: number): void {
    const rows = this.sql
      .exec('SELECT window_start_ms, count FROM rate_buckets WHERE bucket_key = ?', key)
      .toArray()
    const row = rows[0]
    if (!row || nowMs - Number(row.window_start_ms ?? 0) >= windowMs) return
    const cur = Number(row.count ?? 0)
    const next = cur > 1 ? cur - 1 : 0
    this.sql.exec('UPDATE rate_buckets SET count = ? WHERE bucket_key = ?', next, key)
  }

  private getDailySponsoredLamports(day: string): bigint {
    const rows = this.sql
      .exec('SELECT sponsored_lamports FROM daily_spend WHERE utc_day = ?', day)
      .toArray()
    return BigInt(String(rows[0]?.sponsored_lamports ?? '0'))
  }

  private getDailyExemptLamports(day: string): bigint {
    const rows = this.sql
      .exec('SELECT exempt_lamports FROM daily_spend WHERE utc_day = ?', day)
      .toArray()
    return BigInt(String(rows[0]?.exempt_lamports ?? '0'))
  }

  private getDailyBurnedLamports(day: string): bigint {
    const rows = this.sql
      .exec('SELECT burned_lamports FROM daily_revert_burns WHERE utc_day = ?', day)
      .toArray()
    return BigInt(String(rows[0]?.burned_lamports ?? '0'))
  }

  private checkGlobalRevertBurnCircuitBreaker(params: {
    day: string
    txBurnRiskLamports: number
    maxDailyRevertBurnLamports?: number
    maxDailySponsoredLamports?: number
  }): GuardDecision | null {
    const hasExplicit =
      typeof params.maxDailyRevertBurnLamports === 'number' &&
      Number.isFinite(params.maxDailyRevertBurnLamports) &&
      params.maxDailyRevertBurnLamports >= 0
    const rawCap = hasExplicit
      ? Math.trunc(params.maxDailyRevertBurnLamports!)
      : typeof params.maxDailySponsoredLamports === 'number' &&
          Number.isFinite(params.maxDailySponsoredLamports) &&
          params.maxDailySponsoredLamports > 0
        ? Math.trunc(params.maxDailySponsoredLamports)
        : null
    if (rawCap === null) return null

    const burnedToday = Number(this.getDailyBurnedLamports(params.day))
    const [dayStartMs, dayEndMs] = utcDayBoundsMs(params.day)
    const pendingResBurnRisk = Number(
      this.sql
        .exec('SELECT COALESCE(SUM(burn_risk_lamports), 0) AS lamports FROM pending_reservations WHERE utc_day = ?', params.day)
        .one().lamports ?? 0,
    )
    const pendingBroadcastBurnRisk = Number(
      this.sql
        .exec(
          "SELECT COALESCE(SUM(burned_fee_lamports), 0) AS lamports FROM pending_broadcasts WHERE utc_day = ? OR (utc_day = '' AND created_at_ms >= ? AND created_at_ms < ?)",
          params.day,
          dayStartMs,
          dayEndMs,
        )
        .one().lamports ?? 0,
    )
    const pendingBurnRisk = pendingResBurnRisk + pendingBroadcastBurnRisk
    if (rawCap === 0) {
      if (burnedToday <= 0 && pendingBurnRisk <= 0) return null
      const exhausted = burnedToday > 0
      return {
        allowed: false,
        status: 429,
        code: 'REVERT_BURN_CIRCUIT_BREAKER',
        reason: exhausted
          ? 'Daily global on-chain revert-burn safety cap reached.'
          : 'Revert-burn safety serialization busy; retry shortly.',
        retryAfterSec: exhausted ? 3600 : 5,
      }
    }
    const txRisk =
      Number.isFinite(params.txBurnRiskLamports) && params.txBurnRiskLamports > 0
        ? Math.trunc(params.txBurnRiskLamports)
        : 0
    const exposure = burnedToday + pendingBurnRisk
    if (burnedToday >= rawCap || (txRisk === 0 ? exposure >= rawCap : exposure + txRisk > rawCap)) {
      const exhausted = burnedToday >= rawCap
      return {
        allowed: false,
        status: 429,
        code: 'REVERT_BURN_CIRCUIT_BREAKER',
        reason: exhausted
          ? 'Daily global on-chain revert-burn safety cap reached.'
          : 'Revert-burn safety budget reserved by in-flight transactions; retry shortly.',
        retryAfterSec: exhausted ? 3600 : 5,
      }
    }
    return null
  }

  private checkPerIpRevertBurnLimits(params: {
    ipHash: string
    nowMs: number
    includePendingBurnRisk: boolean
    hasUntrustedCpiTarget?: boolean
    limits: {
      ipCooldownSec: number
      ipMaxSponsoredPerHour: number
      ipMaxSponsoredPerDay: number
    }
  }): { denied: GuardDecision | null; revertBurnsDay: number } {
    const { ipHash, nowMs, includePendingBurnRisk, hasUntrustedCpiTarget, limits } = params
    const rev1h = this.readBucket(`ip:${ipHash}:revert_1h`, HOUR_MS, nowMs)
    const rev24h = this.readBucket(`ip:${ipHash}:revert_24h`, DAY_MS, nowMs)
    const isBurnRiskCaller = hasUntrustedCpiTarget === true || rev24h.count > 0
    const checkPending = includePendingBurnRisk || isBurnRiskCaller

    if (limits.ipCooldownSec > 0) {
      const pendingLastTs = checkPending
        ? Number(
            this.sql
              .exec(
                isBurnRiskCaller
                  ? 'SELECT MAX(created_at_ms) AS ts FROM pending_reservations WHERE ip_hash = ? AND (self_paying = 0 OR untrusted_risk = 1)'
                  : 'SELECT MAX(created_at_ms) AS ts FROM pending_reservations WHERE ip_hash = ? AND untrusted_risk = 1',
                ipHash,
              )
              .toArray()[0]?.ts ?? 0,
          )
        : 0
      const ephemeralRevertTs = this.ephemeralIpLastRevertMs.get(ipHash) ?? 0
      const ephemeralResTs = checkPending
        ? this.getEphemeralActiveResMaxTs(ipHash, nowMs, isBurnRiskCaller, true)
        : 0
      const lastTs = Math.max(rev24h.lastAtMs, pendingLastTs, ephemeralRevertTs, ephemeralResTs)
      const cooldownMs = limits.ipCooldownSec * 1000
      if (lastTs > 0 && nowMs - lastTs < cooldownMs) {
        const waitSec = Math.max(1, Math.ceil((cooldownMs - (nowMs - lastTs)) / 1000))
        return {
          denied: {
            allowed: false,
            status: 429,
            code: 'RATE_LIMITED',
            reason: `Please wait ${waitSec}s before retrying.`,
            retryAfterSec: waitSec,
          },
          revertBurnsDay: rev24h.count,
        }
      }
    }

    const pendingHour = checkPending
      ? Number(
          this.sql
            .exec(
              isBurnRiskCaller
                ? 'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND (self_paying = 0 OR untrusted_risk = 1) AND created_at_ms >= ?'
                : 'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND untrusted_risk = 1 AND created_at_ms >= ?',
              ipHash,
              nowMs - HOUR_MS,
            )
            .one().cnt ?? 0,
        )
      : 0
    const maxRevertHour = Math.max(1, limits.ipMaxSponsoredPerHour)
    if (rev1h.count + pendingHour >= maxRevertHour) {
      return {
        denied: {
          allowed: false,
          status: 429,
          code: 'RATE_LIMITED',
          reason: 'Hourly failed-transaction burn limit reached for this IP.',
          retryAfterSec: 600,
        },
        revertBurnsDay: rev24h.count,
      }
    }

    const pendingDay = checkPending
      ? Number(
          this.sql
            .exec(
              isBurnRiskCaller
                ? 'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND (self_paying = 0 OR untrusted_risk = 1) AND created_at_ms >= ?'
                : 'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND untrusted_risk = 1 AND created_at_ms >= ?',
              ipHash,
              nowMs - DAY_MS,
            )
            .one().cnt ?? 0,
        )
      : 0
    const totalDay = rev24h.count + pendingDay
    const maxRevertDay = Math.max(1, limits.ipMaxSponsoredPerDay)
    if (totalDay >= maxRevertDay) {
      return {
        denied: {
          allowed: false,
          status: 429,
          code: 'RATE_LIMITED',
          reason: 'Daily failed-transaction burn limit reached for this IP.',
          retryAfterSec: 3600,
        },
        revertBurnsDay: totalDay,
      }
    }

    return { denied: null, revertBurnsDay: totalDay }
  }

  begin(req: GuardBeginRequest, nowMs = Date.now()): GuardDecision {
    return this.runInTransaction(() => {
    this.prune(nowMs, req.currentBlockHeight)
    const ipHash = req.ipHash ?? this.hashClientIp(req.clientIp ?? 'unknown', nowMs)

    const seenInReq = new Set<string>()
    const existingRows: Array<Record<string, unknown>> = []
    for (const nf of req.nullifiers) {
      if (seenInReq.has(nf)) {
        return {
          allowed: false,
          ipHash,
          status: 400,
          code: 'DUPLICATE_NULLIFIER',
          reason: 'Duplicate nullifier detected within submitted batch.',
        }
      }
      seenInReq.add(nf)
      const existing = this.sql
        .exec(
          'SELECT nf_hex, payload_hash, tx_signature, relayer_pubkey, tx_status, fee_mode FROM inflight_nullifiers WHERE nf_hex = ?',
          nf,
        )
        .toArray()
      if (existing.length > 0) {
        existingRows.push(existing[0]!)
      }
    }

    if (existingRows.length > 0) {
      // Deterministic idempotent retry: ONLY replay if EVERY submitted nullifier matches
      // the exact same canonical client payload hash AND shares the exact same broadcast/confirmed tx.
      const reqHash = typeof req.payloadHash === 'string' && req.payloadHash.length === 64
        ? req.payloadHash
        : ''
      if (reqHash && existingRows.length === req.nullifiers.length) {
        const firstSig = String(existingRows[0]?.tx_signature ?? '')
        const firstPayer = String(existingRows[0]?.relayer_pubkey ?? '')
        const firstStatus = String(existingRows[0]?.tx_status ?? '')
        const firstFeeModeRaw = String(existingRows[0]?.fee_mode ?? '')
        const firstFeeMode =
          firstFeeModeRaw === 'sponsored' ||
          firstFeeModeRaw === 'self_paying' ||
          firstFeeModeRaw === 'exempt'
            ? firstFeeModeRaw
            : undefined
        const statusReplayable = firstStatus === 'broadcast' || firstStatus === 'confirmed'
        const allMatch =
          statusReplayable &&
          firstSig.length > 0 &&
          firstPayer.length > 0 &&
          existingRows.every((r) => {
            const rowHash = String(r.payload_hash ?? '')
            return (
              rowHash.length === 64 &&
              timingSafeEqualStr(rowHash, reqHash) &&
              String(r.tx_signature ?? '') === firstSig &&
              String(r.relayer_pubkey ?? '') === firstPayer &&
              String(r.tx_status ?? '') === firstStatus
            )
          })
        if (allMatch) {
          const replay1m = this.readBucket(`ip:${ipHash}:replay_1m`, MINUTE_MS, nowMs)
          if (replay1m.count >= REPLAY_PER_IP_PER_MIN) {
            return {
              allowed: false,
              ipHash,
              status: 429,
              code: 'RATE_LIMITED',
              reason: 'Too many idempotent replay lookups from this IP. Please wait before retrying.',
              retryAfterSec: 30,
            }
          }
          this.incrementBucket(`ip:${ipHash}:replay_1m`, MINUTE_MS, nowMs)
          return {
            allowed: false,
            ipHash,
            status: firstStatus === 'confirmed' ? 200 : 202,
            code: 'IDEMPOTENT_REPLAY',
            idempotentReplay: {
              status: firstStatus === 'confirmed' ? 'confirmed' : 'sent_unconfirmed',
              signature: firstSig,
              relayerPubkey: firstPayer,
              ...(firstFeeMode ? { feeMode: firstFeeMode } : {}),
            },
          }
        }
      }
      return {
        allowed: false,
        ipHash,
        status: 409,
        code: 'NULLIFIER_IN_FLIGHT',
        reason: 'This private note nullifier is already being submitted to Solana.',
        retryAfterSec: 5,
      }
    }

    const fail1h = this.readBucket(`ip:${ipHash}:fail_1h`, HOUR_MS, nowMs)
    if (fail1h.count >= FAILED_SIM_PER_IP_PER_HOUR) {
      return {
        allowed: false,
        ipHash,
        status: 429,
        code: 'RATE_LIMITED',
        reason: 'Too many invalid attempts from this IP. Please retry later.',
        retryAfterSec: 300,
      }
    }

    const policyThrottle1m = this.readBucket(`ip:${ipHash}:policy_throttle_1m`, MINUTE_MS, nowMs)
    if (policyThrottle1m.count >= POLICY_THROTTLE_PER_IP_PER_MIN) {
      return {
        allowed: false,
        ipHash,
        status: 429,
        code: 'RATE_LIMITED',
        reason: 'Too many policy-throttled requests from this IP. Please wait before retrying.',
        retryAfterSec: 15,
      }
    }

    let hasRecentRevert = false
    if (req.limits) {
      const globalBreaker = this.checkGlobalRevertBurnCircuitBreaker({
        day: utcDayKey(nowMs),
        txBurnRiskLamports: 0,
        maxDailyRevertBurnLamports: req.limits.maxDailyRevertBurnLamports,
        maxDailySponsoredLamports: req.limits.maxDailySponsoredLamports,
      })
      if (globalBreaker) return { ...globalBreaker, ipHash }

      const revCheck = this.checkPerIpRevertBurnLimits({
        ipHash,
        nowMs,
        includePendingBurnRisk: req.hasUntrustedCpiTarget === true,
        hasUntrustedCpiTarget: req.hasUntrustedCpiTarget,
        limits: req.limits,
      })
      if (revCheck.denied) return { ...revCheck.denied, ipHash }
      hasRecentRevert = revCheck.revertBurnsDay > 0
    }

    // Check and charge per-caller quota only AFTER cheap duplicate/in-flight/breaker checks pass
    // so duplicate or already-blocked submissions never burn legitimate caller quota.
    let callerKeyToCharge: string | null = null
    if (req.callerId && req.callerRateLimitPerMin && req.callerRateLimitPerMin > 0) {
      // Salt proof-bound `holdings:` keys with the ephemeral RAM-only daily secret so zero
      // linkable nullifier hashes ever touch SQLite disk while staying cross-isolate deterministic.
      const callerKey = this.computeCallerBucketKey(req.callerId, nowMs)
      const cur = this.readBucket(callerKey, MINUTE_MS, nowMs)
      if (cur.count >= req.callerRateLimitPerMin) {
        return {
          allowed: false,
          ipHash,
          status: 429,
          code: 'RATE_LIMITED',
          reason: 'Per-caller rate limit exceeded.',
          retryAfterSec: 60,
        }
      }
      callerKeyToCharge = callerKey
    }

    const activeSelfPay = Number(
      this.sql
        .exec(
          'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND self_paying = 1',
          ipHash,
        )
        .one().cnt ?? 0,
    )

    if (callerKeyToCharge) {
      this.incrementBucket(callerKeyToCharge, MINUTE_MS, nowMs)
    }

    const expiresAtMs = nowMs + INFLIGHT_NULLIFIER_TTL_MS
    const lockOwner = crypto.randomUUID()
    const payloadHash = typeof req.payloadHash === 'string' ? req.payloadHash : ''
    for (const nf of req.nullifiers) {
      this.sql.exec(
        "INSERT OR REPLACE INTO inflight_nullifiers (nf_hex, expires_at_ms, owner_token, payload_hash, last_valid_block_height, tx_signature, relayer_pubkey, tx_status) VALUES (?, ?, ?, ?, 0, '', '', 'inflight')",
        nf,
        expiresAtMs,
        lockOwner,
        payloadHash,
      )
    }

    return {
      allowed: true,
      ipHash,
      lockOwner,
      ...(callerKeyToCharge ? { callerBucketKey: callerKeyToCharge } : {}),
      hasRecentRevert,
      hasActiveSelfPay: activeSelfPay > 0,
    }
    })
  }

  authorizeSpend(req: GuardAuthorizeRequest, nowMs = Date.now()): GuardDecision {
    return this.runInTransaction(() => {
    const day = utcDayKey(nowMs)
    this.prune(nowMs)

    const deny = (decision: GuardDecision): GuardDecision => {
      for (const nf of req.nullifiers) {
        if (req.lockOwner) {
          this.sql.exec(
            'DELETE FROM inflight_nullifiers WHERE nf_hex = ? AND owner_token = ?',
            nf,
            req.lockOwner,
          )
        } else {
          this.sql.exec('DELETE FROM inflight_nullifiers WHERE nf_hex = ?', nf)
        }
      }
      return decision
    }

    // TOCTOU contested/expired lockOwner 409 check (fail closed if row missing OR stolen)
    if (req.lockOwner) {
      for (const nf of req.nullifiers) {
        const rows = this.sql
          .exec('SELECT owner_token FROM inflight_nullifiers WHERE nf_hex = ?', nf)
          .toArray()
        const existingOwner = rows.length > 0 ? String(rows[0]?.owner_token ?? '') : ''
        if (rows.length === 0 || existingOwner !== req.lockOwner) {
          return deny({
            allowed: false,
            status: 409,
            code: 'NULLIFIER_IN_FLIGHT',
            reason: 'This private note nullifier lock expired or is contested; retry.',
            retryAfterSec: 5,
          })
        }
      }
    }

    const refreshAuthorizedNullifiers = () => {
      const expiresAtMs = nowMs + AUTHORIZED_RESERVATION_TTL_MS
      const ownerToken = req.lockOwner ?? ''
      for (const nf of req.nullifiers) {
        if (req.lockOwner) {
          this.sql.exec(
            'UPDATE inflight_nullifiers SET expires_at_ms = MAX(expires_at_ms, ?) WHERE nf_hex = ? AND owner_token = ?',
            expiresAtMs,
            nf,
            ownerToken,
          )
        } else {
          this.sql.exec(
            "INSERT OR IGNORE INTO inflight_nullifiers (nf_hex, expires_at_ms, owner_token, payload_hash, last_valid_block_height, tx_signature, relayer_pubkey, tx_status) VALUES (?, ?, ?, '', 0, '', '', 'inflight')",
            nf,
            expiresAtMs,
            ownerToken,
          )
          this.sql.exec(
            'UPDATE inflight_nullifiers SET expires_at_ms = MAX(expires_at_ms, ?) WHERE nf_hex = ?',
            expiresAtMs,
            nf,
          )
        }
      }
    }

    const txBurnRiskLamports =
      typeof req.maxRevertBurnLamports === 'number' &&
      Number.isFinite(req.maxRevertBurnLamports) &&
      req.maxRevertBurnLamports > 0
        ? Math.trunc(req.maxRevertBurnLamports)
        : 0

    // Self-paying OR authenticated fee-exempt callers (never bypass sponsored limits simply because sponsoredLamports <= 0)
    if (req.selfPaying || req.feeExempt) {
      if (!req.feeExempt) {
        const activeSelf = Number(
          this.sql
            .exec(
              'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND self_paying = 1',
              req.ipHash,
            )
            .one().cnt ?? 0,
        )
        if (activeSelf >= MAX_CONCURRENT_SELF_PAY_PER_IP) {
          return deny({
            allowed: false,
            status: 429,
            code: 'RATE_LIMITED',
            reason: `At most ${MAX_CONCURRENT_SELF_PAY_PER_IP} concurrent in-flight transactions per IP.`,
            retryAfterSec: 5,
          })
        }

        const self10m = this.readBucket(`ip:${req.ipHash}:selfpay_10m`, TEN_MIN_MS, nowMs)
        const pendingSelf = Number(
          this.sql
            .exec(
              'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND self_paying = 1 AND created_at_ms >= ?',
              req.ipHash,
              nowMs - TEN_MIN_MS,
            )
            .one().cnt ?? 0,
        )
        if (self10m.count + pendingSelf >= req.limits.selfPayPerIpPer10m) {
          return deny({
            allowed: false,
            status: 429,
            code: 'RATE_LIMITED',
            reason: `Self-paying burst limit (${req.limits.selfPayPerIpPer10m}/10m) reached for this IP.`,
            retryAfterSec: 60,
          })
        }
      }

      const revCheck = this.checkPerIpRevertBurnLimits({
        ipHash: req.ipHash,
        nowMs,
        includePendingBurnRisk: true,
        hasUntrustedCpiTarget: req.hasUntrustedCpiTarget,
        limits: req.limits,
      })
      if (revCheck.denied) return deny(revCheck.denied)

      const isUntrustedRisk = revCheck.revertBurnsDay > 0 || req.hasUntrustedCpiTarget === true
      const effectiveBurnRiskLamports =
        txBurnRiskLamports > 0 ? txBurnRiskLamports : isUntrustedRisk ? 10_000 : 0

      // Self-paying & exempt traffic NEVER consumes or collides with `daily_spend`
      // (`maxDailySponsoredLamports`); burn risk is bounded strictly by `daily_revert_burns`
      // (`maxDailyRevertBurnLamports`) and per-IP `untrusted_risk` throttling.
      const globalBreaker = this.checkGlobalRevertBurnCircuitBreaker({
        day,
        txBurnRiskLamports: effectiveBurnRiskLamports,
        maxDailyRevertBurnLamports: req.limits.maxDailyRevertBurnLamports,
        maxDailySponsoredLamports: req.limits.maxDailySponsoredLamports,
      })
      if (globalBreaker) return deny(globalBreaker)

      const exemptLamports =
        req.feeExempt &&
        typeof req.exemptLamports === 'number' &&
        Number.isFinite(req.exemptLamports) &&
        req.exemptLamports > 0
          ? Math.trunc(req.exemptLamports)
          : 0
      const hasMaxDailyExemptCap =
        req.limits.maxDailyExemptLamports !== undefined &&
        Number.isFinite(req.limits.maxDailyExemptLamports) &&
        req.limits.maxDailyExemptLamports >= 0
      const maxDailyExemptLamports = hasMaxDailyExemptCap
        ? Math.trunc(req.limits.maxDailyExemptLamports!)
        : 0
      if (req.feeExempt && hasMaxDailyExemptCap && exemptLamports > 0) {
        const spentExempt = Number(this.getDailyExemptLamports(day))
        const [dayStartMs, dayEndMs] = utcDayBoundsMs(day)
        const pendingResExempt = Number(
          this.sql
            .exec(
              'SELECT COALESCE(SUM(exempt_lamports), 0) AS lamports FROM pending_reservations WHERE utc_day = ?',
              day,
            )
            .one().lamports ?? 0,
        )
        const pendingBroadcastExempt = Number(
          this.sql
            .exec(
              "SELECT COALESCE(SUM(exempt_lamports), 0) AS lamports FROM pending_broadcasts WHERE fee_exempt = 1 AND (utc_day = ? OR (utc_day = '' AND created_at_ms >= ? AND created_at_ms < ?))",
              day,
              dayStartMs,
              dayEndMs,
            )
            .one().lamports ?? 0,
        )
        const pendingExempt = pendingResExempt + pendingBroadcastExempt
        if (spentExempt + pendingExempt + exemptLamports > maxDailyExemptLamports) {
          return deny({
            allowed: false,
            status: 429,
            code: 'RATE_LIMITED',
            reason: 'Daily fee-exempt gateway SOL budget cap reached; try again after UTC midnight.',
            retryAfterSec: 3600,
          })
        }
      }

      // Use self_paying = 2 for feeExempt so backend/offchain exempt traffic NEVER sets
      // hasActiveSelfPay (which clamps priority fees to 5,000 lamports) or counts against
      // non-exempt NAT peers' self-pay concurrency / burst counters (self_paying = 1).
      const reservationKind = req.feeExempt ? 2 : 1
      const reservationId = crypto.randomUUID()
      const resCreatedBucket = quantizeFloor(nowMs, IP_ACCOUNTING_QUANTUM_MS)
      const resExpiresBucket = quantizeCeil(
        nowMs + AUTHORIZED_RESERVATION_TTL_MS,
        IP_ACCOUNTING_QUANTUM_MS,
      )
      this.sql.exec(
        'INSERT INTO pending_reservations (id, utc_day, ip_hash, sponsored_lamports, exempt_lamports, burn_risk_lamports, untrusted_risk, self_paying, created_at_ms, expires_at_ms) VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?)',
        reservationId,
        day,
        req.ipHash,
        exemptLamports,
        effectiveBurnRiskLamports,
        isUntrustedRisk ? 1 : 0,
        reservationKind,
        resCreatedBucket,
        resExpiresBucket,
      )
      if (isUntrustedRisk && req.ipHash) {
        this.ephemeralActiveRes.set(reservationId, {
          ipHash: req.ipHash,
          tsMs: nowMs,
          expiresAtMs: resExpiresBucket,
          sponsored: false,
          untrustedRisk: true,
        })
      }
      refreshAuthorizedNullifiers()
      return { allowed: true, reservationId }
    }

    // Sponsored path
    const spentToday = Number(this.getDailySponsoredLamports(day))
    const [dayStartMs, dayEndMs] = utcDayBoundsMs(day)
    const pendingResToday = Number(
      this.sql
        .exec(
          'SELECT COALESCE(SUM(sponsored_lamports), 0) AS lamports FROM pending_reservations WHERE utc_day = ?',
          day,
        )
        .one().lamports ?? 0,
    )
    const pendingBroadcastToday = Number(
      this.sql
        .exec(
          "SELECT COALESCE(SUM(sponsored_lamports), 0) AS lamports FROM pending_broadcasts WHERE self_paying = 0 AND fee_exempt = 0 AND (utc_day = ? OR (utc_day = '' AND created_at_ms >= ? AND created_at_ms < ?))",
          day,
          dayStartMs,
          dayEndMs,
        )
        .one().lamports ?? 0,
    )
    const pendingToday = pendingResToday + pendingBroadcastToday
    if (spentToday + pendingToday + req.sponsoredLamports > req.limits.maxDailySponsoredLamports) {
      return deny({
        allowed: false,
        status: 429,
        code: 'RATE_LIMITED',
        reason: 'Daily sponsored gateway budget reached; try again after UTC midnight.',
        retryAfterSec: 3600,
      })
    }

    const sub1h = this.readBucket(`ip:${req.ipHash}:subsidy_1h`, HOUR_MS, nowMs)
    const sub24h = this.readBucket(`ip:${req.ipHash}:subsidy_24h`, DAY_MS, nowMs)

    if (req.limits.ipCooldownSec > 0) {
      const pendingLastTs = Number(
        this.sql
          .exec(
            'SELECT MAX(created_at_ms) AS ts FROM pending_reservations WHERE ip_hash = ? AND (self_paying = 0 OR untrusted_risk = 1)',
            req.ipHash,
          )
          .toArray()[0]?.ts ?? 0,
      )
      const ephemeralSponsoredTs = this.ephemeralIpLastSponsoredMs.get(req.ipHash) ?? 0
      const ephemeralResTs = this.getEphemeralActiveResMaxTs(req.ipHash, nowMs, true, true)
      const lastTs = Math.max(sub24h.lastAtMs, pendingLastTs, ephemeralSponsoredTs, ephemeralResTs)
      const cooldownMs = req.limits.ipCooldownSec * 1000
      if (lastTs > 0 && nowMs - lastTs < cooldownMs) {
        const waitSec = Math.max(1, Math.ceil((cooldownMs - (nowMs - lastTs)) / 1000))
        return deny({
          allowed: false,
          status: 429,
          code: 'RATE_LIMITED',
          reason: `Please wait ${waitSec}s between sponsored transactions.`,
          retryAfterSec: waitSec,
        })
      }
    }

    const pendingHour = Number(
      this.sql
        .exec(
          'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND (self_paying = 0 OR untrusted_risk = 1) AND created_at_ms >= ?',
          req.ipHash,
          nowMs - HOUR_MS,
        )
        .one().cnt ?? 0,
    )
    if (sub1h.count + pendingHour >= req.limits.ipMaxSponsoredPerHour) {
      return deny({
        allowed: false,
        status: 429,
        code: 'RATE_LIMITED',
        reason: `Hourly sponsored transaction limit (${req.limits.ipMaxSponsoredPerHour}/hr) reached for this IP.`,
        retryAfterSec: 600,
      })
    }

    const pendingDay = Number(
      this.sql
        .exec(
          'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND (self_paying = 0 OR untrusted_risk = 1) AND created_at_ms >= ?',
          req.ipHash,
          nowMs - DAY_MS,
        )
        .one().cnt ?? 0,
    )
    if (sub24h.count + pendingDay >= req.limits.ipMaxSponsoredPerDay) {
      return deny({
        allowed: false,
        status: 429,
        code: 'RATE_LIMITED',
        reason: `Daily sponsored transaction limit (${req.limits.ipMaxSponsoredPerDay}/day) reached for this IP.`,
        retryAfterSec: 3600,
      })
    }

    const globalBreaker = this.checkGlobalRevertBurnCircuitBreaker({
      day,
      txBurnRiskLamports,
      maxDailyRevertBurnLamports: req.limits.maxDailyRevertBurnLamports,
      maxDailySponsoredLamports: req.limits.maxDailySponsoredLamports,
    })
    if (globalBreaker) return deny(globalBreaker)

    const reservationId = crypto.randomUUID()
    const resCreatedBucket = quantizeFloor(nowMs, IP_ACCOUNTING_QUANTUM_MS)
    const resExpiresBucket = quantizeCeil(
      nowMs + AUTHORIZED_RESERVATION_TTL_MS,
      IP_ACCOUNTING_QUANTUM_MS,
    )
    this.sql.exec(
      'INSERT INTO pending_reservations (id, utc_day, ip_hash, sponsored_lamports, burn_risk_lamports, untrusted_risk, self_paying, created_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)',
      reservationId,
      day,
      req.ipHash,
      req.sponsoredLamports,
      txBurnRiskLamports,
      req.hasUntrustedCpiTarget ? 1 : 0,
      resCreatedBucket,
      resExpiresBucket,
    )
    if (req.ipHash) {
      this.ephemeralActiveRes.set(reservationId, {
        ipHash: req.ipHash,
        tsMs: nowMs,
        expiresAtMs: resExpiresBucket,
        sponsored: true,
        untrustedRisk: Boolean(req.hasUntrustedCpiTarget),
      })
    }
    refreshAuthorizedNullifiers()
    return { allowed: true, reservationId }
    })
  }

  /**
   * Read-only pre-flight check used by hybrid `/v1/fee-quote` to detect whether the daily
   * sponsored budget or per-IP sponsorship caps currently have headroom before quoting a
   * zero-fee micro-subsidy. Never mutates SQLite state.
   */
  checkSponsorEligibility(req: GuardSponsorCheckRequest, nowMs = Date.now()): GuardSponsorEligibility {
    const day = utcDayKey(nowMs)
    const ipHash = req.ipHash || this.hashClientIp(req.clientIp || 'unknown', nowMs)
    const spentToday = Number(this.getDailySponsoredLamports(day))
    const [dayStartMs, dayEndMs] = utcDayBoundsMs(day)
    const pendingResToday = Number(
      this.sql
        .exec(
          'SELECT COALESCE(SUM(sponsored_lamports), 0) AS lamports FROM pending_reservations WHERE utc_day = ? AND expires_at_ms > ?',
          day,
          nowMs,
        )
        .one().lamports ?? 0,
    )
    const pendingBroadcastToday = Number(
      this.sql
        .exec(
          "SELECT COALESCE(SUM(sponsored_lamports), 0) AS lamports FROM pending_broadcasts WHERE self_paying = 0 AND fee_exempt = 0 AND (utc_day = ? OR (utc_day = '' AND created_at_ms >= ? AND created_at_ms < ?))",
          day,
          dayStartMs,
          dayEndMs,
        )
        .one().lamports ?? 0,
    )
    const pendingToday = pendingResToday + pendingBroadcastToday
    if (spentToday + pendingToday + req.sponsoredLamports > req.limits.maxDailySponsoredLamports) {
      return {
        eligible: false,
        reason: 'Daily sponsored gateway budget reached; self-paying fee quoted.',
        retryAfterSec: Math.max(60, Math.ceil((dayEndMs - nowMs) / 1000)),
      }
    }

    const sub1h = this.readBucket(`ip:${ipHash}:subsidy_1h`, HOUR_MS, nowMs)
    const sub24h = this.readBucket(`ip:${ipHash}:subsidy_24h`, DAY_MS, nowMs)

    if (req.limits.ipCooldownSec > 0) {
      const pendingLastTs = Number(
        this.sql
          .exec(
            'SELECT MAX(created_at_ms) AS ts FROM pending_reservations WHERE ip_hash = ? AND (self_paying = 0 OR untrusted_risk = 1) AND expires_at_ms > ?',
            ipHash,
            nowMs,
          )
          .toArray()[0]?.ts ?? 0,
      )
      const ephemeralSponsoredTs = this.ephemeralIpLastSponsoredMs.get(ipHash) ?? 0
      const ephemeralResTs = this.getEphemeralActiveResMaxTs(ipHash, nowMs, true, true)
      const lastTs = Math.max(sub24h.lastAtMs, pendingLastTs, ephemeralSponsoredTs, ephemeralResTs)
      const cooldownMs = req.limits.ipCooldownSec * 1000
      if (lastTs > 0 && nowMs - lastTs < cooldownMs) {
        return {
          eligible: false,
          reason: 'Sponsored cooldown active; self-paying fee quoted.',
          retryAfterSec: Math.max(1, Math.ceil((cooldownMs - (nowMs - lastTs)) / 1000)),
        }
      }
    }

    const pendingHourRow = this.sql
      .exec(
        'SELECT COUNT(*) AS cnt, MIN(expires_at_ms) AS earliest_exp FROM pending_reservations WHERE ip_hash = ? AND (self_paying = 0 OR untrusted_risk = 1) AND created_at_ms >= ? AND expires_at_ms > ?',
        ipHash,
        quantizeFloor(nowMs - HOUR_MS, IP_ACCOUNTING_QUANTUM_MS),
        nowMs,
      )
      .one()
    const pendingHour = Number(pendingHourRow.cnt ?? 0)
    if (sub1h.count + pendingHour >= req.limits.ipMaxSponsoredPerHour) {
      const earliestPendingExp = Number(pendingHourRow.earliest_exp ?? 0)
      const bucketReleaseMs =
        sub1h.count > 0 && sub1h.windowStartMs > 0
          ? sub1h.windowStartMs + HOUR_MS
          : Number.POSITIVE_INFINITY
      const pendingReleaseMs =
        pendingHour > 0 && earliestPendingExp > nowMs
          ? earliestPendingExp
          : Number.POSITIVE_INFINITY
      const nextReleaseMs = Math.min(bucketReleaseMs, pendingReleaseMs)
      const delayMs = Number.isFinite(nextReleaseMs) ? Math.max(1_000, nextReleaseMs - nowMs) : HOUR_MS
      return {
        eligible: false,
        reason: 'Hourly sponsored IP cap reached; self-paying fee quoted.',
        retryAfterSec: Math.max(1, Math.ceil(delayMs / 1000)),
      }
    }

    const pendingDay = Number(
      this.sql
        .exec(
          'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND (self_paying = 0 OR untrusted_risk = 1) AND created_at_ms >= ? AND expires_at_ms > ?',
          ipHash,
          nowMs - DAY_MS,
          nowMs,
        )
        .one().cnt ?? 0,
    )
    if (sub24h.count + pendingDay >= req.limits.ipMaxSponsoredPerDay) {
      return {
        eligible: false,
        reason: 'Daily sponsored IP cap reached; self-paying fee quoted.',
      }
    }

    return { eligible: true }
  }

  commit(req: GuardCommitRequest, nowMs = Date.now()): void {
    const sigKey = typeof req.signature === 'string' && req.signature.length > 0 ? req.signature : ''
    this.runInTransaction(() => {
      let day =
        typeof req.accountingDay === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(req.accountingDay)
          ? req.accountingDay
          : ''
      if (sigKey && !day) {
        const pbRows = this.sql
          .exec('SELECT utc_day, created_at_ms FROM pending_broadcasts WHERE signature = ?', sigKey)
          .toArray()
        if (pbRows.length > 0) {
          const rowDay = String(pbRows[0]?.utc_day ?? '')
          day = /^\d{4}-\d{2}-\d{2}$/.test(rowDay)
            ? rowDay
            : utcDayKey(Number(pbRows[0]?.created_at_ms ?? nowMs))
        }
      }
      if (req.reservationId) {
        if (!day) {
          const resRows = this.sql
            .exec('SELECT utc_day FROM pending_reservations WHERE id = ?', req.reservationId)
            .toArray()
          const resDay = String(resRows[0]?.utc_day ?? '')
          if (/^\d{4}-\d{2}-\d{2}$/.test(resDay)) day = resDay
        }
        this.sql.exec('DELETE FROM pending_reservations WHERE id = ?', req.reservationId)
        this.ephemeralActiveRes.delete(req.reservationId)
      }
      if (!day) day = utcDayKey(nowMs)
      const isFailed = req.recordFailure === true
      const isExempt = !isFailed && req.feeExempt === true
      const isSelf = !isFailed && !isExempt && req.selfPaying
      const isSponsored = !isFailed && !isExempt && !isSelf
      const rawLamports =
        Number.isFinite(req.sponsoredLamports) && req.sponsoredLamports > 0
          ? BigInt(Math.trunc(req.sponsoredLamports))
          : 0n
      const burnLamports = isFailed ? rawLamports : 0n
      const sponsoredSpend = isSponsored ? rawLamports : 0n

      let alreadySettled = false
      if (sigKey) {
        const settledRows = this.sql
          .exec('SELECT 1 AS ok FROM settled_signatures WHERE signature = ?', sigKey)
          .toArray()
        alreadySettled = settledRows.length > 0
      }

      // Post daily accounting & rate buckets BEFORE inserting `settled_signatures` and deleting
      // `pending_broadcasts` so even a non-transactional custom `SqlStorageLike` adapter can never
      // lose a settled spend on crash (fails safe by replaying rather than dropping accounting).
      if (!alreadySettled) {
        const hasIpHash = typeof req.ipHash === 'string' && req.ipHash.length > 0
        if (isFailed) {
          if (hasIpHash) {
            this.incrementBucket(`ip:${req.ipHash}:fail_1h`, HOUR_MS, nowMs)
          }
          if (burnLamports > 0n) {
            if (hasIpHash) {
              this.incrementBucket(`ip:${req.ipHash}:revert_1h`, HOUR_MS, nowMs)
              this.incrementBucket(`ip:${req.ipHash}:revert_24h`, DAY_MS, nowMs)
              this.ephemeralIpLastRevertMs.set(req.ipHash!, nowMs)
            }
            const prevBurn = this.getDailyBurnedLamports(day)
            this.sql.exec(
              `INSERT INTO daily_revert_burns (utc_day, burned_lamports, revert_count)
               VALUES (?, ?, 1)
               ON CONFLICT (utc_day) DO UPDATE SET
                 burned_lamports = ?,
                 revert_count = revert_count + 1`,
              day,
              burnLamports.toString(),
              (prevBurn + burnLamports).toString(),
            )
          }
        } else if (isSelf) {
          if (hasIpHash) {
            this.incrementBucket(`ip:${req.ipHash}:selfpay_10m`, TEN_MIN_MS, nowMs)
          }
        } else if (isSponsored) {
          if (hasIpHash) {
            this.incrementBucket(`ip:${req.ipHash}:subsidy_1h`, HOUR_MS, nowMs)
            this.incrementBucket(`ip:${req.ipHash}:subsidy_24h`, DAY_MS, nowMs)
            this.ephemeralIpLastSponsoredMs.set(req.ipHash!, nowMs)
          }
        }

        const prevSponsored = this.getDailySponsoredLamports(day)
        const nextSponsored = (prevSponsored + sponsoredSpend).toString()
        const exemptSpend =
          isExempt &&
          typeof req.exemptLamports === 'number' &&
          Number.isFinite(req.exemptLamports) &&
          req.exemptLamports > 0
            ? BigInt(Math.trunc(req.exemptLamports))
            : 0n
        const prevExempt = this.getDailyExemptLamports(day)
        const nextExempt = (prevExempt + exemptSpend).toString()
        this.sql.exec(
          `INSERT INTO daily_spend (utc_day, sponsored_lamports, exempt_lamports, sponsored_txs, self_paying_txs, exempt_txs, tx_count)
           VALUES (?, ?, ?, ?, ?, ?, 1)
           ON CONFLICT (utc_day) DO UPDATE SET
             sponsored_lamports = ?,
             exempt_lamports = ?,
             sponsored_txs = sponsored_txs + ?,
             self_paying_txs = self_paying_txs + ?,
             exempt_txs = exempt_txs + ?,
             tx_count = tx_count + 1`,
          day,
          sponsoredSpend.toString(),
          exemptSpend.toString(),
          isSponsored && sponsoredSpend > 0n ? 1 : 0,
          isSelf ? 1 : 0,
          isExempt ? 1 : 0,
          nextSponsored,
          nextExempt,
          isSponsored && sponsoredSpend > 0n ? 1 : 0,
          isSelf ? 1 : 0,
          isExempt ? 1 : 0,
        )
      }

      if (sigKey) {
        if (!alreadySettled) {
          this.sql.exec(
            'INSERT OR IGNORE INTO settled_signatures (signature, settled_at_ms) VALUES (?, ?)',
            sigKey,
            quantizeFloor(nowMs, SETTLED_SIG_QUANTUM_MS),
          )
        }
        this.sql.exec('DELETE FROM pending_broadcasts WHERE signature = ?', sigKey)
      }

      if (isFailed) {
        for (const nf of req.nullifiers) {
          if (req.lockOwner) {
            this.sql.exec(
              'DELETE FROM inflight_nullifiers WHERE nf_hex = ? AND owner_token = ?',
              nf,
              req.lockOwner,
            )
          } else {
            this.sql.exec('DELETE FROM inflight_nullifiers WHERE nf_hex = ?', nf)
          }
        }
        return
      }

      const grace = nowMs + CONFIRMED_IDEMPOTENCY_GRACE_MS
      const sigStr = sigKey
      const payerStr = typeof req.relayerPubkey === 'string' ? req.relayerPubkey : ''
      const commitFeeMode = req.feeExempt ? 'exempt' : req.selfPaying ? 'self_paying' : 'sponsored'
      const lvbh =
        typeof req.lastValidBlockHeight === 'number' && Number.isSafeInteger(req.lastValidBlockHeight) && req.lastValidBlockHeight > 0
          ? req.lastValidBlockHeight
          : 0
      for (const nf of req.nullifiers) {
        if (req.lockOwner) {
          this.sql.exec(
            `UPDATE inflight_nullifiers
             SET expires_at_ms = MAX(expires_at_ms, ?),
                 tx_status = 'confirmed',
                 tx_signature = CASE WHEN ? != '' THEN ? ELSE tx_signature END,
                 relayer_pubkey = CASE WHEN ? != '' THEN ? ELSE relayer_pubkey END,
                 last_valid_block_height = CASE WHEN ? > 0 THEN ? ELSE last_valid_block_height END,
                 fee_mode = ?
             WHERE nf_hex = ? AND owner_token = ?`,
            grace,
            sigStr,
            sigStr,
            payerStr,
            payerStr,
            lvbh,
            lvbh,
            commitFeeMode,
            nf,
            req.lockOwner,
          )
        } else {
          this.sql.exec(
            `UPDATE inflight_nullifiers
             SET expires_at_ms = MAX(expires_at_ms, ?),
                 tx_status = 'confirmed',
                 tx_signature = CASE WHEN ? != '' THEN ? ELSE tx_signature END,
                 relayer_pubkey = CASE WHEN ? != '' THEN ? ELSE relayer_pubkey END,
                 last_valid_block_height = CASE WHEN ? > 0 THEN ? ELSE last_valid_block_height END,
                 fee_mode = ?
             WHERE nf_hex = ?`,
            grace,
            sigStr,
            sigStr,
            payerStr,
            payerStr,
            lvbh,
            lvbh,
            commitFeeMode,
            nf,
          )
        }
      }
    })
    if (sigKey) {
      this.ephemeralPendingMeta.delete(sigKey)
    }
  }

  release(req: GuardReleaseRequest, nowMs = Date.now()): void {
    this.runInTransaction(() => {
      if (req.reservationId) {
        this.sql.exec('DELETE FROM pending_reservations WHERE id = ?', req.reservationId)
        this.ephemeralActiveRes.delete(req.reservationId)
      }
      for (const nf of req.nullifiers) {
        if (req.lockOwner) {
          this.sql.exec(
            'DELETE FROM inflight_nullifiers WHERE nf_hex = ? AND owner_token = ?',
            nf,
            req.lockOwner,
          )
        } else {
          this.sql.exec('DELETE FROM inflight_nullifiers WHERE nf_hex = ?', nf)
        }
      }
      if (req.recordFailure && req.ipHash) {
        this.incrementBucket(`ip:${req.ipHash}:fail_1h`, HOUR_MS, nowMs)
      }
      if (req.recordPolicyThrottle && req.ipHash) {
        this.incrementBucket(`ip:${req.ipHash}:policy_throttle_1m`, MINUTE_MS, nowMs)
      }
      if (typeof req.refundCallerBucketKey === 'string' && req.refundCallerBucketKey.length > 0) {
        this.decrementBucket(req.refundCallerBucketKey, MINUTE_MS, nowMs)
      } else if (typeof req.refundCallerId === 'string' && req.refundCallerId.trim().length > 0) {
        this.decrementBucket(this.computeCallerBucketKey(req.refundCallerId, nowMs), MINUTE_MS, nowMs)
      }
    })
  }

  recordPendingBroadcast(req: RecordPendingBroadcastRequest, nowMs = Date.now()): void {
    this.runInTransaction(() => {
      const lvbh = Math.max(0, Math.trunc(req.lastValidBlockHeight))
      let broadcastDay = utcDayKey(nowMs)
      if (req.reservationId) {
        const resRows = this.sql
          .exec('SELECT utc_day, expires_at_ms FROM pending_reservations WHERE id = ?', req.reservationId)
          .toArray()
        const resRow = resRows[0]
        if (!resRow || Number(resRow.expires_at_ms ?? 0) <= nowMs) {
          throw new Error('RESERVATION_EXPIRED: reservation missing or expired before broadcast WAL')
        }
        const resDay = String(resRow.utc_day ?? '')
        if (resDay.length === 10) broadcastDay = resDay
      }
      if (req.lockOwner && Array.isArray(req.nullifiers) && req.nullifiers.length > 0) {
        // Atomically verify every nullifier in the batch is STILL owned and unexpired under this
        // request's lockOwner so a slow hook can NEVER broadcast after another request acquired it.
        for (const nf of req.nullifiers) {
          const existing = this.sql
            .exec('SELECT owner_token, expires_at_ms FROM inflight_nullifiers WHERE nf_hex = ?', nf)
            .toArray()
          const row = existing[0]
          if (
            !row ||
            String(row.owner_token ?? '') !== req.lockOwner ||
            Number(row.expires_at_ms ?? 0) <= nowMs
          ) {
            throw new Error('RESERVATION_EXPIRED: nullifier lock expired or contested before broadcast WAL')
          }
        }
      }
      this.sql.exec(
        `INSERT OR IGNORE INTO pending_broadcasts
           (signature, utc_day, payer_pubkey, op_kind, self_paying, fee_exempt, sponsored_lamports, exempt_lamports, burned_fee_lamports, last_valid_block_height, created_at_ms)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        req.signature,
        broadcastDay,
        req.payerPubkey,
        req.opKind,
        req.selfPaying ? 1 : 0,
        req.feeExempt ? 1 : 0,
        Math.max(0, Math.trunc(req.sponsoredLamports)),
        Math.max(0, Math.trunc(req.exemptLamports ?? 0)),
        Math.max(0, Math.trunc(req.burnedFeeLamports)),
        lvbh,
        nowMs,
      )
      if (req.reservationId) {
        // Transfer financial budget holds atomically to `pending_broadcasts` (zeroing reservation
        // lamports to avoid double-counting while retaining the reservation row for per-IP rate limits).
        // Quantize `expires_at_ms` to coarse 1-minute boundaries so no unique millisecond clock is
        // shared between `pending_broadcasts` and `pending_reservations` on disk.
        const extendedResExp = quantizeCeil(nowMs + 180_000, IP_ACCOUNTING_QUANTUM_MS)
        this.sql.exec(
          'UPDATE pending_reservations SET sponsored_lamports = 0, exempt_lamports = 0, burn_risk_lamports = 0, expires_at_ms = ? WHERE id = ?',
          extendedResExp,
          req.reservationId,
        )
        const activeR = this.ephemeralActiveRes.get(req.reservationId)
        if (activeR) activeR.expiresAtMs = extendedResExp
      }
      if (Array.isArray(req.nullifiers) && req.nullifiers.length > 0) {
        const extendedUntil = nowMs + PENDING_BROADCAST_NULLIFIER_TTL_MS
        const payloadHash = typeof req.payloadHash === 'string' ? req.payloadHash : ''
        const broadcastFeeMode = req.feeExempt ? 'exempt' : req.selfPaying ? 'self_paying' : 'sponsored'
        const txStatus = req.initialStatus === 'prepared' ? 'prepared' : 'broadcast'
        for (const nf of req.nullifiers) {
          if (req.lockOwner) {
            this.sql.exec(
              `UPDATE inflight_nullifiers
               SET expires_at_ms = MAX(expires_at_ms, ?),
                   payload_hash = CASE WHEN ? != '' THEN ? ELSE payload_hash END,
                   last_valid_block_height = CASE WHEN ? > 0 THEN ? ELSE last_valid_block_height END,
                   tx_signature = ?,
                   relayer_pubkey = ?,
                   tx_status = ?,
                   fee_mode = ?
               WHERE nf_hex = ? AND owner_token = ?`,
              extendedUntil,
              payloadHash,
              payloadHash,
              lvbh,
              lvbh,
              req.signature,
              req.payerPubkey,
              txStatus,
              broadcastFeeMode,
              nf,
              req.lockOwner,
            )
          } else {
            this.sql.exec(
              "INSERT OR IGNORE INTO inflight_nullifiers (nf_hex, expires_at_ms, owner_token, payload_hash, last_valid_block_height, tx_signature, relayer_pubkey, tx_status, fee_mode) VALUES (?, ?, '', ?, ?, ?, ?, ?, ?)",
              nf,
              extendedUntil,
              payloadHash,
              lvbh,
              req.signature,
              req.payerPubkey,
              txStatus,
              broadcastFeeMode,
            )
            this.sql.exec(
              `UPDATE inflight_nullifiers
               SET expires_at_ms = MAX(expires_at_ms, ?),
                   payload_hash = CASE WHEN ? != '' THEN ? ELSE payload_hash END,
                   last_valid_block_height = CASE WHEN ? > 0 THEN ? ELSE last_valid_block_height END,
                   tx_signature = ?,
                   relayer_pubkey = ?,
                   tx_status = ?,
                   fee_mode = ?
               WHERE nf_hex = ?`,
              extendedUntil,
              payloadHash,
              payloadHash,
              lvbh,
              lvbh,
              req.signature,
              req.payerPubkey,
              txStatus,
              broadcastFeeMode,
              nf,
            )
          }
        }
      }
    })
    if (req.ipHash || req.reservationId) {
      this.ephemeralPendingMeta.set(req.signature, {
        ...(req.ipHash ? { ipHash: req.ipHash } : {}),
        ...(req.reservationId ? { reservationId: req.reservationId } : {}),
        createdAtMs: nowMs,
      })
    }
  }

  /**
   * Atomically promote a `'prepared'` WAL entry to `'broadcast'` immediately before `sendTransaction`,
   * enabling exact-payload `202 IDEMPOTENT_REPLAY` only once network dispatch has genuinely begun.
   */
  markPendingBroadcastSent(req: MarkPendingBroadcastSentRequest, nowMs = Date.now()): void {
    this.runInTransaction(() => {
      const pending = this.sql
        .exec('SELECT signature FROM pending_broadcasts WHERE signature = ?', req.signature)
        .toArray()
      if (pending.length === 0) {
        throw new Error('RESERVATION_EXPIRED: pending broadcast WAL missing before dispatch')
      }
      if (Array.isArray(req.nullifiers) && req.nullifiers.length > 0) {
        for (const nf of req.nullifiers) {
          if (req.lockOwner) {
            const rows = this.sql
              .exec(
                'SELECT owner_token, expires_at_ms FROM inflight_nullifiers WHERE nf_hex = ?',
                nf,
              )
              .toArray()
            const row = rows[0]
            if (
              !row ||
              String(row.owner_token ?? '') !== req.lockOwner ||
              Number(row.expires_at_ms ?? 0) <= nowMs
            ) {
              throw new Error('RESERVATION_EXPIRED: nullifier lock lost before dispatch')
            }
            this.sql.exec(
              `UPDATE inflight_nullifiers
               SET tx_status = 'broadcast'
               WHERE nf_hex = ? AND owner_token = ? AND tx_signature = ?`,
              nf,
              req.lockOwner,
              req.signature,
            )
          } else {
            this.sql.exec(
              `UPDATE inflight_nullifiers
               SET tx_status = 'broadcast'
               WHERE nf_hex = ? AND tx_signature = ?`,
              nf,
              req.signature,
            )
          }
        }
      }
    })
  }

  /**
   * Roll back a pre-broadcast WAL entry BEFORE network dispatch (policy veto, settlement failure,
   * or pre-dispatch promotion failure) or ONLY when `sendTransaction` returned a definite preflight
   * rejection (meaning the transaction never entered Solana's broadcast pipeline).
   */
  cancelPendingBroadcast(req: CancelPendingBroadcastRequest, nowMs = Date.now()): void {
    let deletedPending = false
    this.runInTransaction(() => {
      // Codex R11 #12 + R12 #19: Gate WAL deletion strictly on current `lockOwner` ownership of the
      // transaction's in-flight nullifier lock(s) so a retried cancellation after a lost ack can
      // NEVER record a second caller strike OR delete a newer reservation for the same signature.
      const existing = this.sql
        .exec('SELECT signature FROM pending_broadcasts WHERE signature = ?', req.signature)
        .toArray()
      let ownsPending = existing.length > 0
      if (ownsPending && req.lockOwner) {
        if (Array.isArray(req.nullifiers) && req.nullifiers.length > 0) {
          let matchedOwned = 0
          for (const nf of req.nullifiers) {
            const nfRows = this.sql
              .exec(
                'SELECT owner_token, tx_signature FROM inflight_nullifiers WHERE nf_hex = ?',
                nf,
              )
              .toArray()
            const nfRow = nfRows[0]
            if (nfRow && String(nfRow.tx_signature ?? '') === req.signature) {
              if (String(nfRow.owner_token ?? '') !== req.lockOwner) {
                ownsPending = false
                break
              }
              matchedOwned += 1
            }
          }
          if (matchedOwned === 0) {
            ownsPending = false
          }
        } else if (req.reservationId) {
          const curMeta = this.ephemeralPendingMeta.get(req.signature)
          if (curMeta?.reservationId && curMeta.reservationId !== req.reservationId) {
            ownsPending = false
          }
        }
      }
      if (ownsPending) {
        this.sql.exec('DELETE FROM pending_broadcasts WHERE signature = ?', req.signature)
        deletedPending = true
      }
      this.release(
        {
          reservationId: req.reservationId,
          lockOwner: req.lockOwner,
          ipHash: req.ipHash,
          nullifiers: req.nullifiers,
          recordFailure: Boolean(req.recordFailure && deletedPending),
        },
        nowMs,
      )
    })
    if (deletedPending) {
      const curMeta = this.ephemeralPendingMeta.get(req.signature)
      if (!curMeta || !req.reservationId || !curMeta.reservationId || curMeta.reservationId === req.reservationId) {
        this.ephemeralPendingMeta.delete(req.signature)
      }
    }
  }

  listPendingBroadcasts(opts?: ListPendingBroadcastsOptions): PendingBroadcastRecord[] {
    const limit = Math.max(1, Math.min(64, Math.trunc(opts?.limit ?? 64)))
    const hasCursor =
      typeof opts?.afterCreatedAtMs === 'number' &&
      Number.isFinite(opts.afterCreatedAtMs) &&
      typeof opts.afterSignature === 'string' &&
      opts.afterSignature.length > 0
    const hasMax =
      typeof opts?.maxCreatedAtMs === 'number' && Number.isFinite(opts.maxCreatedAtMs)
    const whereClauses: string[] = []
    const bindings: unknown[] = []
    if (hasCursor) {
      const afterMs = Math.trunc(opts!.afterCreatedAtMs!)
      whereClauses.push('(created_at_ms > ? OR (created_at_ms = ? AND signature > ?))')
      bindings.push(afterMs, afterMs, opts!.afterSignature!)
    }
    if (hasMax) {
      whereClauses.push('created_at_ms <= ?')
      bindings.push(Math.trunc(opts!.maxCreatedAtMs!))
    }
    const whereSql = whereClauses.length > 0 ? `WHERE ${whereClauses.join(' AND ')}` : ''
    bindings.push(limit)
    const rows = this.sql
      .exec(
        `SELECT * FROM pending_broadcasts ${whereSql} ORDER BY created_at_ms ASC, signature ASC LIMIT ?`,
        ...bindings,
      )
      .toArray()
    return rows.map((r) => ({
      signature: String(r.signature),
      payerPubkey: String(r.payer_pubkey),
      opKind: String(r.op_kind) as AudrenOpKind,
      selfPaying: Number(r.self_paying ?? 0) === 1,
      feeExempt: Number(r.fee_exempt ?? 0) === 1,
      sponsoredLamports: Number(r.sponsored_lamports ?? 0),
      exemptLamports: Number(r.exempt_lamports ?? 0),
      burnedFeeLamports: Number(r.burned_fee_lamports ?? 0),
      lastValidBlockHeight: Number(r.last_valid_block_height ?? 0),
      createdAtMs: Number(r.created_at_ms ?? 0),
    }))
  }

  settlePendingBroadcast(
    req: { signature: string; outcome: 'confirmed' | 'failed' | 'expired' },
    nowMs = Date.now(),
  ): boolean {
    const settled = this.runInTransaction(() => {
      const rows = this.sql
        .exec('SELECT * FROM pending_broadcasts WHERE signature = ?', req.signature)
        .toArray()
      const r = rows[0]
      if (!r) return false
      const meta = this.ephemeralPendingMeta.get(req.signature)
      const reservationId = meta?.reservationId
      const ipHash = meta?.ipHash ?? ''

      const alreadySettled =
        this.sql
          .exec('SELECT 1 AS ok FROM settled_signatures WHERE signature = ?', req.signature)
          .toArray().length > 0
      if (alreadySettled) {
        if (reservationId) {
          this.sql.exec('DELETE FROM pending_reservations WHERE id = ?', reservationId)
        }
        this.sql.exec('DELETE FROM pending_broadcasts WHERE signature = ?', req.signature)
        return false
      }

      if (req.outcome === 'expired') {
        if (reservationId) {
          this.sql.exec('DELETE FROM pending_reservations WHERE id = ?', reservationId)
        }
        this.sql.exec('DELETE FROM inflight_nullifiers WHERE tx_signature = ?', req.signature)
        this.sql.exec('DELETE FROM pending_broadcasts WHERE signature = ?', req.signature)
        return true
      }

      if (req.outcome === 'failed') {
        this.sql.exec('DELETE FROM inflight_nullifiers WHERE tx_signature = ?', req.signature)
      } else {
        this.sql.exec(
          "UPDATE inflight_nullifiers SET tx_status = 'confirmed', expires_at_ms = MAX(expires_at_ms, ?) WHERE tx_signature = ?",
          nowMs + CONFIRMED_IDEMPOTENCY_GRACE_MS,
          req.signature,
        )
      }

      const broadcastDayRaw = String(r.utc_day ?? '')
      const accountingDay = /^\d{4}-\d{2}-\d{2}$/.test(broadcastDayRaw)
        ? broadcastDayRaw
        : utcDayKey(Number(r.created_at_ms ?? nowMs))
      // Run idempotent `commit()` (which inserts `settled_signatures` and posts daily accounting)
      // BEFORE deleting `pending_broadcasts` so even a non-transactional custom `SqlStorageLike`
      // adapter can never lose accounting if a crash occurs between statements.
      this.commit(
        {
          reservationId,
          ipHash,
          opKind: String(r.op_kind) as AudrenOpKind,
          nullifiers: [],
          signature: req.signature,
          accountingDay,
          sponsoredLamports:
            req.outcome === 'failed'
              ? Number(r.burned_fee_lamports ?? 0)
              : Number(r.sponsored_lamports ?? 0),
          exemptLamports:
            req.outcome === 'failed' ? 0 : Number(r.exempt_lamports ?? 0),
          selfPaying: req.outcome === 'failed' ? false : Number(r.self_paying ?? 0) === 1,
          feeExempt: req.outcome === 'failed' ? false : Number(r.fee_exempt ?? 0) === 1,
          recordFailure: req.outcome === 'failed',
        },
        nowMs,
      )
      this.sql.exec('DELETE FROM pending_broadcasts WHERE signature = ?', req.signature)
      return true
    })
    this.ephemeralPendingMeta.delete(req.signature)
    return settled
  }

  acquireOpenPageLock(req: OpenPageLockAcquireRequest, nowMs = Date.now()): OpenPageLockAcquireResult {
    return this.runInTransaction(() => {
    const uniqueLanes = [
      ...new Set(req.laneIds.map((l) => Math.trunc(l)).filter((l) => Number.isInteger(l) && l >= 0)),
    ]
    if (uniqueLanes.length === 0) return { allowed: true }
    this.sql.exec('DELETE FROM open_page_locks WHERE expires_at_ms <= ?', nowMs)
    for (const laneId of uniqueLanes) {
      const key = `${req.poolId}:${laneId}`
      const rows = this.sql
        .exec('SELECT lease_id, expires_at_ms FROM open_page_locks WHERE lane_key = ?', key)
        .toArray()
      const row = rows[0]
      if (row && String(row.lease_id) !== req.leaseId && Number(row.expires_at_ms ?? 0) > nowMs) {
        const rem = Math.max(1_000, Number(row.expires_at_ms) - nowMs)
        return {
          allowed: false,
          busyLaneId: laneId,
          retryAfterSec: Math.min(Math.max(Math.ceil(rem / 1000), 1), 15),
        }
      }
    }
    const rawTtl =
      typeof req.ttlMs === 'number' && Number.isFinite(req.ttlMs) ? req.ttlMs : OPEN_PAGE_LOCK_TTL_MS
    const ttlMs = Math.min(Math.max(Math.trunc(rawTtl), 1), 60_000)
    const expiresAtMs = nowMs + ttlMs
    for (const laneId of uniqueLanes) {
      const key = `${req.poolId}:${laneId}`
      this.sql.exec(
        `INSERT INTO open_page_locks (lane_key, lease_id, expires_at_ms)
         VALUES (?, ?, ?)
         ON CONFLICT (lane_key) DO UPDATE SET
           lease_id = excluded.lease_id,
           expires_at_ms = excluded.expires_at_ms`,
        key,
        req.leaseId,
        expiresAtMs,
      )
    }
    return { allowed: true }
    })
  }

  /**
   * Renew an existing `open_page_locks` lease before broadcast.
   * STRICT: every lane row MUST currently exist with matching `lease_id` and `expires_at_ms > nowMs`,
   * failing closed if the lease expired or was acquired by another transaction.
   */
  renewOpenPageLock(req: OpenPageLockAcquireRequest, nowMs = Date.now()): OpenPageLockAcquireResult {
    return this.runInTransaction(() => {
    const uniqueLanes = [
      ...new Set(req.laneIds.map((l) => Math.trunc(l)).filter((l) => Number.isInteger(l) && l >= 0)),
    ]
    if (uniqueLanes.length === 0) return { allowed: true }
    this.sql.exec('DELETE FROM open_page_locks WHERE expires_at_ms <= ?', nowMs)
    for (const laneId of uniqueLanes) {
      const key = `${req.poolId}:${laneId}`
      const rows = this.sql
        .exec('SELECT lease_id, expires_at_ms FROM open_page_locks WHERE lane_key = ?', key)
        .toArray()
      const row = rows[0]
      if (!row || String(row.lease_id) !== req.leaseId || Number(row.expires_at_ms ?? 0) <= nowMs) {
        return {
          allowed: false,
          busyLaneId: laneId,
          retryAfterSec: 2,
        }
      }
    }
    const rawTtl =
      typeof req.ttlMs === 'number' && Number.isFinite(req.ttlMs) ? req.ttlMs : OPEN_PAGE_LOCK_TTL_MS
    const ttlMs = Math.min(Math.max(Math.trunc(rawTtl), 1), 60_000)
    const expiresAtMs = nowMs + ttlMs
    for (const laneId of uniqueLanes) {
      this.sql.exec(
        'UPDATE open_page_locks SET expires_at_ms = ? WHERE lane_key = ? AND lease_id = ?',
        expiresAtMs,
        `${req.poolId}:${laneId}`,
        req.leaseId,
      )
    }
    return { allowed: true }
    })
  }

  releaseOpenPageLock(req: OpenPageLockReleaseRequest, nowMs = Date.now()): void {
    this.runInTransaction(() => {
    const uniqueLanes = [
      ...new Set(req.laneIds.map((l) => Math.trunc(l)).filter((l) => Number.isInteger(l) && l >= 0)),
    ]
    if (uniqueLanes.length === 0) return
    if (typeof req.graceTtlMs === 'number' && Number.isFinite(req.graceTtlMs) && req.graceTtlMs > 0) {
      const graceMs = Math.min(Math.max(Math.trunc(req.graceTtlMs), 1), 30_000)
      const expiresAtMs = nowMs + graceMs
      for (const laneId of uniqueLanes) {
        this.sql.exec(
          'UPDATE open_page_locks SET expires_at_ms = ? WHERE lane_key = ? AND lease_id = ?',
          expiresAtMs,
          `${req.poolId}:${laneId}`,
          req.leaseId,
        )
      }
      return
    }
    for (const laneId of uniqueLanes) {
      this.sql.exec(
        'DELETE FROM open_page_locks WHERE lane_key = ? AND lease_id = ?',
        `${req.poolId}:${laneId}`,
        req.leaseId,
      )
    }
    })
  }

  acquireRefillLock(
    req: { lockKey: string; leaseId: string; ttlMs?: number },
    nowMs = Date.now(),
  ): boolean {
    return this.runInTransaction(() => {
    this.sql.exec('DELETE FROM refill_locks WHERE expires_at_ms <= ?', nowMs)
    const rows = this.sql
      .exec('SELECT lease_id, expires_at_ms FROM refill_locks WHERE lock_key = ?', req.lockKey)
      .toArray()
    const row = rows[0]
    if (row && String(row.lease_id) !== req.leaseId && Number(row.expires_at_ms ?? 0) > nowMs) {
      return false
    }
    const ttlMs = Math.min(Math.max(Math.trunc(req.ttlMs ?? 120_000), 5_000), 300_000)
    this.sql.exec(
      `INSERT INTO refill_locks (lock_key, lease_id, expires_at_ms)
       VALUES (?, ?, ?)
       ON CONFLICT (lock_key) DO UPDATE SET
         lease_id = excluded.lease_id,
         expires_at_ms = excluded.expires_at_ms`,
      req.lockKey,
      req.leaseId,
      nowMs + ttlMs,
    )
    return true
    })
  }

  releaseRefillLock(
    req: { lockKey: string; leaseId: string; graceTtlMs?: number },
    nowMs = Date.now(),
  ): void {
    this.runInTransaction(() => {
    if (typeof req.graceTtlMs === 'number' && Number.isFinite(req.graceTtlMs) && req.graceTtlMs > 0) {
      const graceMs = Math.min(Math.max(Math.trunc(req.graceTtlMs), 1), 60_000)
      this.sql.exec(
        'UPDATE refill_locks SET expires_at_ms = ? WHERE lock_key = ? AND lease_id = ?',
        nowMs + graceMs,
        req.lockKey,
        req.leaseId,
      )
      return
    }
    this.sql.exec(
      'DELETE FROM refill_locks WHERE lock_key = ? AND lease_id = ?',
      req.lockKey,
      req.leaseId,
    )
    })
  }

  getReconcileCursor(): ReconcileCursor | null {
    const row = this.sql
      .exec('SELECT created_at_ms, signature, sweep_max_created_at_ms FROM reconcile_state WHERE id = 1')
      .toArray()[0]
    if (!row) return null
    const createdAtMs = Number(row.created_at_ms)
    const signature = String(row.signature ?? '')
    if (!Number.isSafeInteger(createdAtMs) || createdAtMs < 0 || !signature) {
      return null
    }
    const sweepMax = Number(row.sweep_max_created_at_ms ?? 0)
    return Number.isSafeInteger(sweepMax) && sweepMax > 0
      ? { afterCreatedAtMs: createdAtMs, afterSignature: signature, sweepMaxCreatedAtMs: sweepMax }
      : { afterCreatedAtMs: createdAtMs, afterSignature: signature }
  }

  setReconcileCursor(cursor: ReconcileCursor | null): void {
    this.runInTransaction(() => {
      if (!cursor) {
        this.sql.exec('DELETE FROM reconcile_state WHERE id = 1')
        return
      }
      const createdAtMs = Math.max(0, Math.trunc(cursor.afterCreatedAtMs))
      if (!Number.isSafeInteger(createdAtMs) || !cursor.afterSignature) {
        this.sql.exec('DELETE FROM reconcile_state WHERE id = 1')
        return
      }
      const sweepMax =
        typeof cursor.sweepMaxCreatedAtMs === 'number' &&
        Number.isSafeInteger(Math.trunc(cursor.sweepMaxCreatedAtMs)) &&
        Math.trunc(cursor.sweepMaxCreatedAtMs) > 0
          ? Math.trunc(cursor.sweepMaxCreatedAtMs)
          : 0
      this.sql.exec(
        `INSERT INTO reconcile_state (id, created_at_ms, signature, sweep_max_created_at_ms)
         VALUES (1, ?, ?, ?)
         ON CONFLICT (id) DO UPDATE SET
           created_at_ms = excluded.created_at_ms,
           signature = excluded.signature,
           sweep_max_created_at_ms = excluded.sweep_max_created_at_ms`,
        createdAtMs,
        cursor.afterSignature,
        sweepMax,
      )
    })
  }

  stats(dailyBudgetLamports: bigint, nowMs = Date.now()): GuardStatsResponse {
    const day = utcDayKey(nowMs)
    this.prune(nowMs)
    const spendRow = this.sql
      .exec(
        'SELECT sponsored_lamports, exempt_lamports, sponsored_txs, self_paying_txs, exempt_txs, tx_count FROM daily_spend WHERE utc_day = ?',
        day,
      )
      .toArray()[0]
    const burnRow = this.sql
      .exec('SELECT burned_lamports, revert_count FROM daily_revert_burns WHERE utc_day = ?', day)
      .toArray()[0]
    const inflight = Number(
      this.sql
        .exec(
          "SELECT COUNT(*) AS cnt FROM inflight_nullifiers WHERE expires_at_ms >= ? OR (tx_signature != '' AND tx_signature IN (SELECT signature FROM pending_broadcasts))",
          nowMs,
        )
        .one().cnt ?? 0,
    )
    const pending = Number(
      this.sql.exec('SELECT COUNT(*) AS cnt FROM pending_broadcasts').one().cnt ?? 0,
    )
    return {
      utcDay: day,
      totalTxs: Number(spendRow?.tx_count ?? 0),
      sponsoredTxs: Number(spendRow?.sponsored_txs ?? 0),
      selfPayingTxs: Number(spendRow?.self_paying_txs ?? 0),
      exemptTxs: Number(spendRow?.exempt_txs ?? 0),
      sponsoredLamports: String(spendRow?.sponsored_lamports ?? '0'),
      exemptLamports: String(spendRow?.exempt_lamports ?? '0'),
      dailyBudgetLamports: dailyBudgetLamports.toString(),
      burnedRevertLamports: String(burnRow?.burned_lamports ?? '0'),
      revertCount: Number(burnRow?.revert_count ?? 0),
      activeInflightNullifiers: inflight,
      pendingBroadcasts: pending,
    }
  }
}

