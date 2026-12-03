import { sha256 } from '@noble/hashes/sha2.js'
import { toHex, utf8 } from './solana/codec'
import type { AudrenOpKind } from './types'

export const INFLIGHT_NULLIFIER_TTL_MS = 45_000
export const AUTHORIZED_RESERVATION_TTL_MS = 60_000
export const PENDING_BROADCAST_NULLIFIER_TTL_MS = 90_000
export const OPEN_PAGE_LOCK_TTL_MS = 60_000
export const FAILED_SIM_PER_IP_PER_HOUR = 30
export const POLICY_THROTTLE_PER_IP_PER_MIN = 20
export const MAX_CONCURRENT_SELF_PAY_PER_IP = 3
// Generous 24h safety-net prune age so transient RPC/cron outages never silently drop unsettled broadcasts
const PENDING_BROADCAST_PRUNE_AGE_MS = 86_400_000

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
}

export interface GuardBeginRequest {
  clientIp?: string
  ipHash?: string
  callerId?: string | null
  callerRateLimitPerMin?: number | null
  nullifiers: string[]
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

export interface GuardDecision {
  allowed: boolean
  ipHash?: string
  lockOwner?: string
  hasRecentRevert?: boolean
  hasActiveSelfPay?: boolean
  reservationId?: string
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
}

export interface PendingBroadcastRecord {
  signature: string
  payerPubkey: string
  ipHash: string
  opKind: AudrenOpKind
  selfPaying: boolean
  feeExempt?: boolean
  sponsoredLamports: number
  exemptLamports?: number
  burnedFeeLamports: number
  lastValidBlockHeight: number
  reservationId?: string
  createdAtMs: number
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

export interface RelayGuardRpc {
  hashClientIp(clientIp: string): Promise<string>
  begin(req: GuardBeginRequest): Promise<GuardDecision>
  authorizeSpend(req: GuardAuthorizeRequest): Promise<GuardDecision>
  commit(req: GuardCommitRequest): Promise<void>
  release(req: GuardReleaseRequest): Promise<void>
  recordPendingBroadcast(
    req: Omit<PendingBroadcastRecord, 'createdAtMs'> & {
      nullifiers?: string[]
      lockOwner?: string
    },
  ): Promise<void>
  listPendingBroadcasts(): Promise<PendingBroadcastRecord[]>
  settlePendingBroadcast(req: {
    signature: string
    outcome: 'confirmed' | 'failed' | 'expired'
  }): Promise<boolean>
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

/**
 * Pure SQLite state engine backing `RelayGuard` (8 strictly unjoined tables, RAM-only UTC-day
 * CSPRNG IP salt, zero IP-nullifier and zero IP-lane linkage).
 */
export class RelayGuardCore {
  private readonly sql: SqlStorageLike
  /** Ephemeral UTC-day-keyed 32-byte random secret salts held STRICTLY in RAM (never on disk). */
  private readonly dailySalts = new Map<string, string>()
  private readonly scheduleAlarm?: (tsMs: number) => Promise<void> | void
  private scheduledAlarmAt = 0

  constructor(sql: SqlStorageLike, scheduleAlarm?: (tsMs: number) => Promise<void> | void) {
    this.sql = sql
    this.scheduleAlarm = scheduleAlarm
    this.initSchema()
  }

  private initSchema(): void {
    this.sql.exec(`
      CREATE TABLE IF NOT EXISTS inflight_nullifiers (
        nf_hex        TEXT PRIMARY KEY,
        expires_at_ms INTEGER NOT NULL,
        owner_token   TEXT NOT NULL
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
        payer_pubkey            TEXT NOT NULL,
        ip_hash                 TEXT NOT NULL,
        op_kind                 TEXT NOT NULL,
        self_paying             INTEGER NOT NULL,
        fee_exempt              INTEGER NOT NULL DEFAULT 0,
        sponsored_lamports      INTEGER NOT NULL,
        exempt_lamports         INTEGER NOT NULL DEFAULT 0,
        burned_fee_lamports     INTEGER NOT NULL,
        last_valid_block_height INTEGER NOT NULL,
        reservation_id          TEXT,
        created_at_ms           INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS refill_locks (
        lock_key      TEXT PRIMARY KEY,
        lease_id      TEXT NOT NULL,
        expires_at_ms INTEGER NOT NULL
      );
    `)
    // Forward-compatible column migrations for existing Durable Object SQLite instances
    try {
      this.sql.exec("ALTER TABLE daily_spend ADD COLUMN exempt_lamports TEXT NOT NULL DEFAULT '0'")
    } catch {
      // already exists
    }
    try {
      this.sql.exec('ALTER TABLE pending_reservations ADD COLUMN exempt_lamports INTEGER NOT NULL DEFAULT 0')
    } catch {
      // already exists
    }
    try {
      this.sql.exec('ALTER TABLE pending_reservations ADD COLUMN untrusted_risk INTEGER NOT NULL DEFAULT 0')
    } catch {
      // already exists
    }
    try {
      this.sql.exec('ALTER TABLE pending_broadcasts ADD COLUMN exempt_lamports INTEGER NOT NULL DEFAULT 0')
    } catch {
      // already exists
    }
  }

  private maybeScheduleMidnightAlarm(nowMs: number): void {
    if (!this.scheduleAlarm) return
    const target = nextUtcMidnightMs(nowMs)
    if (this.scheduledAlarmAt === target) return
    this.scheduledAlarmAt = target
    try {
      void this.scheduleAlarm(target)
    } catch {
      this.scheduledAlarmAt = 0
    }
  }

  private purgeStaleSalts(day: string): void {
    for (const k of this.dailySalts.keys()) {
      if (k < day) this.dailySalts.delete(k)
    }
  }

  private getOrCreateDailySaltHex(nowMs: number): string {
    const day = utcDayKey(nowMs)
    this.purgeStaleSalts(day)
    const existing = this.dailySalts.get(day)
    if (existing && existing.length === 64) return existing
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

  prune(nowMs = Date.now()): void {
    const day = utcDayKey(nowMs)
    this.purgeStaleSalts(day)
    this.sql.exec('DELETE FROM inflight_nullifiers WHERE expires_at_ms < ?', nowMs)
    this.sql.exec('DELETE FROM pending_reservations WHERE expires_at_ms < ?', nowMs)
    this.sql.exec('DELETE FROM open_page_locks WHERE expires_at_ms <= ?', nowMs)
    this.sql.exec('DELETE FROM refill_locks WHERE expires_at_ms <= ?', nowMs)
    this.sql.exec('DELETE FROM pending_broadcasts WHERE created_at_ms < ?', nowMs - PENDING_BROADCAST_PRUNE_AGE_MS)
    this.sql.exec('DELETE FROM rate_buckets WHERE last_at_ms < ?', nowMs - DAY_MS - HOUR_MS)
  }

  runUtcRolloverMaintenance(nowMs = Date.now()): void {
    this.prune(nowMs)
    this.scheduledAlarmAt = 0
    this.maybeScheduleMidnightAlarm(nowMs)
  }

  private readBucket(key: string, windowMs: number, nowMs: number): { count: number; lastAtMs: number } {
    const rows = this.sql
      .exec('SELECT window_start_ms, count, last_at_ms FROM rate_buckets WHERE bucket_key = ?', key)
      .toArray()
    const row = rows[0]
    if (!row) return { count: 0, lastAtMs: 0 }
    const start = Number(row.window_start_ms ?? 0)
    if (nowMs - start >= windowMs) return { count: 0, lastAtMs: Number(row.last_at_ms ?? 0) }
    return { count: Number(row.count ?? 0), lastAtMs: Number(row.last_at_ms ?? 0) }
  }

  private incrementBucket(key: string, windowMs: number, nowMs: number): number {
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
        nowMs,
        nowMs,
      )
      return 1
    }
    const next = Number(row.count ?? 0) + 1
    this.sql.exec(
      'UPDATE rate_buckets SET count = ?, last_at_ms = ? WHERE bucket_key = ?',
      next,
      nowMs,
      key,
    )
    return next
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
    const pendingBurnRisk = Number(
      this.sql
        .exec('SELECT COALESCE(SUM(burn_risk_lamports), 0) AS lamports FROM pending_reservations WHERE utc_day = ?', params.day)
        .one().lamports ?? 0,
    )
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
                  ? 'SELECT MAX(created_at_ms) AS ts FROM pending_reservations WHERE ip_hash = ? AND (sponsored_lamports > 0 OR untrusted_risk = 1)'
                  : 'SELECT MAX(created_at_ms) AS ts FROM pending_reservations WHERE ip_hash = ? AND untrusted_risk = 1',
                ipHash,
              )
              .toArray()[0]?.ts ?? 0,
          )
        : 0
      const lastTs = Math.max(rev24h.lastAtMs, pendingLastTs)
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
                ? 'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND (sponsored_lamports > 0 OR untrusted_risk = 1) AND created_at_ms >= ?'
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
                ? 'SELECT COUNT(*) AS cnt FROM pending_reservations WHERE ip_hash = ? AND (sponsored_lamports > 0 OR untrusted_risk = 1) AND created_at_ms >= ?'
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
    this.prune(nowMs)
    const ipHash = req.ipHash ?? this.hashClientIp(req.clientIp ?? 'unknown', nowMs)

    const seenInReq = new Set<string>()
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
        .exec('SELECT nf_hex FROM inflight_nullifiers WHERE nf_hex = ?', nf)
        .toArray()
      if (existing.length > 0) {
        return {
          allowed: false,
          ipHash,
          status: 409,
          code: 'NULLIFIER_IN_FLIGHT',
          reason: 'This private note nullifier is already being submitted to Solana.',
          retryAfterSec: 5,
        }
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
      const callerKey = req.callerId.startsWith('holdings:')
        ? `caller:h:${toHex(sha256(utf8(`audren-gateway/v1/caller-salt|${this.getOrCreateDailySaltHex(nowMs)}|${req.callerId}`))).slice(0, 32)}:1m`
        : `caller:${req.callerId}:1m`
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
    for (const nf of req.nullifiers) {
      this.sql.exec(
        'INSERT OR REPLACE INTO inflight_nullifiers (nf_hex, expires_at_ms, owner_token) VALUES (?, ?, ?)',
        nf,
        expiresAtMs,
        lockOwner,
      )
    }

    return {
      allowed: true,
      ipHash,
      lockOwner,
      hasRecentRevert,
      hasActiveSelfPay: activeSelfPay > 0,
    }
  }

  authorizeSpend(req: GuardAuthorizeRequest, nowMs = Date.now()): GuardDecision {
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
        this.sql.exec(
          'INSERT OR REPLACE INTO inflight_nullifiers (nf_hex, expires_at_ms, owner_token) VALUES (?, ?, ?)',
          nf,
          expiresAtMs,
          ownerToken,
        )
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
        const pendingExempt = Number(
          this.sql
            .exec(
              'SELECT COALESCE(SUM(exempt_lamports), 0) AS lamports FROM pending_reservations WHERE utc_day = ?',
              day,
            )
            .one().lamports ?? 0,
        )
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
      this.sql.exec(
        'INSERT INTO pending_reservations (id, utc_day, ip_hash, sponsored_lamports, exempt_lamports, burn_risk_lamports, untrusted_risk, self_paying, created_at_ms, expires_at_ms) VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?)',
        reservationId,
        day,
        req.ipHash,
        exemptLamports,
        effectiveBurnRiskLamports,
        isUntrustedRisk ? 1 : 0,
        reservationKind,
        nowMs,
        nowMs + AUTHORIZED_RESERVATION_TTL_MS,
      )
      refreshAuthorizedNullifiers()
      return { allowed: true, reservationId }
    }

    // Sponsored path
    const spentToday = Number(this.getDailySponsoredLamports(day))
    const pendingToday = Number(
      this.sql
        .exec(
          'SELECT COALESCE(SUM(sponsored_lamports), 0) AS lamports FROM pending_reservations WHERE utc_day = ?',
          day,
        )
        .one().lamports ?? 0,
    )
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
      const lastTs = Math.max(sub24h.lastAtMs, pendingLastTs)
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
    this.sql.exec(
      'INSERT INTO pending_reservations (id, utc_day, ip_hash, sponsored_lamports, burn_risk_lamports, untrusted_risk, self_paying, created_at_ms, expires_at_ms) VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)',
      reservationId,
      day,
      req.ipHash,
      req.sponsoredLamports,
      txBurnRiskLamports,
      req.hasUntrustedCpiTarget ? 1 : 0,
      nowMs,
      nowMs + AUTHORIZED_RESERVATION_TTL_MS,
    )
    refreshAuthorizedNullifiers()
    return { allowed: true, reservationId }
  }

  commit(req: GuardCommitRequest, nowMs = Date.now()): void {
    const day = utcDayKey(nowMs)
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

    if (req.reservationId) {
      this.sql.exec('DELETE FROM pending_reservations WHERE id = ?', req.reservationId)
    }

    if (isFailed) {
      this.incrementBucket(`ip:${req.ipHash}:fail_1h`, HOUR_MS, nowMs)
      if (burnLamports > 0n) {
        this.incrementBucket(`ip:${req.ipHash}:revert_1h`, HOUR_MS, nowMs)
        this.incrementBucket(`ip:${req.ipHash}:revert_24h`, DAY_MS, nowMs)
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
      this.incrementBucket(`ip:${req.ipHash}:selfpay_10m`, TEN_MIN_MS, nowMs)
    } else if (isSponsored) {
      this.incrementBucket(`ip:${req.ipHash}:subsidy_1h`, HOUR_MS, nowMs)
      this.incrementBucket(`ip:${req.ipHash}:subsidy_24h`, DAY_MS, nowMs)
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

    const grace = nowMs + 10_000
    for (const nf of req.nullifiers) {
      if (req.lockOwner) {
        this.sql.exec(
          'UPDATE inflight_nullifiers SET expires_at_ms = ? WHERE nf_hex = ? AND owner_token = ?',
          grace,
          nf,
          req.lockOwner,
        )
      } else {
        this.sql.exec('UPDATE inflight_nullifiers SET expires_at_ms = ? WHERE nf_hex = ?', grace, nf)
      }
    }
  }

  release(req: GuardReleaseRequest, nowMs = Date.now()): void {
    if (req.reservationId) {
      this.sql.exec('DELETE FROM pending_reservations WHERE id = ?', req.reservationId)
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
    if (req.recordFailure) {
      this.incrementBucket(`ip:${req.ipHash}:fail_1h`, HOUR_MS, nowMs)
    }
    if (req.recordPolicyThrottle) {
      this.incrementBucket(`ip:${req.ipHash}:policy_throttle_1m`, MINUTE_MS, nowMs)
    }
  }

  recordPendingBroadcast(
    req: Omit<PendingBroadcastRecord, 'createdAtMs'> & {
      nullifiers?: string[]
      lockOwner?: string
    },
    nowMs = Date.now(),
  ): void {
    this.sql.exec(
      `INSERT OR IGNORE INTO pending_broadcasts
         (signature, payer_pubkey, ip_hash, op_kind, self_paying, fee_exempt, sponsored_lamports, exempt_lamports, burned_fee_lamports, last_valid_block_height, reservation_id, created_at_ms)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      req.signature,
      req.payerPubkey,
      req.ipHash,
      req.opKind,
      req.selfPaying ? 1 : 0,
      req.feeExempt ? 1 : 0,
      Math.max(0, Math.trunc(req.sponsoredLamports)),
      Math.max(0, Math.trunc(req.exemptLamports ?? 0)),
      Math.max(0, Math.trunc(req.burnedFeeLamports)),
      Math.max(0, Math.trunc(req.lastValidBlockHeight)),
      req.reservationId ?? null,
      nowMs,
    )
    if (req.reservationId) {
      this.sql.exec(
        'UPDATE pending_reservations SET expires_at_ms = ? WHERE id = ?',
        nowMs + 180_000,
        req.reservationId,
      )
    }
    if (Array.isArray(req.nullifiers) && req.nullifiers.length > 0) {
      const extendedUntil = nowMs + PENDING_BROADCAST_NULLIFIER_TTL_MS
      const ownerToken = req.lockOwner ?? ''
      for (const nf of req.nullifiers) {
        if (req.lockOwner) {
          const existing = this.sql
            .exec('SELECT owner_token FROM inflight_nullifiers WHERE nf_hex = ?', nf)
            .toArray()
          if (existing.length === 0) {
            this.sql.exec(
              'INSERT OR IGNORE INTO inflight_nullifiers (nf_hex, expires_at_ms, owner_token) VALUES (?, ?, ?)',
              nf,
              extendedUntil,
              ownerToken,
            )
          } else if (String(existing[0]?.owner_token ?? '') === req.lockOwner) {
            this.sql.exec(
              'UPDATE inflight_nullifiers SET expires_at_ms = MAX(expires_at_ms, ?) WHERE nf_hex = ? AND owner_token = ?',
              extendedUntil,
              nf,
              req.lockOwner,
            )
          }
        } else {
          this.sql.exec(
            'INSERT OR IGNORE INTO inflight_nullifiers (nf_hex, expires_at_ms, owner_token) VALUES (?, ?, ?)',
            nf,
            extendedUntil,
            '',
          )
          this.sql.exec(
            'UPDATE inflight_nullifiers SET expires_at_ms = MAX(expires_at_ms, ?) WHERE nf_hex = ?',
            extendedUntil,
            nf,
          )
        }
      }
    }
  }

  listPendingBroadcasts(): PendingBroadcastRecord[] {
    const rows = this.sql
      .exec('SELECT * FROM pending_broadcasts ORDER BY created_at_ms ASC LIMIT 64')
      .toArray()
    return rows.map((r) => ({
      signature: String(r.signature),
      payerPubkey: String(r.payer_pubkey),
      ipHash: String(r.ip_hash),
      opKind: String(r.op_kind) as AudrenOpKind,
      selfPaying: Number(r.self_paying ?? 0) === 1,
      feeExempt: Number(r.fee_exempt ?? 0) === 1,
      sponsoredLamports: Number(r.sponsored_lamports ?? 0),
      exemptLamports: Number(r.exempt_lamports ?? 0),
      burnedFeeLamports: Number(r.burned_fee_lamports ?? 0),
      lastValidBlockHeight: Number(r.last_valid_block_height ?? 0),
      reservationId: r.reservation_id ? String(r.reservation_id) : undefined,
      createdAtMs: Number(r.created_at_ms ?? 0),
    }))
  }

  settlePendingBroadcast(
    req: { signature: string; outcome: 'confirmed' | 'failed' | 'expired' },
    nowMs = Date.now(),
  ): boolean {
    const rows = this.sql
      .exec('SELECT * FROM pending_broadcasts WHERE signature = ?', req.signature)
      .toArray()
    const r = rows[0]
    if (!r) return false
    this.sql.exec('DELETE FROM pending_broadcasts WHERE signature = ?', req.signature)
    const reservationId = r.reservation_id ? String(r.reservation_id) : undefined
    if (req.outcome === 'expired') {
      if (reservationId) {
        this.sql.exec('DELETE FROM pending_reservations WHERE id = ?', reservationId)
      }
      return true
    }
    this.commit(
      {
        reservationId,
        ipHash: String(r.ip_hash),
        opKind: String(r.op_kind) as AudrenOpKind,
        nullifiers: [],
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
    return true
  }

  acquireOpenPageLock(req: OpenPageLockAcquireRequest, nowMs = Date.now()): OpenPageLockAcquireResult {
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
  }

  /**
   * Renew an existing `open_page_locks` lease before broadcast.
   * STRICT: every lane row MUST currently exist with matching `lease_id` and `expires_at_ms > nowMs`,
   * failing closed if the lease expired or was acquired by another transaction.
   */
  renewOpenPageLock(req: OpenPageLockAcquireRequest, nowMs = Date.now()): OpenPageLockAcquireResult {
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
  }

  releaseOpenPageLock(req: OpenPageLockReleaseRequest, nowMs = Date.now()): void {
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
  }

  acquireRefillLock(
    req: { lockKey: string; leaseId: string; ttlMs?: number },
    nowMs = Date.now(),
  ): boolean {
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
  }

  releaseRefillLock(
    req: { lockKey: string; leaseId: string; graceTtlMs?: number },
    nowMs = Date.now(),
  ): void {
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
        .exec('SELECT COUNT(*) AS cnt FROM inflight_nullifiers WHERE expires_at_ms >= ?', nowMs)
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

