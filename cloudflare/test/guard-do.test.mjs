import assert from 'node:assert/strict'
import test from 'node:test'
import { normalizeClientIpForRateLimit } from '../src/guard-core.ts'
import { createSqliteGuard } from './helpers.mjs'

test('SQLite schema enforces zero IP-nullifier and zero IP-lane linkage plus RAM-only daily salt', () => {
  const { db, core } = createSqliteGuard()

  const tables = db
    .prepare("SELECT name FROM sqlite_master WHERE type='table'")
    .all()
    .map((r) => r.name)
  assert.equal(tables.includes('daily_ip_salts'), false, 'daily_ip_salts must NEVER exist on disk')
  assert.ok(tables.includes('inflight_nullifiers'))
  assert.ok(tables.includes('open_page_locks'))
  assert.ok(tables.includes('pending_broadcasts'))

  const nfCols = db.prepare('PRAGMA table_info(inflight_nullifiers)').all().map((r) => r.name)
  assert.equal(nfCols.includes('ip_hash'), false)
  assert.equal(nfCols.includes('client_ip'), false)

  const lockCols = db.prepare('PRAGMA table_info(open_page_locks)').all().map((r) => r.name)
  assert.equal(lockCols.includes('ip_hash'), false)
  assert.equal(lockCols.includes('client_ip'), false)

  // RAM-only UTC-day salt rollover changes IP hash and purges prior day's salt
  const day1 = Date.UTC(2026, 5, 1, 23, 59, 0)
  const day2 = Date.UTC(2026, 5, 2, 0, 0, 5)
  const h1 = core.hashClientIp('203.0.113.42', day1)
  const h1Repeat = core.hashClientIp('203.0.113.42', day1 + 1000)
  assert.equal(h1, h1Repeat)
  const h2 = core.hashClientIp('203.0.113.42', day2)
  assert.notEqual(h1, h2)
  assert.deepEqual(core.getActiveSaltDays(), ['2026-06-02'])
})

test('IPv6 /64 prefix and IPv4-mapped IPv6 normalization prevent subnet bypass', () => {
  assert.equal(
    normalizeClientIpForRateLimit('2001:db8:abcd:0012:1111:2222:3333:4444'),
    normalizeClientIpForRateLimit('2001:db8:abcd:12::ffff'),
  )
  assert.equal(normalizeClientIpForRateLimit('::ffff:198.51.100.7'), '198.51.100.7')
})

test('Nullifier in-flight 409, contested lockOwner TOCTOU 409, and 90s pending extension', () => {
  const { core } = createSqliteGuard()
  const now = 1_760_000_000_000

  const b1 = core.begin({ clientIp: '198.51.100.1', nullifiers: ['nfA'] }, now)
  assert.equal(b1.allowed, true)

  const dup = core.begin({ clientIp: '198.51.100.2', nullifiers: ['nfA'] }, now + 1000)
  assert.equal(dup.allowed, false)
  assert.equal(dup.status, 409)
  assert.equal(dup.code, 'NULLIFIER_IN_FLIGHT')

  // Contested lockOwner inside authorizeSpend returns 409
  const contested = core.authorizeSpend(
    {
      ipHash: b1.ipHash,
      opKind: 'transfer',
      nullifiers: ['nfA'],
      lockOwner: 'wrong-owner-token',
      sponsoredLamports: 10_000,
      selfPaying: false,
      limits: {
        maxDailySponsoredLamports: 100_000_000,
        ipMaxSponsoredPerHour: 10,
        ipMaxSponsoredPerDay: 20,
        ipCooldownSec: 0,
        selfPayPerIpPer10m: 40,
      },
    },
    now + 2000,
  )
  assert.equal(contested.allowed, false)
  assert.equal(contested.status, 409)

  // Pending broadcast extends nullifier TTL to 90s
  core.recordPendingBroadcast(
    {
      signature: 'sigPending1',
      payerPubkey: 'payer1',
      ipHash: b1.ipHash,
      opKind: 'transfer',
      selfPaying: false,
      sponsoredLamports: 10_000,
      burnedFeeLamports: 6_000,
      lastValidBlockHeight: 1000,
      nullifiers: ['nfA'],
      lockOwner: b1.lockOwner,
    },
    now + 2000,
  )
  // At +60s (> 45s default TTL, < 90s pending TTL), nfA must still be locked
  const stillLocked = core.begin({ clientIp: '198.51.100.9', nullifiers: ['nfA'] }, now + 62_000)
  assert.equal(stillLocked.allowed, false)
  assert.equal(stillLocked.status, 409)
})

test('Revert-burn global circuit breaker and open_page_locks renewal/grace work atomically', () => {
  const { core } = createSqliteGuard()
  const now = 1_760_000_000_000

  const b1 = core.begin({ clientIp: '198.51.100.3', nullifiers: ['nfBurn'] }, now)
  core.commit(
    {
      ipHash: b1.ipHash,
      lockOwner: b1.lockOwner,
      opKind: 'exec_escrow',
      nullifiers: ['nfBurn'],
      sponsoredLamports: 25_000,
      selfPaying: false,
      recordFailure: true,
    },
    now + 500,
  )

  const blocked = core.begin(
    {
      clientIp: '198.51.100.4',
      nullifiers: ['nfNext'],
      limits: {
        ipCooldownSec: 0,
        ipMaxSponsoredPerHour: 10,
        ipMaxSponsoredPerDay: 10,
        maxDailySponsoredLamports: 1_000_000,
        maxDailyRevertBurnLamports: 25_000,
      },
    },
    now + 1000,
  )
  assert.equal(blocked.allowed, false)
  assert.equal(blocked.status, 429)
  assert.equal(blocked.code, 'REVERT_BURN_CIRCUIT_BREAKER')

  // open_page_locks acquire, contention, renew, and 12s grace
  const l1 = core.acquireOpenPageLock({ poolId: 0, laneIds: [0, 1], leaseId: 'leaseA', ttlMs: 60_000 }, now)
  assert.equal(l1.allowed, true)
  const l2 = core.acquireOpenPageLock({ poolId: 0, laneIds: [1], leaseId: 'leaseB', ttlMs: 60_000 }, now + 1000)
  assert.equal(l2.allowed, false)
  assert.equal(l2.busyLaneId, 1)

  const renew = core.renewOpenPageLock({ poolId: 0, laneIds: [0, 1], leaseId: 'leaseA', ttlMs: 60_000 }, now + 10_000)
  assert.equal(renew.allowed, true)

  core.releaseOpenPageLock({ poolId: 0, laneIds: [0, 1], leaseId: 'leaseA', graceTtlMs: 12_000 }, now + 15_000)
  // Still locked at +20s (within 12s grace)
  assert.equal(
    core.acquireOpenPageLock({ poolId: 0, laneIds: [0], leaseId: 'leaseB' }, now + 20_000).allowed,
    false,
  )
  // Released after +27.5s
  assert.equal(
    core.acquireOpenPageLock({ poolId: 0, laneIds: [0], leaseId: 'leaseB' }, now + 27_500).allowed,
    true,
  )
  // Strict renewOpenPageLock rejects leaseA once leaseA has expired/been lost (even after release)
  core.releaseOpenPageLock({ poolId: 0, laneIds: [0], leaseId: 'leaseB' }, now + 28_000)
  assert.equal(
    core.renewOpenPageLock({ poolId: 0, laneIds: [0], leaseId: 'leaseA' }, now + 28_500).allowed,
    false,
  )
})

test('SPONSORED_PER_IP_PER_HOUR=0 / DAY=0 / MAX_DAILY_SPONSORED_SOL=0 do not brick clean self-pay traffic', () => {
  const { core } = createSqliteGuard()
  const now = 1_750_000_500_000
  const zeroSponsorLimits = {
    maxDailySponsoredLamports: 0,
    maxDailyRevertBurnLamports: 50_000_000,
    ipMaxSponsoredPerHour: 0,
    ipMaxSponsoredPerDay: 0,
    ipCooldownSec: 15,
    selfPayPerIpPer10m: 40,
  }
  const begin = core.begin(
    {
      clientIp: '198.51.100.77',
      nullifiers: ['nf-commercial-1'],
      limits: zeroSponsorLimits,
    },
    now,
  )
  assert.equal(begin.allowed, true)
  const auth = core.authorizeSpend(
    {
      ipHash: begin.ipHash,
      nullifiers: ['nf-commercial-1'],
      lockOwner: begin.lockOwner,
      selfPaying: true,
      sponsoredLamports: 0,
      hasUntrustedCpiTarget: true,
      maxRevertBurnLamports: 10_000,
      limits: zeroSponsorLimits,
    },
    now + 50,
  )
  assert.equal(auth.allowed, true)

  // Sponsored traffic MUST still be denied (429) when all sponsored caps are 0
  const beginSpon = core.begin(
    {
      clientIp: '198.51.100.78',
      nullifiers: ['nf-commercial-spon-1'],
      limits: zeroSponsorLimits,
    },
    now + 100,
  )
  assert.equal(beginSpon.allowed, true)
  const deniedSpon = core.authorizeSpend(
    {
      ipHash: beginSpon.ipHash,
      nullifiers: ['nf-commercial-spon-1'],
      lockOwner: beginSpon.lockOwner,
      selfPaying: false,
      sponsoredLamports: 10_000,
      hasUntrustedCpiTarget: false,
      maxRevertBurnLamports: 10_000,
      limits: zeroSponsorLimits,
    },
    now + 150,
  )
  assert.equal(deniedSpon.allowed, false)
  assert.equal(deniedSpon.status, 429)
})
