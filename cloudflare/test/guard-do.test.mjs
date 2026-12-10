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

test('Confirmed revert on self-paying/exempt tx never poisons daily_spend.sponsored_lamports; stats tracks exemptLamports', () => {
  const { db, core } = createSqliteGuard()
  const now = 1_750_000_000_000
  const limits = {
    ipCooldownSec: 0,
    ipMaxSponsoredPerHour: 5,
    ipMaxSponsoredPerDay: 10,
    selfPayPerIpPer10m: 40,
    maxDailySponsoredLamports: 1_000_000,
    maxDailyExemptLamports: 2_000_000,
    maxDailyRevertBurnLamports: 5_000_000,
  }

  // 1. Self-paying tx reverts on-chain -> MUST charge daily_revert_burns only, NOT daily_spend.sponsored_lamports
  const b1 = core.begin({ clientIp: '198.51.100.81', nullifiers: ['nf-sp-rev'], limits }, now)
  assert.equal(b1.allowed, true)
  const a1 = core.authorizeSpend(
    {
      ipHash: b1.ipHash,
      opKind: 'withdraw',
      nullifiers: ['nf-sp-rev'],
      lockOwner: b1.lockOwner,
      selfPaying: true,
      sponsoredLamports: 0,
      hasUntrustedCpiTarget: false,
      maxRevertBurnLamports: 10_000,
      limits,
    },
    now + 50,
  )
  assert.equal(a1.allowed, true)
  assert.ok(a1.reservationId)
  assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM pending_reservations').get().cnt, 1)
  core.commit(
    {
      reservationId: a1.reservationId,
      opKind: 'withdraw',
      ipHash: b1.ipHash,
      nullifiers: ['nf-sp-rev'],
      lockOwner: b1.lockOwner,
      selfPaying: true,
      sponsoredLamports: 15_000,
      recordFailure: true,
    },
    now + 100,
  )
  assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM pending_reservations').get().cnt, 0)
  let st = core.stats(1_000_000n, now + 150)
  assert.equal(st.sponsoredLamports, '0')
  assert.equal(st.sponsoredTxs, 0)
  assert.equal(st.exemptLamports, '0')
  assert.equal(st.burnedRevertLamports, '15000')
  assert.equal(st.revertCount, 1)

  // 2. Successful exempt tx records strictly in exemptLamports, not sponsoredLamports
  const b2 = core.begin({ clientIp: '198.51.100.82', nullifiers: ['nf-ex-ok'], limits }, now + 200)
  assert.equal(b2.allowed, true)
  const a2 = core.authorizeSpend(
    {
      ipHash: b2.ipHash,
      opKind: 'withdraw',
      nullifiers: ['nf-ex-ok'],
      lockOwner: b2.lockOwner,
      selfPaying: false,
      feeExempt: true,
      sponsoredLamports: 0,
      exemptLamports: 25_000,
      hasUntrustedCpiTarget: false,
      maxRevertBurnLamports: 10_000,
      limits,
    },
    now + 220,
  )
  assert.equal(a2.allowed, true)
  assert.ok(a2.reservationId)
  assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM pending_reservations').get().cnt, 1)
  core.commit(
    {
      reservationId: a2.reservationId,
      opKind: 'withdraw',
      ipHash: b2.ipHash,
      nullifiers: ['nf-ex-ok'],
      lockOwner: b2.lockOwner,
      selfPaying: false,
      feeExempt: true,
      sponsoredLamports: 0,
      exemptLamports: 25_000,
      recordFailure: false,
    },
    now + 250,
  )
  assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM pending_reservations').get().cnt, 0)
  st = core.stats(1_000_000n, now + 300)
  assert.equal(st.sponsoredLamports, '0')
  assert.equal(st.exemptLamports, '25000')
})

test('Duplicate/in-flight/revert-breaker-blocked begin() calls do not burn legitimate per-caller quota', () => {
  const { core } = createSqliteGuard()
  const now = 1_750_000_000_000
  const limits = {
    ipCooldownSec: 0,
    ipMaxSponsoredPerHour: 50,
    ipMaxSponsoredPerDay: 50,
    selfPayPerIpPer10m: 40,
    maxDailySponsoredLamports: 10_000_000,
    maxDailyExemptLamports: 10_000_000,
    maxDailyRevertBurnLamports: 10_000_000,
  }

  // First legit call uses 1 of 2 caller slots and holds nf-dup in-flight
  const r1 = core.begin(
    {
      clientIp: '198.51.100.90',
      nullifiers: ['nf-dup'],
      callerId: 'apikey:partner-1',
      callerRateLimitPerMin: 2,
      limits,
    },
    now,
  )
  assert.equal(r1.allowed, true)

  // 5 duplicate in-flight submissions MUST return 409 WITHOUT burning caller quota!
  for (let i = 0; i < 5; i++) {
    const dup = core.begin(
      {
        clientIp: '198.51.100.90',
        nullifiers: ['nf-dup'],
        callerId: 'apikey:partner-1',
        callerRateLimitPerMin: 2,
        limits,
      },
      now + 10 + i,
    )
    assert.equal(dup.allowed, false)
    assert.equal(dup.status, 409)
    assert.equal(dup.code, 'NULLIFIER_IN_FLIGHT')
  }

  // 5 intra-batch duplicate submissions MUST return 400 DUPLICATE_NULLIFIER WITHOUT burning caller quota!
  for (let i = 0; i < 5; i++) {
    const intraDup = core.begin(
      {
        clientIp: '198.51.100.90',
        nullifiers: [`nf-batch-dup-${i}`, `nf-batch-dup-${i}`],
        callerId: 'apikey:partner-1',
        callerRateLimitPerMin: 2,
        limits,
      },
      now + 30 + i,
    )
    assert.equal(intraDup.allowed, false)
    assert.equal(intraDup.status, 400)
    assert.equal(intraDup.code, 'DUPLICATE_NULLIFIER')
  }

  // 5 revert-breaker-blocked submissions MUST return 429 REVERT_BURN_CIRCUIT_BREAKER WITHOUT burning caller quota!
  const blockerBegin = core.begin(
    { clientIp: '198.51.100.91', nullifiers: ['nf-revert-breaker-hold'], limits },
    now + 50,
  )
  assert.equal(blockerBegin.allowed, true)
  const blockerAuth = core.authorizeSpend(
    {
      ipHash: blockerBegin.ipHash,
      opKind: 'withdraw',
      nullifiers: ['nf-revert-breaker-hold'],
      lockOwner: blockerBegin.lockOwner,
      selfPaying: true,
      sponsoredLamports: 0,
      hasUntrustedCpiTarget: false,
      maxRevertBurnLamports: limits.maxDailyRevertBurnLamports,
      limits,
    },
    now + 55,
  )
  assert.equal(blockerAuth.allowed, true)
  for (let i = 0; i < 5; i++) {
    const breakerBlocked = core.begin(
      {
        clientIp: '198.51.100.90',
        nullifiers: [`nf-breaker-${i}`],
        callerId: 'apikey:partner-1',
        callerRateLimitPerMin: 2,
        limits,
      },
      now + 60 + i,
    )
    assert.equal(breakerBlocked.allowed, false)
    assert.equal(breakerBlocked.status, 429)
    assert.equal(breakerBlocked.code, 'REVERT_BURN_CIRCUIT_BREAKER')
  }
  core.release(
    {
      reservationId: blockerAuth.reservationId,
      lockOwner: blockerBegin.lockOwner,
      ipHash: blockerBegin.ipHash,
      nullifiers: ['nf-revert-breaker-hold'],
    },
    now + 80,
  )

  // Second legit call with a fresh nullifier MUST still succeed (2 of 2 caller slots)
  const r2 = core.begin(
    {
      clientIp: '198.51.100.90',
      nullifiers: ['nf-fresh-2'],
      callerId: 'apikey:partner-1',
      callerRateLimitPerMin: 2,
      limits,
    },
    now + 100,
  )
  assert.equal(r2.allowed, true)

  // Third legit call now hits callerRateLimitPerMin = 2 -> 429
  const r3 = core.begin(
    {
      clientIp: '198.51.100.90',
      nullifiers: ['nf-fresh-3'],
      callerId: 'apikey:partner-1',
      callerRateLimitPerMin: 2,
      limits,
    },
    now + 200,
  )
  assert.equal(r3.allowed, false)
  assert.equal(r3.status, 429)
  assert.equal(r3.code, 'RATE_LIMITED')
})

test('WAL vs inline commit settlement is atomically idempotent in both orderings and never double-charges budgets', () => {
  const { db, core } = createSqliteGuard()
  const now = 1_760_000_000_000
  const limits = {
    ipCooldownSec: 0,
    ipMaxSponsoredPerHour: 50,
    ipMaxSponsoredPerDay: 50,
    maxDailySponsoredLamports: 10_000_000,
    maxDailyRevertBurnLamports: 10_000_000,
  }

  // Case A: Inline commit runs FIRST, then cron settlePendingBroadcast races for the same signature
  const b1 = core.begin({ clientIp: '198.51.100.10', nullifiers: ['nf-race-a'], payloadHash: 'a'.repeat(64), limits }, now)
  assert.equal(b1.allowed, true)
  const a1 = core.authorizeSpend(
    {
      ipHash: b1.ipHash,
      opKind: 'transfer',
      nullifiers: ['nf-race-a'],
      lockOwner: b1.lockOwner,
      selfPaying: false,
      sponsoredLamports: 40_000,
      hasUntrustedCpiTarget: false,
      maxRevertBurnLamports: 5_000,
      limits,
    },
    now + 10,
  )
  assert.equal(a1.allowed, true)
  core.recordPendingBroadcast(
    {
      signature: 'sig-race-a',
      payerPubkey: 'payer-1',
      opKind: 'transfer',
      ipHash: b1.ipHash,
      reservationId: a1.reservationId,
      selfPaying: false,
      sponsoredLamports: 40_000,
      burnedFeeLamports: 5_000,
      lastValidBlockHeight: 5000,
      nullifiers: ['nf-race-a'],
      lockOwner: b1.lockOwner,
      payloadHash: 'a'.repeat(64),
    },
    now + 20,
  )

  // Inline confirmSignature commits first
  core.commit(
    {
      reservationId: a1.reservationId,
      opKind: 'transfer',
      ipHash: b1.ipHash,
      nullifiers: ['nf-race-a'],
      lockOwner: b1.lockOwner,
      signature: 'sig-race-a',
      relayerPubkey: 'payer-1',
      selfPaying: false,
      sponsoredLamports: 40_000,
      recordFailure: false,
    },
    now + 30,
  )
  // Cron settlePendingBroadcast races after inline commit -> returns false, zero double-charge
  assert.equal(core.settlePendingBroadcast({ signature: 'sig-race-a', outcome: 'confirmed' }, now + 40), false)
  // Duplicate inline commit call -> ALSO idempotent, zero double-charge
  core.commit(
    {
      reservationId: a1.reservationId,
      opKind: 'transfer',
      ipHash: b1.ipHash,
      nullifiers: ['nf-race-a'],
      lockOwner: b1.lockOwner,
      signature: 'sig-race-a',
      relayerPubkey: 'payer-1',
      selfPaying: false,
      sponsoredLamports: 40_000,
      recordFailure: false,
    },
    now + 50,
  )

  let st = core.stats(10_000_000n, now + 60)
  assert.equal(st.sponsoredLamports, '40000')
  assert.equal(st.sponsoredTxs, 1)
  assert.equal(st.totalTxs, 1)
  const bucketRowA = db
    .prepare('SELECT count FROM rate_buckets WHERE bucket_key = ?')
    .get(`ip:${b1.ipHash}:subsidy_1h`)
  assert.equal(bucketRowA.count, 1)

  // Case B: Cron settlePendingBroadcast runs FIRST (failed revert), then inline confirmSignature races
  const b2 = core.begin({ clientIp: '198.51.100.11', nullifiers: ['nf-race-b'], payloadHash: 'b'.repeat(64), limits }, now + 100)
  assert.equal(b2.allowed, true)
  const a2 = core.authorizeSpend(
    {
      ipHash: b2.ipHash,
      opKind: 'withdraw',
      nullifiers: ['nf-race-b'],
      lockOwner: b2.lockOwner,
      selfPaying: true,
      sponsoredLamports: 0,
      hasUntrustedCpiTarget: false,
      maxRevertBurnLamports: 12_000,
      limits,
    },
    now + 110,
  )
  assert.equal(a2.allowed, true)
  core.recordPendingBroadcast(
    {
      signature: 'sig-race-b',
      payerPubkey: 'payer-1',
      opKind: 'withdraw',
      ipHash: b2.ipHash,
      reservationId: a2.reservationId,
      selfPaying: true,
      sponsoredLamports: 0,
      burnedFeeLamports: 12_000,
      lastValidBlockHeight: 5000,
      nullifiers: ['nf-race-b'],
      lockOwner: b2.lockOwner,
      payloadHash: 'b'.repeat(64),
    },
    now + 120,
  )

  assert.equal(core.settlePendingBroadcast({ signature: 'sig-race-b', outcome: 'failed' }, now + 130), true)
  // Inline confirmSignature finishes late and calls commit() -> must NOT double-charge revert burn or fail_1h
  core.commit(
    {
      reservationId: a2.reservationId,
      opKind: 'withdraw',
      ipHash: b2.ipHash,
      nullifiers: ['nf-race-b'],
      lockOwner: b2.lockOwner,
      signature: 'sig-race-b',
      relayerPubkey: 'payer-1',
      selfPaying: true,
      sponsoredLamports: 12_000,
      recordFailure: true,
    },
    now + 140,
  )

  st = core.stats(10_000_000n, now + 150)
  assert.equal(st.burnedRevertLamports, '12000')
  assert.equal(st.revertCount, 1)
  const revertBucketB = db
    .prepare('SELECT count FROM rate_buckets WHERE bucket_key = ?')
    .get(`ip:${b2.ipHash}:revert_1h`)
  assert.equal(revertBucketB.count, 1)

  // Non-WAL commit without signature still records normally
  core.commit(
    {
      opKind: 'transfer',
      ipHash: b2.ipHash,
      nullifiers: [],
      selfPaying: false,
      sponsoredLamports: 5_000,
      recordFailure: false,
    },
    now + 160,
  )
  st = core.stats(10_000_000n, now + 170)
  assert.equal(st.sponsoredLamports, '45000')
  assert.equal(st.sponsoredTxs, 2)

  // settled_signatures rows survive 25h (7-day safety retention) and are pruned past 7d,
  // while unresolved pending_broadcasts rows MUST survive past 8d until reconciliation settles them.
  assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM settled_signatures').get().cnt, 2)
  core.recordPendingBroadcast(
    {
      signature: 'sig-unsettled-survives-8d',
      payerPubkey: 'payer-1',
      ipHash: 'ip-1',
      opKind: 'transfer',
      selfPaying: false,
      sponsoredLamports: 12_000,
      burnedFeeLamports: 5_000,
      lastValidBlockHeight: 999_999,
      nullifiers: [],
    },
    now,
  )
  core.prune(now + 25 * 60 * 60 * 1000)
  assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM settled_signatures').get().cnt, 2)
  core.prune(now + 8 * 24 * 60 * 60 * 1000)
  assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM settled_signatures').get().cnt, 0)
  assert.equal(
    db.prepare('SELECT COUNT(*) AS cnt FROM pending_broadcasts').get().cnt,
    1,
    'Unresolved pending_broadcasts MUST NOT be deleted purely by age before reconciliation settles them',
  )
})

test('Per-IP replay_1m throttle caps repeated idempotent replay hammering at 429 RATE_LIMITED', async () => {
  const { REPLAY_PER_IP_PER_MIN } = await import('../src/guard-core.ts')
  const { core } = createSqliteGuard()
  const now = 1_760_000_000_000
  const hash = 'd'.repeat(64)

  const b1 = core.begin({ clientIp: '2001:db8:abcd:1::1', nullifiers: ['nf-replay-rl'], payloadHash: hash }, now)
  assert.equal(b1.allowed, true)
  core.commit(
    {
      ipHash: b1.ipHash,
      lockOwner: b1.lockOwner,
      opKind: 'transfer',
      nullifiers: ['nf-replay-rl'],
      signature: 'sig-replay-rl',
      relayerPubkey: 'payer-1',
      selfPaying: false,
      sponsoredLamports: 10_000,
    },
    now + 10,
  )

  // Rotate low 64 bits within same IPv6 /64: all count against the same replay_1m bucket
  for (let i = 1; i <= REPLAY_PER_IP_PER_MIN; i++) {
    const r = core.begin(
      { clientIp: `2001:db8:abcd:1::${i.toString(16)}`, nullifiers: ['nf-replay-rl'], payloadHash: hash },
      now + 100 + i,
    )
    assert.equal(r.allowed, false)
    assert.equal(r.status, 200)
    assert.equal(r.idempotentReplay?.signature, 'sig-replay-rl')
  }

  const throttled = core.begin(
    { clientIp: '2001:db8:abcd:1::ffff', nullifiers: ['nf-replay-rl'], payloadHash: hash },
    now + 1_000,
  )
  assert.equal(throttled.allowed, false)
  assert.equal(throttled.status, 429)
  assert.equal(throttled.code, 'RATE_LIMITED')
  assert.equal(throttled.idempotentReplay, undefined)
})

test('RelayGuardCore atomic transaction rolls back partial writes on error & timingSafeEqualStr compares SHA-256 digests', async () => {
  const { DatabaseSync } = await import('node:sqlite')
  const { RelayGuardCore } = await import('../src/guard-core.ts')
  const { timingSafeEqualStr } = await import('../src/solana/codec.ts')

  assert.equal(timingSafeEqualStr('secret-token', 'secret-token'), true)
  assert.equal(timingSafeEqualStr('secret-token', 'secret-tokeN'), false)
  assert.equal(timingSafeEqualStr('short', 'much-longer-secret-value'), false)
  assert.equal(timingSafeEqualStr('', ''), true)
  assert.equal(timingSafeEqualStr('', 'non-empty'), false)

  // Inject a fault mid-commit (after daily_spend update, when updating rate_buckets) to prove full rollback
  const db = new DatabaseSync(':memory:')
  let failOnBucketWrite = false
  let txDepth = 0
  const sql = {
    exec(query, ...bindings) {
      if (failOnBucketWrite && /INSERT INTO rate_buckets/i.test(query)) {
        throw new Error('injected storage failure')
      }
      const trimmed = query.trim()
      if (/^(SELECT|PRAGMA)\b/i.test(trimmed)) {
        const rows = db.prepare(query).all(...bindings)
        return { toArray: () => rows, one: () => rows[0] ?? {} }
      }
      if (bindings.length === 0) {
        db.exec(query)
        return { toArray: () => [], one: () => ({}) }
      }
      db.prepare(query).run(...bindings)
      return { toArray: () => [], one: () => ({}) }
    },
    transaction(fn) {
      if (txDepth > 0) {
        txDepth += 1
        try {
          return fn()
        } finally {
          txDepth -= 1
        }
      }
      txDepth = 1
      db.exec('BEGIN IMMEDIATE')
      try {
        const res = fn()
        db.exec('COMMIT')
        return res
      } catch (err) {
        try {
          db.exec('ROLLBACK')
        } catch {}
        throw err
      } finally {
        txDepth = 0
      }
    },
  }
  const core = new RelayGuardCore(sql)
  const now = 1_760_000_000_000
  const b = core.begin({ clientIp: '198.51.100.77', nullifiers: ['nf-tx-rb'] }, now)
  assert.equal(b.allowed, true)
  failOnBucketWrite = true
  assert.throws(
    () =>
      core.commit(
        {
          ipHash: b.ipHash,
          lockOwner: b.lockOwner,
          opKind: 'transfer',
          nullifiers: ['nf-tx-rb'],
          signature: 'sig-tx-rb',
          relayerPubkey: 'payer-1',
          selfPaying: false,
          sponsoredLamports: 99_000,
        },
        now + 50,
      ),
    /injected storage failure/,
  )
  failOnBucketWrite = false
  // Verify daily_spend, settled_signatures, and inflight_nullifiers were ALL rolled back cleanly
  assert.equal(core.stats(1_000_000n, now + 60).sponsoredLamports, '0')
  assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM settled_signatures').get().cnt, 0)
  const nfRow = db.prepare('SELECT tx_status FROM inflight_nullifiers WHERE nf_hex = ?').get('nf-tx-rb')
  assert.equal(nfRow.tx_status, 'inflight')
})

test('Unsettled pending_broadcasts keep daily sponsored/exempt/revert-burn budgets held past reservation pruning', () => {
  const { core, db } = createSqliteGuard()
  const now = 1_760_000_000_000
  const limits = {
    maxDailySponsoredLamports: 100_000,
    maxDailyExemptLamports: 100_000,
    maxDailyRevertBurnLamports: 50_000,
    ipMaxSponsoredPerHour: 10,
    ipMaxSponsoredPerDay: 20,
    ipCooldownSec: 0,
    selfPayPerIpPer10m: 20,
  }

  // 1. Authorize + record a sponsored broadcast using 80k of the 100k daily sponsored cap
  const b1 = core.begin({ clientIp: '198.51.100.1', nullifiers: ['nf-unsettled-1'], limits }, now)
  assert.equal(b1.allowed, true)
  const a1 = core.authorizeSpend(
    {
      ipHash: b1.ipHash,
      opKind: 'transfer',
      nullifiers: ['nf-unsettled-1'],
      lockOwner: b1.lockOwner,
      selfPaying: false,
      sponsoredLamports: 80_000,
      maxRevertBurnLamports: 10_000,
      limits,
    },
    now + 10,
  )
  assert.equal(a1.allowed, true)
  core.recordPendingBroadcast(
    {
      signature: 'sig-unsettled-1',
      payerPubkey: 'payer-1',
      opKind: 'transfer',
      ipHash: b1.ipHash,
      reservationId: a1.reservationId,
      selfPaying: false,
      sponsoredLamports: 80_000,
      burnedFeeLamports: 10_000,
      lastValidBlockHeight: 1000,
      nullifiers: ['nf-unsettled-1'],
      lockOwner: b1.lockOwner,
    },
    now + 20,
  )

  // Verify no double counting while reservation still exists (80k held + 20k request == 100k <= cap -> allowed!)
  const bSmall = core.begin({ clientIp: '198.51.100.2', nullifiers: ['nf-unsettled-small'], limits }, now + 30)
  assert.equal(bSmall.allowed, true)
  const aSmall = core.authorizeSpend(
    {
      ipHash: bSmall.ipHash,
      opKind: 'transfer',
      nullifiers: ['nf-unsettled-small'],
      lockOwner: bSmall.lockOwner,
      selfPaying: false,
      sponsoredLamports: 20_000,
      maxRevertBurnLamports: 5_000,
      limits,
    },
    now + 40,
  )
  assert.equal(aSmall.allowed, true, 'must not double-count reservation + pending_broadcasts')
  core.release({ reservationId: aSmall.reservationId, lockOwner: bSmall.lockOwner, ipHash: bSmall.ipHash, nullifiers: ['nf-unsettled-small'] }, now + 50)

  // 2. Advance past the 180s pending_reservations TTL (+ up to 60s coarse bucket ceiling) so pending_reservations is pruned
  const afterResPrune = now + 245_000
  core.prune(afterResPrune)
  assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM pending_reservations').get().cnt, 0)
  assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM pending_broadcasts').get().cnt, 1)

  // A second 30k request MUST still be denied (80k unsettled + 30k > 100k cap)!
  const b2 = core.begin({ clientIp: '198.51.100.3', nullifiers: ['nf-unsettled-2'], limits }, afterResPrune + 10)
  assert.equal(b2.allowed, true)
  const a2 = core.authorizeSpend(
    {
      ipHash: b2.ipHash,
      opKind: 'transfer',
      nullifiers: ['nf-unsettled-2'],
      lockOwner: b2.lockOwner,
      selfPaying: false,
      sponsoredLamports: 30_000,
      maxRevertBurnLamports: 5_000,
      limits,
    },
    afterResPrune + 20,
  )
  assert.equal(a2.allowed, false)
  assert.equal(a2.status, 429)
  assert.equal(a2.code, 'RATE_LIMITED')

  // 3. Once the pending broadcast settles as expired (0 lamports spent), budget frees up cleanly
  assert.equal(core.settlePendingBroadcast({ signature: 'sig-unsettled-1', outcome: 'expired' }, afterResPrune + 30), true)
  const b3 = core.begin({ clientIp: '198.51.100.4', nullifiers: ['nf-unsettled-3'], limits }, afterResPrune + 40)
  assert.equal(b3.allowed, true)
  const a3 = core.authorizeSpend(
    {
      ipHash: b3.ipHash,
      opKind: 'transfer',
      nullifiers: ['nf-unsettled-3'],
      lockOwner: b3.lockOwner,
      selfPaying: false,
      sponsoredLamports: 90_000,
      maxRevertBurnLamports: 5_000,
      limits,
    },
    afterResPrune + 50,
  )
  assert.equal(a3.allowed, true)
})

test('UTC midnight rollover debits authorization day consistently without breaking next-day or previous-day caps', () => {
  const { core } = createSqliteGuard()
  const day1Late = Date.UTC(2026, 11, 9, 23, 59, 50) // 2026-12-09T23:59:50Z
  const day2Early = Date.UTC(2026, 11, 10, 0, 0, 10) // 2026-12-10T00:00:10Z
  const limits = {
    maxDailySponsoredLamports: 100,
    maxDailyRevertBurnLamports: 100,
    ipMaxSponsoredPerHour: 10,
    ipMaxSponsoredPerDay: 20,
    ipCooldownSec: 0,
    selfPayPerIpPer10m: 20,
  }

  // Authorize 100 lamports on day1 and record pending broadcast before midnight
  const b1 = core.begin({ clientIp: '198.51.100.1', nullifiers: ['nf-mid-1'], limits }, day1Late)
  assert.equal(b1.allowed, true)
  const a1 = core.authorizeSpend(
    {
      ipHash: b1.ipHash,
      opKind: 'transfer',
      nullifiers: ['nf-mid-1'],
      lockOwner: b1.lockOwner,
      selfPaying: false,
      sponsoredLamports: 100,
      maxRevertBurnLamports: 10,
      limits,
    },
    day1Late + 1,
  )
  assert.equal(a1.allowed, true)
  core.recordPendingBroadcast(
    {
      signature: 'sig-mid-1',
      payerPubkey: 'payer-1',
      opKind: 'transfer',
      ipHash: b1.ipHash,
      reservationId: a1.reservationId,
      selfPaying: false,
      sponsoredLamports: 100,
      burnedFeeLamports: 10,
      lastValidBlockHeight: 1000,
      nullifiers: ['nf-mid-1'],
      lockOwner: b1.lockOwner,
    },
    day1Late + 2,
  )

  // Confirm after UTC midnight (day2Early): MUST debit day1 (2026-12-09), NOT day2 (2026-12-10)!
  core.commit(
    {
      reservationId: a1.reservationId,
      lockOwner: b1.lockOwner,
      ipHash: b1.ipHash,
      opKind: 'transfer',
      nullifiers: ['nf-mid-1'],
      signature: 'sig-mid-1',
      sponsoredLamports: 100,
      selfPaying: false,
    },
    day2Early,
  )
  assert.equal(core.getDailySponsoredLamports('2026-12-09'), 100n)
  assert.equal(core.getDailySponsoredLamports('2026-12-10'), 0n)

  // A full 100-lamport request on day2 is still permitted (cap = 100, day2 spent = 0)
  const b2 = core.begin({ clientIp: '198.51.100.2', nullifiers: ['nf-mid-2'], limits }, day2Early + 5)
  assert.equal(b2.allowed, true)
  const a2 = core.authorizeSpend(
    {
      ipHash: b2.ipHash,
      opKind: 'transfer',
      nullifiers: ['nf-mid-2'],
      lockOwner: b2.lockOwner,
      selfPaying: false,
      sponsoredLamports: 100,
      maxRevertBurnLamports: 10,
      limits,
    },
    day2Early + 6,
  )
  assert.equal(a2.allowed, true)
})

test('checkSponsorEligibility detects daily budget, cooldown, and hourly/daily IP caps without mutating state', () => {
  const { core } = createSqliteGuard()
  const now = 1_760_000_000_000
  const limits = {
    maxDailySponsoredLamports: 100_000,
    maxDailyRevertBurnLamports: 100_000,
    ipMaxSponsoredPerHour: 2,
    ipMaxSponsoredPerDay: 3,
    ipCooldownSec: 15,
    selfPayPerIpPer10m: 20,
  }

  // Initially eligible
  assert.equal(
    core.checkSponsorEligibility({ clientIp: '198.51.100.77', sponsoredLamports: 20_000, limits }, now).eligible,
    true,
  )

  // Commit one sponsored tx (20_000 lamports)
  const b1 = core.begin({ clientIp: '198.51.100.77', nullifiers: ['nf-elig-1'], limits }, now)
  const a1 = core.authorizeSpend(
    {
      ipHash: b1.ipHash,
      opKind: 'withdraw',
      nullifiers: ['nf-elig-1'],
      lockOwner: b1.lockOwner,
      selfPaying: false,
      sponsoredLamports: 20_000,
      maxRevertBurnLamports: 5_000,
      limits,
    },
    now + 10,
  )
  core.commit(
    {
      reservationId: a1.reservationId,
      lockOwner: b1.lockOwner,
      ipHash: b1.ipHash,
      opKind: 'withdraw',
      nullifiers: ['nf-elig-1'],
      signature: 'sig-elig-1',
      sponsoredLamports: 20_000,
      selfPaying: false,
    },
    now + 20,
  )

  // Within 15s cooldown -> ineligible
  assert.equal(
    core.checkSponsorEligibility({ clientIp: '198.51.100.77', sponsoredLamports: 20_000, limits }, now + 5_000).eligible,
    false,
  )
  // After cooldown -> eligible again
  assert.equal(
    core.checkSponsorEligibility({ clientIp: '198.51.100.77', sponsoredLamports: 20_000, limits }, now + 20_000).eligible,
    true,
  )
  // Daily budget exceeded -> ineligible even for a fresh IP
  assert.equal(
    core.checkSponsorEligibility({ clientIp: '198.51.100.88', sponsoredLamports: 85_000, limits }, now + 20_000).eligible,
    false,
  )
})
