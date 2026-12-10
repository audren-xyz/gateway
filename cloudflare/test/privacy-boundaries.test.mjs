import assert from 'node:assert/strict'
import { DatabaseSync } from 'node:sqlite'
import test from 'node:test'
import { loadGatewayConfig } from '../src/config.ts'
import { validateGatewaySubmission } from '../src/firewall.ts'
import { RelayGuardCore } from '../src/guard-core.ts'
import {
  clearGatewayRuntimeCaches,
  computeSubmitPayloadHash,
  handleGatewayRequest,
} from '../src/router.ts'
import {
  DEFAULT_AUDREN_PROGRAM_ID_STR,
  PROTOCOL_VERSION,
  deriveBundlePda,
  deriveMemoPda,
  deriveNfPagePda,
  derivePoolPda,
  deriveRentVaultPda,
  deriveSiblingPda,
  deriveSubrootPda,
  deriveTreePda,
} from '../src/solana/audren.ts'
import {
  CLASSIC_TOKEN_PROGRAM_ID_STR,
  SYSTEM_PROGRAM_ID_STR,
  WSOL_MINT_STR,
  base58Encode,
  toBase64,
} from '../src/solana/codec.ts'
import {
  createSqliteGuard,
  makeMockExecCtx,
  makePubkey,
  makeSigner,
  makeValidExecEscrowPayload,
  makeValidTransactPayload,
} from './helpers.mjs'

function makePoolStateBytes() {
  const b = new Uint8Array(256)
  b.set(new TextEncoder().encode('AUDQPL01'), 0)
  b[8] = PROTOCOL_VERSION
  b[9] = 255 // bump
  b[10] = 0 // PAUSE_OPEN
  const dv = new DataView(b.buffer)
  dv.setUint32(12, 0, true) // pool_id
  dv.setBigUint64(16, 32n, true) // root_epoch_interval
  b[24] = 0 // vk_id
  dv.setBigUint64(96, 1_000_000n, true) // note_rent_fee
  dv.setBigUint64(104, 120_000n, true) // nf_rent_fee
  dv.setBigUint64(112, 6_000_000n, true) // kem_rent_fee
  return b
}

function makeTreeStateBytes() {
  const b = new Uint8Array(4_816)
  b.set(new TextEncoder().encode('AUDQTR01'), 0)
  b[8] = PROTOCOL_VERSION
  b[9] = 255 // bump
  b[10] = 254 // rent_bump
  new DataView(b.buffer).setUint32(12, 0, true) // pool_id
  return b
}

function makeEmptyAccountBytes(len = 64) {
  return new Uint8Array(len)
}

function makeMockRpc({
  signerPubkeyB58,
  lastValidBlockHeight = 5000,
  sendError = null,
  confirmStatus = 'confirmed',
  onSend = null,
  observedHeaders = [],
  sendObservedHeaders = [],
}) {
  const poolPda = base58Encode(derivePoolPda(0, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const treePda = base58Encode(deriveTreePda(0, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const rentVault = base58Encode(deriveRentVaultPda(0, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const bundlePda = base58Encode(deriveBundlePda(0, 0n, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const siblingPda = base58Encode(deriveSiblingPda(0, 0n, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const srPda = base58Encode(deriveSubrootPda(0, 0n, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const memoPda = base58Encode(deriveMemoPda(0, 0n, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const nfPda = base58Encode(deriveNfPagePda(0, 0n, DEFAULT_AUDREN_PROGRAM_ID_STR).address)

  const accountMap = new Map([
    [signerPubkeyB58, { lamports: 5_000_000_000, owner: SYSTEM_PROGRAM_ID_STR, data: ['', 'base64'] }],
    [poolPda, { lamports: 1_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: [toBase64(makePoolStateBytes()), 'base64'] }],
    [treePda, { lamports: 1_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: [toBase64(makeTreeStateBytes()), 'base64'] }],
    [rentVault, { lamports: 500_000_000, owner: SYSTEM_PROGRAM_ID_STR, data: ['', 'base64'] }],
    [bundlePda, { lamports: 10_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: [toBase64(makeEmptyAccountBytes()), 'base64'] }],
    [siblingPda, { lamports: 10_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: [toBase64(makeEmptyAccountBytes()), 'base64'] }],
    [srPda, { lamports: 10_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: [toBase64(makeEmptyAccountBytes()), 'base64'] }],
    [memoPda, { lamports: 10_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: [toBase64(makeEmptyAccountBytes()), 'base64'] }],
    [nfPda, { lamports: 10_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: [toBase64(makeEmptyAccountBytes()), 'base64'] }],
    [
      'SysvarRent111111111111111111111111111111111',
      {
        lamports: 1,
        owner: 'Sysvar1111111111111111111111111111111111111',
        data: [
          toBase64(
            (() => {
              const r = new Uint8Array(17)
              const dv = new DataView(r.buffer)
              dv.setBigUint64(0, 3480n, true)
              dv.setFloat64(8, 2.0, true)
              r[16] = 50
              return r
            })(),
          ),
          'base64',
        ],
      },
    ],
  ])

  let sendCount = 0
  const fetchMock = async (url, init) => {
    const req = JSON.parse(String(init?.body ?? '{}'))
    const hdrs = Object.fromEntries(
      Object.entries(init?.headers ?? {}).map(([k, v]) => [k.toLowerCase(), String(v)]),
    )
    if (req.method === 'sendTransaction') {
      sendCount++
      sendObservedHeaders.push(hdrs)
      if (onSend) await onSend(req)
      if (sendError) {
        if (sendError.httpStatus) {
          return new Response('upstream error', { status: sendError.httpStatus })
        }
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, error: { code: sendError.code, message: sendError.message } }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        )
      }
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: 'MockSig11111111111111111111111111111111111111' }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    }

    observedHeaders.push({ url: String(url), method: req.method, headers: hdrs })

    if (req.method === 'getMinimumBalanceForRentExemption') {
      const len = req.params[0] ?? 0
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id: 1, result: Math.max(890_880, (len + 128) * 6_960) }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )
    }
    if (req.method === 'getMultipleAccounts') {
      const keys = req.params[0]
      const value = keys.map((k) => accountMap.get(k) ?? null)
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id: 1, result: { context: { slot: 12345 }, value } }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )
    }
    if (req.method === 'getGenesisHash') {
      return new Response(
        JSON.stringify({ jsonrpc: '2.0', id: 1, result: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG' }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )
    }
    if (req.method === 'getEpochInfo') {
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { epoch: 800 } }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    }
    if (req.method === 'getLatestBlockhash') {
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            value: {
              blockhash: '11111111111111111111111111111111',
              lastValidBlockHeight,
            },
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )
    }
    if (req.method === 'simulateTransaction') {
      const watch = req.params[1]?.accounts?.addresses ?? []
      const accounts = watch.map((k) => {
        if (k === signerPubkeyB58) {
          return { lamports: 4_999_995_000, owner: SYSTEM_PROGRAM_ID_STR, data: ['', 'base64'] }
        }
        return accountMap.get(k) ?? null
      })
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            context: { slot: 12345 },
            value: { err: null, logs: [], unitsConsumed: 180_000, accounts },
          },
        }),
        { status: 200, headers: { 'content-type': 'application/json' } },
      )
    }
    if (req.method === 'getSignatureStatuses') {
      const value =
        confirmStatus === 'confirmed'
          ? [{ confirmationStatus: 'confirmed', err: null, slot: 12346 }]
          : [null]
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, result: { value } }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    }
    throw new Error(`Unexpected mock RPC method: ${req.method} at ${url}`)
  }

  return { fetchMock, getSendCount: () => sendCount }
}

test('pending_broadcasts has zero ip_hash/reservation_id on disk and fails closed on non-conforming schemas', () => {
  // 1. Fresh DB has zero ip_hash or reservation_id columns
  const { db } = createSqliteGuard()
  const cols = db.prepare('PRAGMA table_info(pending_broadcasts)').all().map((r) => r.name)
  assert.equal(cols.includes('ip_hash'), false, 'pending_broadcasts must NEVER persist ip_hash')
  assert.equal(
    cols.includes('reservation_id'),
    false,
    'pending_broadcasts must NEVER persist reservation_id',
  )

  // 2. Non-conforming SQLite table containing ip_hash + reservation_id fails closed on startup
  const badDb = new DatabaseSync(':memory:')
  badDb.exec(`
    CREATE TABLE pending_broadcasts (
      signature TEXT PRIMARY KEY,
      payer_pubkey TEXT NOT NULL,
      ip_hash TEXT NOT NULL,
      op_kind TEXT NOT NULL,
      self_paying INTEGER NOT NULL,
      fee_exempt INTEGER NOT NULL DEFAULT 0,
      sponsored_lamports INTEGER NOT NULL,
      exempt_lamports INTEGER NOT NULL DEFAULT 0,
      burned_fee_lamports INTEGER NOT NULL,
      last_valid_block_height INTEGER NOT NULL,
      reservation_id TEXT,
      created_at_ms INTEGER NOT NULL
    );
  `)
  const sql = {
    exec(query, ...bindings) {
      const trimmed = query.trim()
      if (/^(SELECT|PRAGMA)\b/i.test(trimmed)) {
        const rows = badDb.prepare(query).all(...bindings)
        return { toArray: () => rows, one: () => rows[0] ?? {} }
      }
      if (bindings.length === 0) {
        badDb.exec(query)
        return { toArray: () => [], one: () => ({}) }
      }
      badDb.prepare(query).run(...bindings)
      return { toArray: () => [], one: () => ({}) }
    },
    transaction(fn) {
      badDb.exec('BEGIN IMMEDIATE')
      try {
        const res = fn()
        badDb.exec('COMMIT')
        return res
      } catch (err) {
        try { badDb.exec('ROLLBACK') } catch {}
        throw err
      }
    },
  }
  assert.throws(
    () => new RelayGuardCore(sql),
    /Non-conforming RelayGuard SQLite schema/,
    'RelayGuardCore must fail closed if pending_broadcasts has ip_hash or reservation_id columns',
  )
})

test('Block-height-driven nullifier expiry evicts expired broadcast locks immediately while keeping confirmed replay grace', () => {
  const { core } = createSqliteGuard()
  const now = 1_760_000_000_000
  const hashA = 'a'.repeat(64)
  const hashB = 'b'.repeat(64)

  // Broadcast lock with lastValidBlockHeight = 1000
  const b1 = core.begin({ clientIp: '198.51.100.1', nullifiers: ['nfBh1'], payloadHash: hashA }, now)
  assert.equal(b1.allowed, true)
  core.recordPendingBroadcast(
    {
      signature: 'sigBh1',
      payerPubkey: 'payer1',
      opKind: 'transfer',
      selfPaying: false,
      sponsoredLamports: 10_000,
      burnedFeeLamports: 5_000,
      lastValidBlockHeight: 1000,
      nullifiers: ['nfBh1'],
      lockOwner: b1.lockOwner,
      payloadHash: hashA,
    },
    now + 100,
  )

  // Confirmed lock with lastValidBlockHeight = 1000
  const b2 = core.begin({ clientIp: '198.51.100.2', nullifiers: ['nfBh2'], payloadHash: hashB }, now)
  assert.equal(b2.allowed, true)
  core.commit(
    {
      ipHash: b2.ipHash,
      lockOwner: b2.lockOwner,
      opKind: 'transfer',
      nullifiers: ['nfBh2'],
      signature: 'sigBh2',
      relayerPubkey: 'payer1',
      lastValidBlockHeight: 1000,
      sponsoredLamports: 10_000,
      selfPaying: false,
    },
    now + 200,
  )

  // At block height 1008 (within +8 grace), nfBh1 is STILL locked
  const at1008 = core.begin(
    { clientIp: '198.51.100.3', nullifiers: ['nfBh1'], payloadHash: 'c'.repeat(64), currentBlockHeight: 1008 },
    now + 1_000,
  )
  assert.equal(at1008.allowed, false)
  assert.equal(at1008.status, 409)

  // At block height 1009 (> 1000 + 8), nfBh1 is STILL protected while sigBh1 remains unsettled in pending_broadcasts!
  const protectedAt1009 = core.begin(
    { clientIp: '198.51.100.3', nullifiers: ['nfBh1'], payloadHash: 'c'.repeat(64), currentBlockHeight: 1009 },
    now + 1_500,
  )
  assert.equal(protectedAt1009.allowed, false)
  assert.equal(protectedAt1009.status, 409)

  // Once sigBh1 is settled (removed from pending_broadcasts) or expired, block height 1009 evicts nfBh1 immediately!
  assert.equal(core.settlePendingBroadcast({ signature: 'sigBh1', outcome: 'expired' }, now + 1_800), true)
  const at1009 = core.begin(
    { clientIp: '198.51.100.3', nullifiers: ['nfBh1'], payloadHash: 'c'.repeat(64), currentBlockHeight: 1009 },
    now + 2_000,
  )
  assert.equal(at1009.allowed, true)

  // Confirmed nfBh2 STILL returns deterministic 200 idempotent replay within 60s grace even at height 1009!
  const replayConfirmed = core.begin(
    { clientIp: '198.51.100.2', nullifiers: ['nfBh2'], payloadHash: hashB, currentBlockHeight: 1009 },
    now + 2_000,
  )
  assert.equal(replayConfirmed.allowed, false)
  assert.equal(replayConfirmed.status, 200)
  assert.equal(replayConfirmed.idempotentReplay?.signature, 'sigBh2')
  assert.equal(replayConfirmed.idempotentReplay?.status, 'confirmed')
})

test('User Note #1: payloadHash ignores server-selected payer key; matching retries replay deterministically while mismatches fail closed 409', () => {
  const signerA = makeSigner(10)
  const signerB = makeSigner(11)
  const cfg = loadGatewayConfig({
    CLUSTER: 'devnet',
    FEE_MODEL: 'free',
    RPC_URL: 'https://rpc.example.com',
  })

  const payloadA = makeValidTransactPayload({ payerB58: signerA.pubkeyB58, nf0Byte: 71 })
  const payloadB = makeValidTransactPayload({ payerB58: signerB.pubkeyB58, nf0Byte: 71 })
  const payloadDifferent = makeValidTransactPayload({ payerB58: signerA.pubkeyB58, nf0Byte: 71, outputMask: 0x01 })

  const vA = validateGatewaySubmission(payloadA, signerA.pubkey, cfg, null, {
    relayerPoolPubkeys: [signerA.pubkey, signerB.pubkey],
  })
  const vB = validateGatewaySubmission(payloadB, signerB.pubkey, cfg, null, {
    relayerPoolPubkeys: [signerA.pubkey, signerB.pubkey],
  })
  const vDiff = validateGatewaySubmission(payloadDifferent, signerA.pubkey, cfg, null, {
    relayerPoolPubkeys: [signerA.pubkey, signerB.pubkey],
  })

  const hA = computeSubmitPayloadHash(vA, { maxValidBlockHeight: 9000 })
  const hB = computeSubmitPayloadHash(vB, { maxValidBlockHeight: 9000 })
  const hDiff = computeSubmitPayloadHash(vDiff, { maxValidBlockHeight: 9000 })
  const hDiffDeadline = computeSubmitPayloadHash(vA, { maxValidBlockHeight: 9001 })

  assert.equal(hA.length, 64)
  assert.equal(hA, hB, 'payloadHash must be invariant to server-selected payer key across multi-payer pools')
  assert.notEqual(hA, hDiff, 'payloadHash must change when client instruction payload changes')
  assert.notEqual(hA, hDiffDeadline, 'payloadHash must bind maxValidBlockHeight')

  // Guard replay semantics: pre-broadcast inflight returns 409, post-broadcast matching hash replays 202,
  // mismatched hash ALWAYS returns 409 and never leaks signature.
  const { core } = createSqliteGuard()
  const now = 1_760_000_000_000
  const b1 = core.begin({ clientIp: '198.51.100.10', nullifiers: ['nfIdem1', 'nfIdem2'], payloadHash: hA }, now)
  assert.equal(b1.allowed, true)

  // Pre-broadcast race (tx_status = 'inflight'): even identical payloadHash returns 409
  const preRace = core.begin(
    { clientIp: '198.51.100.10', nullifiers: ['nfIdem1', 'nfIdem2'], payloadHash: hB },
    now + 50,
  )
  assert.equal(preRace.allowed, false)
  assert.equal(preRace.status, 409)
  assert.equal(preRace.idempotentReplay, undefined)

  // Authorize spend MUST preserve payload_hash (no INSERT OR REPLACE clobber)
  const auth = core.authorizeSpend(
    {
      ipHash: b1.ipHash,
      opKind: 'transfer',
      nullifiers: ['nfIdem1', 'nfIdem2'],
      lockOwner: b1.lockOwner,
      sponsoredLamports: 10_000,
      selfPaying: false,
      limits: {
        maxDailySponsoredLamports: 10_000_000,
        ipMaxSponsoredPerHour: 10,
        ipMaxSponsoredPerDay: 20,
        ipCooldownSec: 0,
        selfPayPerIpPer10m: 40,
      },
    },
    now + 100,
  )
  assert.equal(auth.allowed, true)

  // Record pre-broadcast WAL -> tx_status = 'broadcast'
  core.recordPendingBroadcast(
    {
      signature: 'sigIdemMultiPayer',
      payerPubkey: signerA.pubkeyB58,
      ipHash: b1.ipHash,
      reservationId: auth.reservationId,
      opKind: 'transfer',
      selfPaying: false,
      sponsoredLamports: 10_000,
      burnedFeeLamports: 5_000,
      lastValidBlockHeight: 9000,
      nullifiers: ['nfIdem1', 'nfIdem2'],
      lockOwner: b1.lockOwner,
      payloadHash: hA,
    },
    now + 200,
  )

  // Matching retry (with hash computed from signerB!) replays 202 with signerA's broadcast signature!
  const replay = core.begin(
    { clientIp: '198.51.100.10', nullifiers: ['nfIdem1', 'nfIdem2'], payloadHash: hB },
    now + 300,
  )
  assert.equal(replay.allowed, false)
  assert.equal(replay.status, 202)
  assert.deepEqual(replay.idempotentReplay, {
    status: 'sent_unconfirmed',
    signature: 'sigIdemMultiPayer',
    relayerPubkey: signerA.pubkeyB58,
    feeMode: 'sponsored',
  })

  // Confirm commit preserves exact feeMode on confirmed idempotent replay (e.g. exempt vs self_paying vs sponsored)
  core.commit(
    {
      reservationId: auth.reservationId,
      lockOwner: b1.lockOwner,
      ipHash: b1.ipHash,
      opKind: 'transfer',
      nullifiers: ['nfIdem1', 'nfIdem2'],
      signature: 'sigIdemMultiPayer',
      relayerPubkey: signerA.pubkeyB58,
      lastValidBlockHeight: 9000,
      sponsoredLamports: 0,
      exemptLamports: 10_000,
      selfPaying: false,
      feeExempt: true,
    },
    now + 310,
  )
  const confirmedReplay = core.begin(
    { clientIp: '198.51.100.10', nullifiers: ['nfIdem1', 'nfIdem2'], payloadHash: hB },
    now + 320,
  )
  assert.equal(confirmedReplay.allowed, false)
  assert.equal(confirmedReplay.status, 200)
  assert.deepEqual(confirmedReplay.idempotentReplay, {
    status: 'confirmed',
    signature: 'sigIdemMultiPayer',
    relayerPubkey: signerA.pubkeyB58,
    feeMode: 'exempt',
  })

  // Tampered payloadHash with same nullifiers -> fail-closed 409, NO signature leaked!
  const tampered = core.begin(
    { clientIp: '198.51.100.10', nullifiers: ['nfIdem1', 'nfIdem2'], payloadHash: hDiff },
    now + 350,
  )
  assert.equal(tampered.allowed, false)
  assert.equal(tampered.status, 409)
  assert.equal(tampered.idempotentReplay, undefined)

  // Partial nullifier overlap -> fail-closed 409!
  const partial = core.begin(
    { clientIp: '198.51.100.10', nullifiers: ['nfIdem1', 'nfOther'], payloadHash: hA },
    now + 360,
  )
  assert.equal(partial.allowed, false)
  assert.equal(partial.status, 409)
  assert.equal(partial.idempotentReplay, undefined)
})

test('E2E submit: Pre-broadcast WAL, SEND_RPC_HEADERS_JSON isolation, 408 DEADLINE_EXCEEDED, and idempotent retry', async () => {
  const signer = makeSigner(33)
  const origFetch = globalThis.fetch

  try {
    // 1. Pre-broadcast WAL + SEND_RPC_HEADERS_JSON forwarded STRICTLY to sendTransaction + idempotent 200 retry
    {
      clearGatewayRuntimeCaches()
      const { db, rpc: guard } = createSqliteGuard()
      let walRowsObservedDuringSend = 0
      const observedHeaders = []
      const sendObservedHeaders = []
      const { fetchMock, getSendCount } = makeMockRpc({
        signerPubkeyB58: signer.pubkeyB58,
        lastValidBlockHeight: 5000,
        confirmStatus: 'confirmed',
        observedHeaders,
        sendObservedHeaders,
        onSend: () => {
          walRowsObservedDuringSend = db
            .prepare('SELECT COUNT(*) AS cnt FROM pending_broadcasts')
            .get().cnt
        },
      })
      globalThis.fetch = fetchMock

      const env = {
        CLUSTER: 'devnet',
        FEE_MODEL: 'free',
        RPC_URL: 'https://read-rpc.example.com',
        SEND_RPC_URL: 'https://send-swqos.example.com',
        SEND_RPC_HEADERS_JSON: JSON.stringify({
          'X-Swqos-Auth': 'secret-swqos-token',
          'X-Priority-Lane': 'ultra',
        }),
        RELAYER_SECRETS_JSON: signer.secretB64,
      }
      const payload = {
        ...makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 91 }),
        maxValidBlockHeight: 5500,
      }
      const res1 = await handleGatewayRequest(
        new Request('https://gw.example.com/v1/relay/submit', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.50' },
          body: JSON.stringify(payload),
        }),
        env,
        makeMockExecCtx(),
        { guard },
      )
      assert.equal(res1.status, 200)
      const json1 = await res1.json()
      assert.equal(json1.ok, true)
      assert.equal(json1.status, 'confirmed')
      assert.equal(walRowsObservedDuringSend, 1, 'WAL row MUST exist in SQLite BEFORE sendTransaction runs')
      assert.equal(
        db.prepare('SELECT COUNT(*) AS cnt FROM pending_broadcasts').get().cnt,
        0,
        'WAL row must be deleted after synchronous confirmation',
      )
      assert.equal(sendObservedHeaders.length, 1)
      assert.equal(sendObservedHeaders[0]['x-swqos-auth'], 'secret-swqos-token')
      assert.equal(sendObservedHeaders[0]['x-priority-lane'], 'ultra')
      const readRpcCalls = observedHeaders.filter((h) => h.url === env.RPC_URL)
      assert.ok(readRpcCalls.length > 0)
      for (const h of readRpcCalls) {
        assert.equal(
          h.headers['x-swqos-auth'],
          undefined,
          `SEND_RPC_HEADERS_JSON must NEVER leak to read RPC ${h.url} method ${h.method}`,
        )
      }
      const sendGenesisCall = observedHeaders.find(
        (h) => h.url === env.SEND_RPC_URL && h.method === 'getGenesisHash',
      )
      assert.ok(sendGenesisCall, 'SEND_RPC_URL must also be verified via getGenesisHash')
      assert.equal(sendGenesisCall.headers['x-swqos-auth'], 'secret-swqos-token')

      // Immediate identical retry after confirmation -> deterministic 200 idempotentReplay without re-broadcast!
      const res2 = await handleGatewayRequest(
        new Request('https://gw.example.com/v1/relay/submit', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.50' },
          body: JSON.stringify(payload),
        }),
        env,
        makeMockExecCtx(),
        { guard },
      )
      assert.equal(res2.status, 200)
      const json2 = await res2.json()
      assert.equal(json2.ok, true)
      assert.equal(json2.status, 'confirmed')
      assert.equal(json2.idempotentReplay, true)
      assert.equal(json2.signature, json1.signature)
      assert.equal(getSendCount(), 1, 'Idempotent replay must NOT call sendTransaction again')
    }

    // 2. Definite preflight rejection (-32002) rolls back pre-broadcast WAL cleanly!
    {
      clearGatewayRuntimeCaches()
      const { db, rpc: guard } = createSqliteGuard()
      const { fetchMock } = makeMockRpc({
        signerPubkeyB58: signer.pubkeyB58,
        sendError: { code: -32002, message: 'Transaction simulation failed' },
      })
      globalThis.fetch = fetchMock
      const env = {
        CLUSTER: 'devnet',
        FEE_MODEL: 'free',
        RPC_URL: 'https://read-rpc.example.com',
        RELAYER_SECRETS_JSON: signer.secretB64,
      }
      const res = await handleGatewayRequest(
        new Request('https://gw.example.com/v1/relay/submit', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.51' },
          body: JSON.stringify(makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 92 })),
        }),
        env,
        makeMockExecCtx(),
        { guard },
      )
      assert.equal(res.status, 422)
      assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM pending_broadcasts').get().cnt, 0)
      assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM inflight_nullifiers').get().cnt, 0)
    }

    // 3. maxValidBlockHeight deadline exceeded -> 408 DEADLINE_EXCEEDED BEFORE broadcast!
    {
      clearGatewayRuntimeCaches()
      const { db, rpc: guard } = createSqliteGuard()
      const { fetchMock, getSendCount } = makeMockRpc({
        signerPubkeyB58: signer.pubkeyB58,
        lastValidBlockHeight: 5000,
      })
      globalThis.fetch = fetchMock
      const env = {
        CLUSTER: 'devnet',
        FEE_MODEL: 'free',
        RPC_URL: 'https://read-rpc.example.com',
        RELAYER_SECRETS_JSON: signer.secretB64,
      }
      const res = await handleGatewayRequest(
        new Request('https://gw.example.com/v1/relay/submit', {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.52' },
          body: JSON.stringify({
            ...makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 93 }),
            maxValidBlockHeight: 4999,
          }),
        }),
        env,
        makeMockExecCtx(),
        { guard },
      )
      assert.equal(res.status, 408)
      const json = await res.json()
      assert.equal(json.code, 'DEADLINE_EXCEEDED')
      assert.equal(getSendCount(), 0, '408 DEADLINE_EXCEEDED must abort BEFORE broadcast')
      assert.equal(db.prepare('SELECT COUNT(*) AS cnt FROM inflight_nullifiers').get().cnt, 0)
    }
  } finally {
    globalThis.fetch = origFetch
  }
})

test('STATS_TOKEN vs ADMIN_TOKEN separation, ALLOWED_ESCROW_SHARDS enforcement & discovery, and fail-closed config validation', async () => {
  const signer = makeSigner(41)
  const { rpc: guard } = createSqliteGuard()
  const execCtx = makeMockExecCtx()

  // 1. STATS_TOKEN allows GET /v1/stats (200) and is strictly rejected on POST /v1/admin/refill (401/404)
  const envStatsOnly = {
    CLUSTER: 'devnet',
    FEE_MODEL: 'free',
    RPC_URL: 'https://read-rpc.example.com',
    RELAYER_SECRETS_JSON: signer.secretB64,
    STATS_TOKEN: 'read-only-stats-secret',
  }
  const stOk = await handleGatewayRequest(
    new Request('https://gw.example.com/v1/stats', {
      headers: { authorization: 'Bearer read-only-stats-secret' },
    }),
    envStatsOnly,
    execCtx,
    { guard },
  )
  assert.equal(stOk.status, 200)

  const refillNoAdmin = await handleGatewayRequest(
    new Request('https://gw.example.com/v1/admin/refill', {
      method: 'POST',
      headers: { authorization: 'Bearer read-only-stats-secret' },
    }),
    envStatsOnly,
    execCtx,
    { guard },
  )
  assert.equal(refillNoAdmin.status, 404, 'Refill must return 404 when ADMIN_TOKEN is unset')

  const envBoth = { ...envStatsOnly, ADMIN_TOKEN: 'privileged-admin-secret' }
  const refillWithStats = await handleGatewayRequest(
    new Request('https://gw.example.com/v1/admin/refill', {
      method: 'POST',
      headers: { authorization: 'Bearer read-only-stats-secret' },
    }),
    envBoth,
    execCtx,
    { guard },
  )
  assert.equal(refillWithStats.status, 401, 'STATS_TOKEN must NEVER authorize /v1/admin/refill')

  const statsWithAdmin = await handleGatewayRequest(
    new Request('https://gw.example.com/v1/stats', {
      headers: { authorization: 'Bearer privileged-admin-secret' },
    }),
    envBoth,
    execCtx,
    { guard },
  )
  assert.equal(statsWithAdmin.status, 200)

  // 2. ALLOWED_ESCROW_SHARDS advertised on /v1/info & enforced in firewall
  const origFetch = globalThis.fetch
  try {
    const { fetchMock } = makeMockRpc({ signerPubkeyB58: signer.pubkeyB58 })
    globalThis.fetch = fetchMock
    clearGatewayRuntimeCaches()

    const envShards = {
      CLUSTER: 'devnet',
      FEE_MODEL: 'free',
      RPC_URL: 'https://read-rpc.example.com',
      RELAYER_SECRETS_JSON: signer.secretB64,
      ALLOWED_ESCROW_SHARDS: '0,2,5',
    }
    const infoRes = await handleGatewayRequest(
      new Request('https://gw.example.com/v1/info'),
      envShards,
      execCtx,
      { guard },
    )
    assert.equal(infoRes.status, 200)
    const infoJson = await infoRes.json()
    assert.deepEqual(infoJson.escrowShards, [0, 2, 5])
    assert.ok(infoJson.capabilities.includes('idempotent-retry'))
    assert.ok(infoJson.capabilities.includes('deadline-block-height'))

    const cfgShards = loadGatewayConfig(envShards)
    const allowedExec = makeValidExecEscrowPayload({ payerB58: signer.pubkeyB58, shardId: 2 })
    assert.doesNotThrow(() => validateGatewaySubmission(allowedExec, signer.pubkey, cfgShards, null))

    const blockedExec = makeValidExecEscrowPayload({ payerB58: signer.pubkeyB58, shardId: 3 })
    assert.throws(
      () => validateGatewaySubmission(blockedExec, signer.pubkey, cfgShards, null),
      /escrow shard 3 is not permitted/i,
    )
  } finally {
    globalThis.fetch = origFetch
  }

  // 3. Fail-closed configErrors on malformed SEND_RPC_HEADERS_JSON or out-of-range ALLOWED_ESCROW_SHARDS
  assert.ok(
    loadGatewayConfig({ SEND_RPC_HEADERS_JSON: '{"Host":"evil.com"}' }).configErrors.length > 0,
  )
  assert.ok(
    loadGatewayConfig({ SEND_RPC_HEADERS_JSON: '{"X-Test":"bad\\r\\nInject: 1"}' }).configErrors.length > 0,
  )
  assert.ok(
    loadGatewayConfig({ SEND_RPC_HEADERS_JSON: 'not-json' }).configErrors.length > 0,
  )
  assert.ok(
    loadGatewayConfig({ ALLOWED_ESCROW_SHARDS: '0,16' }).configErrors.length > 0,
  )
  assert.ok(
    loadGatewayConfig({ ALLOWED_ESCROW_SHARDS: 'abc' }).configErrors.length > 0,
  )
})

test('Round 2 Guard regressions: H03 zero shared millisecond timestamp on disk, L20 hourly windowStartMs retryAfterSec, L21 stats counts pending-retained nullifiers', () => {
  const { db, core } = createSqliteGuard()
  const limits = {
    maxDailySponsoredLamports: 100_000_000,
    maxDailyRevertBurnLamports: 10_000_000,
    ipMaxSponsoredPerHour: 2,
    ipMaxSponsoredPerDay: 10,
    ipCooldownSec: 0,
    selfPayPerIpPer10m: 40,
  }

  // H03: Submit at non-minute-aligned millisecond timestamp t1 = 12:00:23.457 UTC
  const t1 = Date.UTC(2026, 11, 10, 12, 0, 23, 457)
  const b1 = core.begin({ clientIp: '198.51.100.77', nullifiers: ['nf-h03-1'], limits }, t1)
  assert.equal(b1.allowed, true)
  const a1 = core.authorizeSpend(
    {
      ipHash: b1.ipHash,
      opKind: 'transfer',
      nullifiers: ['nf-h03-1'],
      lockOwner: b1.lockOwner,
      selfPaying: false,
      sponsoredLamports: 10_000,
      maxRevertBurnLamports: 5_000,
      limits,
    },
    t1,
  )
  assert.equal(a1.allowed, true)
  core.recordPendingBroadcast(
    {
      signature: 'SigH03CorrelationCheck1111111111111111111111111111111111111',
      payerPubkey: '11111111111111111111111111111111',
      opKind: 'transfer',
      selfPaying: false,
      feeExempt: false,
      sponsoredLamports: 10_000,
      burnedFeeLamports: 5_000,
      lastValidBlockHeight: 5_000,
      reservationId: a1.reservationId,
      nullifiers: ['nf-h03-1'],
      lockOwner: b1.lockOwner,
      ipHash: b1.ipHash,
    },
    t1,
  )

  const pbRow = db.prepare('SELECT created_at_ms FROM pending_broadcasts').get()
  const resRow = db.prepare('SELECT created_at_ms, expires_at_ms FROM pending_reservations').get()
  assert.equal(resRow.created_at_ms % 60_000, 0, 'H03: pending_reservations.created_at_ms must be quantized to 1-min bucket')
  assert.equal(resRow.expires_at_ms % 60_000, 0, 'H03: pending_reservations.expires_at_ms must be quantized to 1-min bucket')
  assert.notEqual(resRow.created_at_ms, pbRow.created_at_ms, 'H03: must not share millisecond created_at_ms')
  assert.notEqual(resRow.expires_at_ms, pbRow.created_at_ms + 180_000, 'H03: must not share fixed millisecond offset')

  // L21: Even after 90,001 ms (nullifier expires_at_ms passed), stats() MUST still count the retained lock while pending_broadcasts is unsettled!
  const tAfter90s = t1 + 90_001
  const st = core.stats(100_000_000n, tAfter90s)
  assert.equal(st.pendingBroadcasts, 1)
  assert.equal(st.activeInflightNullifiers, 1, 'L21: stats() must count retained nullifiers attached to unsettled pending_broadcasts')

  // Settle at t1 + 91_234 ms -> settled_signatures.settled_at_ms is quantized to hourly bucket, rate_buckets to 1-min bucket
  const tSettle1 = t1 + 91_234
  core.commit(
    {
      signature: 'SigH03CorrelationCheck1111111111111111111111111111111111111',
      reservationId: a1.reservationId,
      nullifiers: ['nf-h03-1'],
      lockOwner: b1.lockOwner,
      ipHash: b1.ipHash,
      selfPaying: false,
      sponsoredLamports: 10_000,
    },
    tSettle1,
  )
  const settledRow = db.prepare('SELECT settled_at_ms FROM settled_signatures').get()
  const bucketRow = db.prepare("SELECT window_start_ms, last_at_ms FROM rate_buckets WHERE bucket_key LIKE 'ip:%:subsidy_1h'").get()
  assert.equal(settledRow.settled_at_ms % 3_600_000, 0, 'H03: settled_signatures.settled_at_ms must be hourly-bucketed')
  assert.equal(bucketRow.last_at_ms % 60_000, 0, 'H03: rate_buckets.last_at_ms must be minute-bucketed')
  assert.notEqual(settledRow.settled_at_ms, bucketRow.last_at_ms, 'H03: settled_signatures and rate_buckets must not share identical clock value')

  // L20: Bucket opened at 12:01 (after tSettle1), 2nd use at 12:55, queried at 12:56 -> retryAfterSec ~ 300s (from windowStartMs), NOT ~3540s (from lastAtMs)!
  const tUse2 = Date.UTC(2026, 11, 10, 12, 55, 10, 0)
  core.commit(
    {
      signature: 'SigL20SecondUse111111111111111111111111111111111111111111111',
      nullifiers: ['nf-l20-2'],
      ipHash: b1.ipHash,
      selfPaying: false,
      sponsoredLamports: 10_000,
    },
    tUse2,
  )
  const tQuery = Date.UTC(2026, 11, 10, 12, 56, 0, 0)
  const elig = core.checkSponsorEligibility(
    { ipHash: b1.ipHash, sponsoredLamports: 10_000, limits },
    tQuery,
  )
  assert.equal(elig.eligible, false)
  assert.ok(
    elig.retryAfterSec >= 240 && elig.retryAfterSec <= 360,
    `L20: expected retryAfterSec near 300s from windowStartMs, got ${elig.retryAfterSec}`,
  )
})
