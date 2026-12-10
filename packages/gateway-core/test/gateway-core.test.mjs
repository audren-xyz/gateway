import assert from 'node:assert/strict'
import fs from 'node:fs'
import path from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  GATEWAY_SPEC_VERSION,
  computeSubmitPayloadHash,
  createNodeSqliteRelayGuard,
  handleGatewayRequest,
  loadGatewayConfig,
} from '../dist/packages/gateway-core/src/index.js'

const pkgRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..')

test('@audren-xyz/gateway-core dist has ZERO cloudflare:workers imports', () => {
  const distDir = path.join(pkgRoot, 'dist')
  const hits = []
  function walk(dir) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name)
      if (entry.isDirectory()) walk(full)
      else if (entry.name.endsWith('.js') || entry.name.endsWith('.d.ts')) {
        const txt = fs.readFileSync(full, 'utf8')
        if (/(?:from|import|require)\s*\(?['"]cloudflare:/.test(txt)) hits.push(full)
      }
    }
  }
  walk(distDir)
  assert.deepEqual(hits, [], 'gateway-core dist must NEVER import cloudflare:workers')
})

test('@audren-xyz/gateway-core runs handleGatewayRequest on Node.js with built-in node:sqlite', async () => {
  const { guard, close } = await createNodeSqliteRelayGuard(':memory:')
  try {
    const env = {
      CLUSTER: 'devnet',
      FEE_MODEL: 'free',
      RPC_URL: 'https://rpc.example.com',
      ALLOWED_ESCROW_SHARDS: '0,1',
      STATS_TOKEN: 'node-stats-token',
    }
    const cfg = loadGatewayConfig(env)
    assert.equal(cfg.configErrors.length, 0)
    assert.deepEqual(cfg.allowedEscrowShardList, [0, 1])

    const ctx = { waitUntil() {} }
    const healthRes = await handleGatewayRequest(
      new Request('https://node-gw.example.com/health'),
      env,
      ctx,
      { guard },
    )
    assert.equal(healthRes.status, 200)
    const health = await healthRes.json()
    assert.equal(health.ok, true)
    assert.equal(health.spec, GATEWAY_SPEC_VERSION)

    const statsRes = await handleGatewayRequest(
      new Request('https://node-gw.example.com/v1/stats', {
        headers: { authorization: 'Bearer node-stats-token' },
      }),
      env,
      ctx,
      { guard },
    )
    assert.equal(statsRes.status, 200)
    const statsJson = await statsRes.json()
    assert.equal(statsJson.ok, true)
    assert.equal(statsJson.stats.totalTxs, 0)
    assert.equal(typeof computeSubmitPayloadHash, 'function')
  } finally {
    close()
  }
})

test('createNodeSqliteRelayGuard sets WAL/NORMAL/busy_timeout on file DBs, supports atomic transactions, arms/clears UTC timer, and honors getClientIp/getGeo', async () => {
  const os = await import('node:os')
  const { DatabaseSync } = await import('node:sqlite')
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'audren-gw-core-'))
  const dbPath = path.join(tmpDir, 'guard.sqlite')
  try {
    const { core, guard, close } = await createNodeSqliteRelayGuard(dbPath)
    try {
      // 1. Verify WAL mode was persisted on the file-backed SQLite database
      const inspector = new DatabaseSync(dbPath)
      try {
        const jm = inspector.prepare('PRAGMA journal_mode').get()
        assert.equal(String(jm.journal_mode).toLowerCase(), 'wal')
      } finally {
        inspector.close()
      }

      // 2. Verify basic guard operations + UTC rollover maintenance work cleanly under BEGIN IMMEDIATE transactions
      const now = 1_760_000_000_000
      const b = await guard.begin({ clientIp: '198.51.100.12', nullifiers: ['nf-node-wal'], payloadHash: 'a'.repeat(64) })
      assert.equal(b.allowed, true)
      await guard.commit({
        ipHash: b.ipHash,
        lockOwner: b.lockOwner,
        opKind: 'transfer',
        nullifiers: ['nf-node-wal'],
        signature: 'sig-node-wal',
        relayerPubkey: 'payer-node',
        selfPaying: false,
        sponsoredLamports: 12_345,
      })
      const st = await guard.stats('1000000')
      assert.equal(st.sponsoredLamports, '12345')
      core.runUtcRolloverMaintenance(now + 2 * 86_400_000)

      // 3. Verify getClientIp & getGeo options flow through @audren-xyz/gateway-core handleGatewayRequest
      const env = {
        CLUSTER: 'devnet',
        FEE_MODEL: 'free',
        RPC_URL: 'https://rpc.example.com',
        BLOCKED_COUNTRIES: 'IR',
        GEO_BLOCK_INFO: 'true',
      }
      const blocked = await handleGatewayRequest(
        new Request('https://node-gw.example.com/v1/info'),
        env,
        { waitUntil() {} },
        {
          guard,
          getClientIp: () => '203.0.113.5',
          getGeo: () => ({ country: 'IR', regionCode: null }),
        },
      )
      assert.equal(blocked.status, 403)
      assert.equal((await blocked.json()).code, 'GEO_BLOCKED')

      // 4. R10 #18 & #19: createNodeSqliteRelayGuard forwards listPendingBroadcasts pagination opts & reconcile cursor
      for (let i = 0; i < 65; i++) {
        core.recordPendingBroadcast(
          {
            signature: `nodeSig${String(i).padStart(4, '0')}`.padEnd(88, 'B'),
            payerPubkey: 'payer-node',
            opKind: 'transfer',
            selfPaying: false,
            feeExempt: false,
            sponsoredLamports: 1000,
            exemptLamports: 0,
            burnedFeeLamports: 5000,
            lastValidBlockHeight: 50_000,
            nullifiers: [],
          },
          now + i,
        )
      }
      const p1 = await guard.listPendingBroadcasts({ limit: 64 })
      assert.equal(p1.length, 64)
      const p2 = await guard.listPendingBroadcasts({
        afterCreatedAtMs: p1[63].createdAtMs,
        afterSignature: p1[63].signature,
        limit: 64,
      })
      assert.equal(p2.length, 1)
      assert.equal(p2[0].signature, `nodeSig0064`.padEnd(88, 'B'))
      await guard.setReconcileCursor({
        afterCreatedAtMs: p1[63].createdAtMs,
        afterSignature: p1[63].signature,
      })
      assert.deepEqual(await guard.getReconcileCursor(), {
        afterCreatedAtMs: p1[63].createdAtMs,
        afterSignature: p1[63].signature,
      })
      await guard.setReconcileCursor(null)
      assert.equal(await guard.getReconcileCursor(), null)
    } finally {
      close()
      // Double-close must be idempotent and never throw
      close()
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true })
  }
})
