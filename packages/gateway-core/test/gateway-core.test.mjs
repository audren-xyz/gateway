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
