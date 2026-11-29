import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import http from 'node:http'
import test from 'node:test'
import {
  AUDREN_PROGRAM_ID,
  LANE_MAGIC,
  PROTOCOL_VERSION,
  base58Encode,
  deriveLanePdaSync,
  deriveSubtreePdaSync,
} from '@audren-xyz/sdk'
import {
  SCREENING_SCHEMA,
  canonicalScreeningSigningBytes,
  clearScreeningCache,
} from '../../../cloudflare/src/hooks/screen.ts'
import { clearGatewayRuntimeCaches, handleGatewayRequest } from '../../../cloudflare/src/router.ts'
import { createSqliteGuard, makeMockExecCtx, makePubkey, makeSigner } from '../../../cloudflare/test/helpers.mjs'
import { runConformanceSuite } from '../src/cli.ts'

function parseV1TxHeader(wireBytes) {
  // SIMD-0385 v1 wireBytes = messageBytes || signatures:
  // [0]=0x81, [1..4]=header, [4..8]=configMask(u32 LE), [8..40]=blockhash, [40]=numIx, [41]=numAddresses,
  // [42..42+numAddresses*32]=accountKeys, followed by configValues
  assert.equal(wireBytes[0], 0x81, 'must be Solana Transaction v1 (0x81)')
  const dv = new DataView(wireBytes.buffer, wireBytes.byteOffset, wireBytes.byteLength)
  const mask = dv.getUint32(4, true)
  const numAddresses = wireBytes[41]
  let off = 42 + numAddresses * 32
  let priorityFeeLamports = 0n
  let computeUnitLimit = 0
  if (mask & 0x01) {
    priorityFeeLamports = dv.getBigUint64(off, true)
    off += 8
  }
  if (mask & 0x02) {
    computeUnitLimit = dv.getUint32(off, true)
    off += 4
  }
  return { priorityFeeLamports, computeUnitLimit }
}

function makeFreshLaneHeaderBytes(poolId = 0, laneId = 0) {
  const b = new Uint8Array(96)
  b.set(new TextEncoder().encode(LANE_MAGIC), 0)
  b[8] = PROTOCOL_VERSION
  b[9] = 255 // bump
  b[10] = laneId
  const dv = new DataView(b.buffer)
  dv.setUint32(12, poolId, true)
  // nextLeaf = 0n, nfCount = 0n (non-full fresh lane)
  return b
}

test('All 24 @audren-xyz/gateway-conformance checks pass 24/24 against real Cloudflare Gateway router + SQLite', async () => {
  clearGatewayRuntimeCaches()
  clearScreeningCache()
  const { rpc } = createSqliteGuard()
  const signer = makeSigner(55)
  const coldFeeOwner = makePubkey(66)
  const blockedAddr = makePubkey(222).b58
  const apiKey = 'conformance-api-key-123'
  const apiKeyHash = crypto.createHash('sha256').update(apiKey).digest('hex')
  const rpcUrl = 'https://conformance-mock-rpc.audren.test'

  // Signed screening snapshot containing blockedAddr (using Node built-in Ed25519)
  const { publicKey: screenPub, privateKey: screenPriv } = crypto.generateKeyPairSync('ed25519')
  const screenPubRaw = screenPub.export({ type: 'spki', format: 'der' }).subarray(-32)
  const screenPubHex = Buffer.from(screenPubRaw).toString('hex')
  const nowSec = Math.floor(Date.now() / 1000)
  const snapPayload = {
    schema: SCREENING_SCHEMA,
    version: 1,
    updatedAt: nowSec - 10,
    verifiedAt: nowSec - 5,
    sources: ['ofac-sdn'],
    addresses: [blockedAddr],
  }
  const snapSigHex = crypto
    .sign(null, Buffer.from(canonicalScreeningSigningBytes(snapPayload)), screenPriv)
    .toString('hex')
  const snapJson = JSON.stringify({
    ...snapPayload,
    signatureHex: snapSigHex,
  })

  const lane0Pda = deriveLanePdaSync(0, 0, AUDREN_PROGRAM_ID).address
  const nextSub1Pda = deriveSubtreePdaSync(0, 0, 999_999n, AUDREN_PROGRAM_ID).address
  const lane0Bytes = makeFreshLaneHeaderBytes(0, 0)
  let lastObserved = null

  const origFetch = globalThis.fetch
  globalThis.fetch = async (url, init) => {
    if (String(url) === rpcUrl) {
      const req = JSON.parse(String(init?.body ?? '{}'))
      const { method, params, id } = req
      const ok = (result) =>
        new Response(JSON.stringify({ jsonrpc: '2.0', id, result }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })
      if (method === 'getMinimumBalanceForRentExemption') {
        const len = params[0] ?? 0
        return ok(Math.max(890_880, (len + 128) * 6_960))
      }
      if (method === 'getEpochInfo') return ok({ epoch: 800 })
      if (method === 'getLatestBlockhash') {
        return ok({ value: { blockhash: base58Encode(new Uint8Array(32).fill(44)), lastValidBlockHeight: 50_000 } })
      }
      if (method === 'getMultipleAccounts') {
        const addrs = params[0]
        return ok({
          context: { slot: 777 },
          value: addrs.map((a) => {
            if (a === signer.pubkeyB58) {
              return { lamports: 5_000_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
            }
            if (a === lane0Pda) {
              return { lamports: 5_000_000, owner: AUDREN_PROGRAM_ID, data: [Buffer.from(lane0Bytes).toString('base64'), 'base64'] }
            }
            if (a === nextSub1Pda) {
              // Uninitialized next subtree page so premature rollover triggers 400 INVALID_PAGE_PDA
              return null
            }
            return {
              lamports: 10_000_000,
              owner: AUDREN_PROGRAM_ID,
              data: [Buffer.from(new Uint8Array(64).fill(1)).toString('base64'), 'base64'],
            }
          }),
        })
      }
      if (method === 'simulateTransaction') {
        // Add tiny 15ms delay so concurrent duplicate nf0 hits active in-flight lock deterministically
        await new Promise((r) => setTimeout(r, 15))
        const wireBytes = new Uint8Array(Buffer.from(params[0], 'base64'))
        lastObserved = parseV1TxHeader(wireBytes)
        const wireAscii = Buffer.from(wireBytes).toString('latin1')
        if (wireAscii.includes('CORRUPT_PROOF')) {
          return ok({ context: { slot: 777 }, value: { err: { InstructionError: [0, { Custom: 6003 }] }, logs: [], accounts: [] } })
        }
        const watch = params[1]?.accounts?.addresses ?? []
        return ok({
          context: { slot: 777 },
          value: {
            err: null,
            logs: [],
            unitsConsumed: 120_000,
            accounts: watch.map((a) => {
              if (a === signer.pubkeyB58) {
                return { lamports: 4_998_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
              }
              return {
                lamports: 10_000_000,
                owner: AUDREN_PROGRAM_ID,
                data: [Buffer.from(new Uint8Array(64).fill(1)).toString('base64'), 'base64'],
              }
            }),
          },
        })
      }
      if (method === 'sendTransaction') {
        return ok(base58Encode(new Uint8Array(64).fill(91)))
      }
      if (method === 'getSignatureStatuses') {
        return ok({ value: [{ confirmationStatus: 'confirmed', err: null, slot: 778 }] })
      }
      throw new Error(`Unhandled RPC ${method}`)
    }
    return origFetch(url, init)
  }

  const env = {
    CLUSTER: 'devnet',
    RPC_URL: rpcUrl,
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
    FEE_OWNER_PUBKEY: coldFeeOwner.b58,
    FEE_MODEL: 'free',
    AUTH_MODE: 'apikey',
    AUTH_REQUIRED: 'true',
    API_KEYS_JSON: JSON.stringify([{ keySha256Hex: apiKeyHash, callerId: 'conformance', feeExempt: true }]),
    SCREENING_ENABLED: 'true',
    SCREENING_LIST_URL: 'r2://ofac.json',
    SCREENING_SIGNING_PUBKEY_HEX: screenPubHex,
    SCREENING_BUCKET: {
      async get() {
        return { text: async () => snapJson }
      },
      async put() {},
    },
  }

  const server = http.createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    const bodyBuf = Buffer.concat(chunks)
    const url = `http://127.0.0.1:${server.address().port}${req.url}`
    const headers = new Headers()
    for (const [k, v] of Object.entries(req.headers)) {
      if (typeof v === 'string') headers.set(k, v)
    }
    if (!headers.has('cf-connecting-ip')) headers.set('cf-connecting-ip', '198.51.100.77')
    const webReq = new Request(url, {
      method: req.method,
      headers,
      body: req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS' ? undefined : bodyBuf,
    })
    const execCtx = makeMockExecCtx()
    const webRes = await handleGatewayRequest(webReq, env, execCtx, { guardOverride: rpc })
    await execCtx.flush()
    res.statusCode = webRes.status
    webRes.headers.forEach((v, k) => res.setHeader(k, v))
    const out = Buffer.from(await webRes.arrayBuffer())
    res.end(out)
  })

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const port = server.address().port

  try {
    const report = await runConformanceSuite({
      url: `http://127.0.0.1:${port}`,
      cluster: 'devnet',
      apiKey,
      testBlockedAddress: blockedAddr,
      expectSyntheticConfirm: true,
      inspectLastObservedTx: () => lastObserved,
    })
    const failures = report.results.filter((r) => !r.passed)
    assert.equal(
      report.passed,
      24,
      `Expected 24/24 conformance checks, failed: ${JSON.stringify(failures, null, 2)}`,
    )
  } finally {
    globalThis.fetch = origFetch
    await new Promise((resolve) => server.close(resolve))
  }
})
