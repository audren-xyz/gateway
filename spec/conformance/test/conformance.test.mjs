import assert from 'node:assert/strict'
import crypto from 'node:crypto'
import http from 'node:http'
import test from 'node:test'
import {
  AUDREN_PROGRAM_ID,
  PROTOCOL_VERSION,
  ROOTS_MAGIC,
  ROOT_HISTORY_LEN,
  RT_OFF_BUMP,
  RT_OFF_EPOCH_COUNT,
  RT_OFF_EPOCH_CURSOR,
  RT_OFF_EPOCH_INTERVAL,
  RT_OFF_EPOCH_RING,
  RT_OFF_LATEST_SHA256_ROOT,
  RT_OFF_LATEST_SLOT,
  RT_OFF_POOL_ID,
  RT_OFF_SLOT_COUNT,
  RT_OFF_SLOT_CURSOR,
  RT_OFF_SLOT_RING,
  RT_OFF_VERSION,
  RT_OFF_VK_ID,
  TAG_ARCHIVE_ROOT,
  TREE_MAGIC,
  TREE_STATE_LEN,
  WSOL_MINT,
  base58Encode,
  deriveBundlePdaSync,
  derivePoolPdaSync,
  deriveTreePdaSync,
  deriveVaultGuardPdaSync,
} from '@audren-xyz/sdk'
import { createHoldingsThresholdGateHook } from '../../../cloudflare/src/hooks/examples/holdings-threshold-gate.ts'
import {
  SCREENING_SCHEMA,
  canonicalScreeningSigningBytes,
  clearScreeningCache,
} from '../../../cloudflare/src/hooks/screen.ts'
import { clearGatewayRuntimeCaches, handleGatewayRequest } from '../../../cloudflare/src/router.ts'
import { createSqliteGuard, makeMockExecCtx, makePubkey, makeSigner } from '../../../cloudflare/test/helpers.mjs'
import { runConformanceSuite } from '../src/cli.ts'

function parseV1TxHeader(wireBytes) {
  // Transaction v1 wireBytes = messageBytes || signatures:
  // [0]=0x81, [1..4]=header, [4..8]=configMask(u32 LE), [8..40]=blockhash, [40]=numIx, [41]=numAddresses,
  // [42..42+numAddresses*32]=accountKeys, followed by configValues:
  //   priorityFeeLamports = bits 0..1 (0x03, u64 = 8 B)
  //   computeUnitLimit    = bit 2     (0x04, u32 = 4 B)
  //   loadedDataSizeLimit = bit 3     (0x08, u32 = 4 B)
  assert.equal(wireBytes[0], 0x81, 'must be Solana Transaction v1 (0x81)')
  const dv = new DataView(wireBytes.buffer, wireBytes.byteOffset, wireBytes.byteLength)
  const mask = dv.getUint32(4, true)
  const numAddresses = wireBytes[41]
  let off = 42 + numAddresses * 32
  let priorityFeeLamports = 0n
  let computeUnitLimit = 0
  const prioBits = mask & 0x03
  assert.ok(prioBits === 0x00 || prioBits === 0x03, `invalid Transaction v1 priorityFee mask bits: ${prioBits}`)
  if (prioBits === 0x03) {
    priorityFeeLamports = dv.getBigUint64(off, true)
    off += 8
  }
  if (mask & 0x04) {
    computeUnitLimit = dv.getUint32(off, true)
    off += 4
  }
  return { priorityFeeLamports, computeUnitLimit }
}

function makeFreshPoolStateBytes(poolId = 0) {
  const b = new Uint8Array(256)
  b.set(new TextEncoder().encode('AUDQPL01'), 0)
  b[8] = PROTOCOL_VERSION
  b[9] = 255
  b[10] = 0 // PAUSE_OPEN
  const dv = new DataView(b.buffer)
  dv.setUint32(12, poolId, true)
  dv.setBigUint64(16, 32n, true)
  b[24] = 0 // vk_id
  dv.setBigUint64(96, 1_000_000n, true)
  dv.setBigUint64(104, 120_000n, true)
  dv.setBigUint64(112, 6_000_000n, true)
  return b
}

function makeFreshTreeStateBytes(poolId = 0) {
  const b = new Uint8Array(TREE_STATE_LEN)
  b.set(new TextEncoder().encode(TREE_MAGIC), 0)
  b[8] = PROTOCOL_VERSION
  b[9] = 255 // bump
  b[10] = 254 // rent_bump
  const dv = new DataView(b.buffer)
  dv.setUint32(12, poolId, true)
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

  const pool0Pda = derivePoolPdaSync(0, AUDREN_PROGRAM_ID).address
  const wsolVgPda = deriveVaultGuardPdaSync(0, WSOL_MINT, AUDREN_PROGRAM_ID).address
  const pool0Bytes = makeFreshPoolStateBytes(0)
  const tree0Pda = deriveTreePdaSync(0, AUDREN_PROGRAM_ID).address
  const nextBundlePda = deriveBundlePdaSync(0, 999_999n, AUDREN_PROGRAM_ID).address
  const tree0Bytes = makeFreshTreeStateBytes(0)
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
      if (method === 'getGenesisHash') return ok('EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG')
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
            if (a === pool0Pda) {
              return { lamports: 2_000_000, owner: AUDREN_PROGRAM_ID, data: [Buffer.from(pool0Bytes).toString('base64'), 'base64'] }
            }
            if (a === wsolVgPda) return null
            if (a === tree0Pda) {
              return { lamports: 5_000_000, owner: AUDREN_PROGRAM_ID, data: [Buffer.from(tree0Bytes).toString('base64'), 'base64'] }
            }
            if (a === nextBundlePda) {
              // Uninitialized next bundle page so premature rollover triggers 400 INVALID_PAGE_PDA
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
          return ok({ context: { slot: 777 }, value: { err: { InstructionError: [0, { Custom: 6010 }] }, logs: [], accounts: [] } })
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

  const observedSubmitTags = new Set()
  const server = http.createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    const bodyBuf = Buffer.concat(chunks)
    if (req.method === 'POST' && req.url === '/v1/relay/submit') {
      try {
        const parsed = JSON.parse(bodyBuf.toString('utf8'))
        if (typeof parsed?.instructionDataB64 === 'string') {
          const ixBytes = Buffer.from(parsed.instructionDataB64, 'base64')
          if (ixBytes.length > 0) observedSubmitTags.add(ixBytes[0])
        }
      } catch {
        // non-JSON test payloads (e.g. Check 4 oversized payload)
      }
    }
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
    const check24 = report.results.find((r) => r.id === 24)
    assert.ok(check24?.detail.includes('screen=verified('), `Check 24 MUST prove screen=verified, got: ${check24?.detail}`)
    assert.equal(observedSubmitTags.has(TAG_ARCHIVE_ROOT), true, 'Check 5 MUST empirically test TAG_ARCHIVE_ROOT (0x19)')
    assert.equal(observedSubmitTags.has(255), true, 'Check 5 MUST empirically test unknown tag 255')
  } finally {
    globalThis.fetch = origFetch
    await new Promise((resolve) => server.close(resolve))
  }
})

test('All 24 conformance checks pass 24/24 against a mode=require_proof Mode 3 Holdings-Gated Gateway using --holdings-proof', async () => {
  clearGatewayRuntimeCaches()
  const { rpc } = createSqliteGuard()
  const signer = makeSigner(56)
  const rpcUrl = 'https://conformance-mode3-rpc.audren.test'
  const pool0Pda = derivePoolPdaSync(0, AUDREN_PROGRAM_ID).address
  const wsolVgPda = deriveVaultGuardPdaSync(0, WSOL_MINT, AUDREN_PROGRAM_ID).address
  const pool0Bytes = makeFreshPoolStateBytes(0)
  const tree0Pda = deriveTreePdaSync(0, AUDREN_PROGRAM_ID).address
  const nextBundlePda = deriveBundlePdaSync(0, 999_999n, AUDREN_PROGRAM_ID).address
  const tree0Bytes = makeFreshTreeStateBytes(0)

  // Canonical Mode 3 BLS12-381 Groth16 proof vector from spec/test-vectors.json
  const HEADER_B64URL =
    'eyJzY2hlbWEiOiJhdWRyZW4tYmFsYW5jZS1wcm9vZi92MiIsInByb2dyYW1JZCI6IkFVRFJCSzZrVmtRb0VHbTNFQjdzd2QzNFNVUHFySFplTkVrQjV2WldWU3YzIiwicG9vbElkIjowLCJ2a0lkIjowLCJtaW50IjoiU28xMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMiIsIm1pblRocmVzaG9sZCI6IjEwMDAwMDAwIiwidmVyaWZpZXJEb21haW4iOiJnYXRld2F5LmF1ZHJlbi54eXoiLCJjaGFsbGVuZ2VIZXgiOiI2NWVjZmJlMzM2MzE1ZjZhYjMxOGM2OWQ2NzEzM2RiYjFlZTAyOGMwZjlkMmZjODBkZjJlMjExOTA4NDI2MDFlIiwiZXhwaXJlc0F0VW5peCI6MTkwMDAwMDAwMCwicHJvb2ZzIjpbeyJzdWJUaHJlc2hvbGQiOiIxMDAwMDAwMCIsImFHbG9iYWxIZXgiOiI5NGU1YjIyNTQzYWQzY2M4NDM2M2U1ODlmYThkOTQ0OTM1MGNhNWU2ZTVlNzBlMTM0YTFhNTk4MTEwOTJjZWJlNWY2N2FlMjhhNzE0ODU0OTI1YmVhMmIwOTllNmNlNGIiLCJzaGEyNTZSb290SGV4IjoiY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjYyIsInJvb3RSaW5nS2luZCI6MCwicm9vdFJpbmdJZHgiOjAsIm51bGxpZmllcnNIZXgiOlsiMzY4YTBjNDAzODNhYWRlMzg0MGFhOWE5NmJkZGY4ZTVkMjRmYjM5MDgwNjQ4M2UzNGU5YjFiMTViN2RlYWJkYSIsIjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAiXSwib3V0Q29tbWl0bWVudHNIZXgiOlsiMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMCIsIjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAiLCIwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwIl0sImJJbm5lckhleCI6IjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAiLCJwcm9vZkhleCI6ImE3YTlhY2MwNzYwOTI3YjFlYmQyY2E5MGIyY2JmOTk5ZjA1NTlmNDk5MDgyOTc4YmEyMWU3MjZhZDMwOTI3NDA3ODRjOWRjYmY2YTFlZThiN2VmM2RmYTgwZmFhNzJkZDgwMTNjYjMzMWI4ZjQ5MmEwNTI0OTcyZWFlYTRmNmQxYzE0YmQ5NzAzZDI3YTU3ZmRmYWE1NjZiMjg5YWRhMDkzMTJlNTRmNDVlYTU2ODRmZmQ3NzhjM2NkMGE1NzFmZDE0NGI4MGEzODU0OTNhNmUzNWYwZjlmZjNiY2RjYWNmZjMwYjNjYjkzOGQ2YzIzOTQ4YzFhMDcyNzNhMmY3MWQyNmQwODYxN2IyZjQwN2Y1MmU3MTYxYjVlYjEwMzI5NTk5ZTE3MjM4MjVkNzhlODQ1YjhkMmViYmUyMDViNzVjMWRjZGVhODU1ZGU0MzU1MGRiZTU4MWE3MjBkZjVjZjU4NzY3NDc4MmZmZDIyNjY2MDAzMTU2ODNhNThjMTEzYSJ9XX0'
  const A_GLOBAL_HEX = '94e5b22543ad3cc84363e589fa8d9449350ca5e6e5e70e134a1a59811092cebe5f67ae28a714854925bea2b099e6ce4b'
  const SHA256_ROOT_HEX = 'cc'.repeat(32)
  const rhBuf = new Uint8Array(ROOT_HISTORY_LEN)
  const rhDv = new DataView(rhBuf.buffer)
  rhBuf.set(new TextEncoder().encode(ROOTS_MAGIC), 0)
  rhBuf[RT_OFF_VERSION] = PROTOCOL_VERSION
  rhBuf[RT_OFF_BUMP] = 254
  rhBuf[RT_OFF_VK_ID] = 0
  rhDv.setUint32(RT_OFF_POOL_ID, 0, true)
  rhDv.setUint16(RT_OFF_SLOT_CURSOR, 0, true)
  rhDv.setUint16(RT_OFF_EPOCH_CURSOR, 0, true)
  rhDv.setUint16(RT_OFF_SLOT_COUNT, 1, true)
  rhDv.setUint16(RT_OFF_EPOCH_COUNT, 1, true)
  rhDv.setBigUint64(RT_OFF_LATEST_SLOT, 1_000n, true)
  rhDv.setBigUint64(RT_OFF_EPOCH_INTERVAL, 32n, true)
  for (let i = 0; i < 32; i++) {
    rhBuf[RT_OFF_LATEST_SHA256_ROOT + i] = parseInt(SHA256_ROOT_HEX.slice(i * 2, i * 2 + 2), 16)
  }
  rhBuf[RT_OFF_EPOCH_RING] = 0xc0
  for (let i = 0; i < 48; i++) {
    rhBuf[RT_OFF_SLOT_RING + i] = parseInt(A_GLOBAL_HEX.slice(i * 2, i * 2 + 2), 16)
  }
  rhDv.setBigUint64(RT_OFF_SLOT_RING + 48, 1_000n, true)

  const holdingsHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 10_000_000n,
    verifierDomain: 'gateway.audren.xyz',
    mode: 'require_proof',
    grantFeeExempt: true,
    rateLimitPerMin: 200,
    expectedChallenge: () => '65ecfbe336315f6ab318c69d67133dbb1ee028c0f9d2fc80df2e21190842601e',
    nowUnix: () => 1_750_000_000,
    fetchMultipleAccounts: async () => [rhBuf, null, null],
  })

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
      if (method === 'getGenesisHash') return ok('EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG')
      if (method === 'getEpochInfo') return ok({ epoch: 800 })
      if (method === 'getLatestBlockhash') {
        return ok({ value: { blockhash: base58Encode(new Uint8Array(32).fill(45)), lastValidBlockHeight: 50_000 } })
      }
      if (method === 'getMultipleAccounts') {
        const addrs = params[0]
        return ok({
          context: { slot: 779 },
          value: addrs.map((a) => {
            if (a === signer.pubkeyB58) {
              return { lamports: 5_000_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
            }
            if (a === pool0Pda) {
              return { lamports: 2_000_000, owner: AUDREN_PROGRAM_ID, data: [Buffer.from(pool0Bytes).toString('base64'), 'base64'] }
            }
            if (a === wsolVgPda) return null
            if (a === tree0Pda) {
              return { lamports: 5_000_000, owner: AUDREN_PROGRAM_ID, data: [Buffer.from(tree0Bytes).toString('base64'), 'base64'] }
            }
            if (a === nextBundlePda) return null
            return { lamports: 10_000_000, owner: AUDREN_PROGRAM_ID, data: [Buffer.from(new Uint8Array(64).fill(1)).toString('base64'), 'base64'] }
          }),
        })
      }
      if (method === 'simulateTransaction') {
        await new Promise((r) => setTimeout(r, 15))
        const wireBytes = new Uint8Array(Buffer.from(params[0], 'base64'))
        lastObserved = parseV1TxHeader(wireBytes)
        if (Buffer.from(wireBytes).toString('latin1').includes('CORRUPT_PROOF')) {
          return ok({ context: { slot: 779 }, value: { err: { InstructionError: [0, { Custom: 6010 }] }, logs: [], accounts: [] } })
        }
        const watch = params[1]?.accounts?.addresses ?? []
        return ok({
          context: { slot: 779 },
          value: {
            err: null,
            logs: [],
            unitsConsumed: 120_000,
            accounts: watch.map((a) =>
              a === signer.pubkeyB58
                ? { lamports: 4_998_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
                : { lamports: 10_000_000, owner: AUDREN_PROGRAM_ID, data: [Buffer.from(new Uint8Array(64).fill(1)).toString('base64'), 'base64'] },
            ),
          },
        })
      }
      if (method === 'sendTransaction') return ok(base58Encode(new Uint8Array(64).fill(92)))
      if (method === 'getSignatureStatuses') return ok({ value: [{ confirmationStatus: 'confirmed', err: null, slot: 780 }] })
      throw new Error(`Unhandled RPC ${method}`)
    }
    return origFetch(url, init)
  }

  const env = {
    CLUSTER: 'devnet',
    RPC_URL: rpcUrl,
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
    FEE_MODEL: 'free',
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
    if (!headers.has('cf-connecting-ip')) headers.set('cf-connecting-ip', '198.51.100.78')
    const webReq = new Request(url, {
      method: req.method,
      headers,
      body: req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS' ? undefined : bodyBuf,
    })
    const execCtx = makeMockExecCtx()
    const webRes = await handleGatewayRequest(webReq, env, execCtx, {
      guardOverride: rpc,
      extraHooks: [holdingsHook],
    })
    await execCtx.flush()
    res.statusCode = webRes.status
    webRes.headers.forEach((v, k) => res.setHeader(k, v))
    res.end(Buffer.from(await webRes.arrayBuffer()))
  })

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const port = server.address().port
  try {
    const report = await runConformanceSuite({
      url: `http://127.0.0.1:${port}`,
      cluster: 'devnet',
      holdingsProof: HEADER_B64URL,
      expectSyntheticConfirm: true,
      inspectLastObservedTx: () => lastObserved,
    })
    const failures = report.results.filter((r) => !r.passed)
    assert.equal(
      report.passed,
      24,
      `Expected 24/24 conformance checks on require_proof Mode 3 gateway, failed: ${JSON.stringify(failures, null, 2)}`,
    )
  } finally {
    globalThis.fetch = origFetch
    await new Promise((resolve) => server.close(resolve))
  }
})

test('Conformance suite passes 24/24 on deny-all gateway advertising allowedTargetPrograms=[] (Check #15 and #24 accept 403 POLICY_DENIED)', async () => {
  clearGatewayRuntimeCaches()
  clearScreeningCache()
  const { rpc } = createSqliteGuard()
  const signer = makeSigner(57)
  const rpcUrl = 'https://conformance-deny-all-rpc.audren.test'
  const pool0Pda = derivePoolPdaSync(0, AUDREN_PROGRAM_ID).address
  const wsolVgPda = deriveVaultGuardPdaSync(0, WSOL_MINT, AUDREN_PROGRAM_ID).address
  const tree0Pda = deriveTreePdaSync(0, AUDREN_PROGRAM_ID).address
  const nextBundlePda = deriveBundlePdaSync(0, 999_999n, AUDREN_PROGRAM_ID).address
  const pool0Bytes = makeFreshPoolStateBytes(0)
  const tree0Bytes = makeFreshTreeStateBytes(0)
  let lastObserved = null

  const origFetch = globalThis.fetch
  globalThis.fetch = async (url, init) => {
    if (String(url) === rpcUrl) {
      const { method, params, id } = JSON.parse(String(init?.body ?? '{}'))
      const ok = (result) =>
        new Response(JSON.stringify({ jsonrpc: '2.0', id, result }), {
          status: 200,
          headers: { 'content-type': 'application/json' },
        })
      if (method === 'getMinimumBalanceForRentExemption') {
        const len = params[0] ?? 0
        return ok(Math.max(890_880, (len + 128) * 6_960))
      }
      if (method === 'getGenesisHash') return ok('EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG')
      if (method === 'getEpochInfo') return ok({ epoch: 800 })
      if (method === 'getLatestBlockhash') {
        return ok({ value: { blockhash: base58Encode(new Uint8Array(32).fill(46)), lastValidBlockHeight: 50_000 } })
      }
      if (method === 'getMultipleAccounts') {
        const addrs = params[0]
        return ok({
          context: { slot: 779 },
          value: addrs.map((a) => {
            if (a === signer.pubkeyB58) {
              return { lamports: 5_000_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
            }
            if (a === pool0Pda) {
              return { lamports: 2_000_000, owner: AUDREN_PROGRAM_ID, data: [Buffer.from(pool0Bytes).toString('base64'), 'base64'] }
            }
            if (a === wsolVgPda || a === nextBundlePda) return null
            if (a === tree0Pda) {
              return { lamports: 5_000_000, owner: AUDREN_PROGRAM_ID, data: [Buffer.from(tree0Bytes).toString('base64'), 'base64'] }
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
        await new Promise((r) => setTimeout(r, 15))
        const wireBytes = new Uint8Array(Buffer.from(params[0], 'base64'))
        lastObserved = parseV1TxHeader(wireBytes)
        const wireAscii = Buffer.from(wireBytes).toString('latin1')
        if (wireAscii.includes('CORRUPT_PROOF')) {
          return ok({ context: { slot: 779 }, value: { err: { InstructionError: [0, { Custom: 6010 }] }, logs: [], accounts: [] } })
        }
        const watch = params[1]?.accounts?.addresses ?? []
        return ok({
          context: { slot: 779 },
          value: {
            err: null,
            logs: [],
            unitsConsumed: 120_000,
            accounts: watch.map((a) =>
              a === signer.pubkeyB58
                ? { lamports: 4_998_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
                : { lamports: 10_000_000, owner: AUDREN_PROGRAM_ID, data: [Buffer.from(new Uint8Array(64).fill(1)).toString('base64'), 'base64'] },
            ),
          },
        })
      }
      if (method === 'sendTransaction') return ok(base58Encode(new Uint8Array(64).fill(93)))
      if (method === 'getSignatureStatuses') return ok({ value: [{ confirmationStatus: 'confirmed', err: null, slot: 781 }] })
      throw new Error(`Unhandled RPC ${method}`)
    }
    return origFetch(url, init)
  }

  const env = {
    CLUSTER: 'devnet',
    RPC_URL: rpcUrl,
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
    FEE_MODEL: 'free',
    SPONSORED_COOLDOWN_SEC: '0',
    // Comma-only CSV produces a valid empty deny-all Set (`policy.allowedTargetPrograms: []`) with zero configErrors
    ALLOWED_TARGET_PROGRAMS: ',',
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
    if (!headers.has('cf-connecting-ip')) headers.set('cf-connecting-ip', '198.51.100.79')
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
    res.end(Buffer.from(await webRes.arrayBuffer()))
  })

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const port = server.address().port
  try {
    const report = await runConformanceSuite({
      url: `http://127.0.0.1:${port}`,
      cluster: 'devnet',
      expectSyntheticConfirm: true,
      inspectLastObservedTx: () => lastObserved,
    })
    const failures = report.results.filter((r) => !r.passed)
    assert.equal(
      report.passed,
      24,
      `Expected 24/24 conformance checks on deny-all gateway, failed: ${JSON.stringify(failures, null, 2)}`,
    )
    const check15 = report.results.find((r) => r.id === 15)
    assert.match(check15?.detail ?? '', /in=(?:400|403) out=(?:400|403)/)
    const check24 = report.results.find((r) => r.id === 24)
    assert.match(check24?.detail ?? '', /quote=200\(amt:200\)\/200\/403/)
  } finally {
    globalThis.fetch = origFetch
    await new Promise((resolve) => server.close(resolve))
  }
})

test('Check #24 passes on non-SOL withdraw-only per-op FEE_SCHEDULE_JSON gateway (Round 6 L1 + M5)', async () => {
  clearGatewayRuntimeCaches()
  clearScreeningCache()
  const { rpc } = createSqliteGuard()
  const signer = makeSigner(59)
  const coldFeeOwner = makePubkey(69)
  const customMint = makePubkey(241).b58
  const rpcUrl = 'https://conformance-perop-rpc.audren.test'

  const pool0Pda = derivePoolPdaSync(0, AUDREN_PROGRAM_ID).address
  const wsolVgPda = deriveVaultGuardPdaSync(0, WSOL_MINT, AUDREN_PROGRAM_ID).address
  const pool0Bytes = makeFreshPoolStateBytes(0)
  const tree0Pda = deriveTreePdaSync(0, AUDREN_PROGRAM_ID).address
  const nextBundlePda = deriveBundlePdaSync(0, 999_999n, AUDREN_PROGRAM_ID).address
  const tree0Bytes = makeFreshTreeStateBytes(0)
  const mintBytes = new Uint8Array(82)
  mintBytes[44] = 6
  mintBytes[45] = 1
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
      if (method === 'getGenesisHash') return ok('EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG')
      if (method === 'getEpochInfo') return ok({ epoch: 800 })
      if (method === 'getLatestBlockhash') {
        return ok({ value: { blockhash: base58Encode(new Uint8Array(32).fill(49)), lastValidBlockHeight: 50_000 } })
      }
      if (method === 'getMultipleAccounts') {
        const addrs = params[0]
        return ok({
          context: { slot: 782 },
          value: addrs.map((a) => {
            if (a === signer.pubkeyB58) {
              return { lamports: 5_000_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
            }
            if (a === pool0Pda) {
              return { lamports: 2_000_000, owner: AUDREN_PROGRAM_ID, data: [Buffer.from(pool0Bytes).toString('base64'), 'base64'] }
            }
            if (a === customMint) {
              return {
                lamports: 1_500_000,
                owner: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
                data: [Buffer.from(mintBytes).toString('base64'), 'base64'],
              }
            }
            if (a === wsolVgPda || a === nextBundlePda) return null
            if (a === tree0Pda) {
              return { lamports: 5_000_000, owner: AUDREN_PROGRAM_ID, data: [Buffer.from(tree0Bytes).toString('base64'), 'base64'] }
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
        await new Promise((r) => setTimeout(r, 15))
        const wireBytes = new Uint8Array(Buffer.from(params[0], 'base64'))
        lastObserved = parseV1TxHeader(wireBytes)
        const wireAscii = Buffer.from(wireBytes).toString('latin1')
        if (wireAscii.includes('CORRUPT_PROOF')) {
          return ok({ context: { slot: 782 }, value: { err: { InstructionError: [0, { Custom: 6010 }] }, logs: [], accounts: [] } })
        }
        const watch = params[1]?.accounts?.addresses ?? []
        return ok({
          context: { slot: 782 },
          value: {
            err: null,
            logs: [],
            unitsConsumed: 120_000,
            accounts: watch.map((a) =>
              a === signer.pubkeyB58
                ? { lamports: 4_998_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
                : { lamports: 10_000_000, owner: AUDREN_PROGRAM_ID, data: [Buffer.from(new Uint8Array(64).fill(1)).toString('base64'), 'base64'] },
            ),
          },
        })
      }
      if (method === 'sendTransaction') return ok(base58Encode(new Uint8Array(64).fill(94)))
      if (method === 'getSignatureStatuses') return ok({ value: [{ confirmationStatus: 'confirmed', err: null, slot: 783 }] })
      throw new Error(`Unhandled RPC ${method}`)
    }
    return origFetch(url, init)
  }

  const env = {
    CLUSTER: 'devnet',
    RPC_URL: rpcUrl,
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
    FEE_OWNER_PUBKEY: coldFeeOwner.b58,
    FEE_MODEL: 'onchain',
    SELF_PAY_FEE_MINTS: customMint,
    FEE_SCHEDULE_JSON: JSON.stringify({
      [customMint]: {
        minFeeBaseUnits: '0',
        bps: 0,
        ops: {
          withdraw: { minFeeBaseUnits: '25000', bps: 25 },
        },
      },
    }),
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
    if (!headers.has('cf-connecting-ip')) headers.set('cf-connecting-ip', '198.51.100.81')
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
    res.end(Buffer.from(await webRes.arrayBuffer()))
  })

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve))
  const port = server.address().port
  try {
    const report = await runConformanceSuite({
      url: `http://127.0.0.1:${port}`,
      cluster: 'devnet',
      expectSyntheticConfirm: false,
      inspectLastObservedTx: () => lastObserved,
    })
    const failures = report.results.filter((r) => !r.passed)
    assert.equal(
      report.passed,
      24,
      `Expected 24/24 conformance checks on withdraw-only custom-mint gateway, failed: ${JSON.stringify(failures, null, 2)}`,
    )
    const check24 = report.results.find((r) => r.id === 24)
    assert.match(check24?.detail ?? '', /quote=402\(amt:402\)\/200\/402/)
  } finally {
    globalThis.fetch = origFetch
    await new Promise((resolve) => server.close(resolve))
  }
})

test('R9 #15: conformance checks 13-15 reject empty 200 {} and non-JSON 422 submit responses', async () => {
  let submitCount = 0
  const badServer = http.createServer(async (req, res) => {
    const chunks = []
    for await (const c of req) chunks.push(c)
    if (req.url === '/health') {
      res.writeHead(200, {
        'content-type': 'application/json',
        'x-content-type-options': 'nosniff',
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
      })
      res.end(JSON.stringify({ ok: true, configured: true, spec: 'audren-gateway/v1', cluster: 'devnet', programId: AUDREN_PROGRAM_ID, rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY' }))
      return
    }
    if (req.url?.startsWith('/v1/info')) {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(
        JSON.stringify({
          spec: 'audren-gateway/v1',
          configured: true,
          protocolVersion: 2,
          cluster: 'devnet',
          programId: AUDREN_PROGRAM_ID,
          allowedPoolIds: [0],
          escrowShards: [0],
          rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
          relayerPubkey: '11111111111111111111111111111111',
          feeOwner: '11111111111111111111111111111111',
          feeModel: 'free',
          acceptedFeeMints: [],
          balanceSol: null,
          lowBalance: false,
          auth: { mode: 'none', required: false, infoRequiresAuth: false },
          limits: { maxBodyBytes: 65536, maxTxOutflowLamports: '10000000', maxPriorityFeeLamports: '100000', sponsoredPerIpPerHour: 10, sponsoredPerIpPerDay: 50, sponsoredCooldownSec: 5, selfPayPerIpPer10m: 30 },
          policy: { geoRestricted: false, screeningEnabled: false, allowPublicOnboardingSubsidy: true, allowMicroSubsidy: true, allowedTargetPrograms: null },
          capabilities: ['auto-open-page', 'v1-tx'],
        }),
      )
      return
    }
    if (req.method === 'POST' && req.url === '/v1/relay/submit') {
      submitCount++
      // Alternate empty 200 {} and plain-text non-JSON 422
      if (submitCount % 2 === 1) {
        res.writeHead(200, { 'content-type': 'application/json' })
        res.end('{}')
      } else {
        res.writeHead(422, { 'content-type': 'text/plain' })
        res.end('simulation failed')
      }
      return
    }
    res.writeHead(404, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ code: 'NOT_FOUND', error: 'not found' }))
  })
  await new Promise((resolve) => badServer.listen(0, '127.0.0.1', resolve))
  const port = badServer.address().port
  try {
    const report = await runConformanceSuite({
      url: `http://127.0.0.1:${port}`,
      cluster: 'devnet',
      expectSyntheticConfirm: false,
    })
    for (const checkId of [13, 14, 15]) {
      const c = report.results.find((r) => r.id === checkId)
      assert.ok(c, `missing check ${checkId}`)
      assert.equal(c.passed, false, `R9 #15: Check #${checkId} MUST reject 200 {} and non-JSON 422`)
    }
  } finally {
    await new Promise((resolve) => badServer.close(resolve))
  }

  // R10 #23: Checks 13-15 MUST reject a 32-byte pubkey returned in place of a 64-byte signature
  const pubkeySigServer = http.createServer(async (req, res) => {
    for await (const _c of req) {
      // drain
    }
    if (req.url === '/health') {
      res.writeHead(200, {
        'content-type': 'application/json',
        'x-content-type-options': 'nosniff',
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
      })
      res.end(JSON.stringify({ ok: true, configured: true, spec: 'audren-gateway/v1', cluster: 'devnet', programId: AUDREN_PROGRAM_ID, rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY' }))
      return
    }
    if (req.url?.startsWith('/v1/info')) {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(
        JSON.stringify({
          spec: 'audren-gateway/v1',
          configured: true,
          protocolVersion: 2,
          cluster: 'devnet',
          programId: AUDREN_PROGRAM_ID,
          allowedPoolIds: [0],
          escrowShards: [0],
          rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
          relayerPubkey: '11111111111111111111111111111111',
          feeOwner: '11111111111111111111111111111111',
          feeModel: 'free',
          acceptedFeeMints: [],
          balanceSol: null,
          lowBalance: false,
          auth: { mode: 'none', required: false, infoRequiresAuth: false },
          limits: { maxBodyBytes: 65536, maxTxOutflowLamports: '10000000', maxPriorityFeeLamports: '100000', sponsoredPerIpPerHour: 10, sponsoredPerIpPerDay: 50, sponsoredCooldownSec: 5, selfPayPerIpPer10m: 30 },
          policy: { geoRestricted: false, screeningEnabled: false, allowPublicOnboardingSubsidy: true, allowMicroSubsidy: true, allowedTargetPrograms: null },
          capabilities: ['auto-open-page', 'v1-tx'],
        }),
      )
      return
    }
    if (req.method === 'POST' && req.url === '/v1/relay/submit') {
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(
        JSON.stringify({
          ok: true,
          status: 'confirmed',
          cluster: 'devnet',
          // 32-byte pubkey instead of 64-byte Ed25519 signature!
          signature: '11111111111111111111111111111111',
          relayerPubkey: '11111111111111111111111111111111',
          openedPagesCount: 0,
          feeMode: 'sponsored',
        }),
      )
      return
    }
    res.writeHead(404, { 'content-type': 'application/json' })
    res.end(JSON.stringify({ code: 'NOT_FOUND', error: 'not found' }))
  })
  await new Promise((resolve) => pubkeySigServer.listen(0, '127.0.0.1', resolve))
  const port2 = pubkeySigServer.address().port
  try {
    const report2 = await runConformanceSuite({
      url: `http://127.0.0.1:${port2}`,
      cluster: 'devnet',
      expectSyntheticConfirm: false,
    })
    for (const checkId of [13, 14, 15]) {
      const c = report2.results.find((r) => r.id === checkId)
      assert.ok(c, `missing check ${checkId}`)
      assert.equal(c.passed, false, `R10 #23: Check #${checkId} MUST reject 32-byte pubkey as signature`)
    }
  } finally {
    await new Promise((resolve) => pubkeySigServer.close(resolve))
  }

  // R10-fix (Codex #13): Check #24 screening control receipt MUST include relayerPubkey, openedPagesCount, and feeMode
  const missingFieldsServer = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1')
    const writeJson = (status, body) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    if (req.method === 'GET' && u.pathname === '/v1/info') {
      return writeJson(200, {
        spec: 'audren-gateway/v1',
        configured: true,
        protocolVersion: 2,
        cluster: 'devnet',
        programId: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3',
        allowedPoolIds: [0],
        escrowShards: [0, 1],
        rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
        rootHistory: { poolId: 0, pda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY', rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY', vkId: 0 },
        relayerPubkey: '11111111111111111111111111111111',
        relayerPubkeys: ['11111111111111111111111111111111'],
        feeOwner: '11111111111111111111111111111111',
        feeModel: 'free',
        acceptedFeeMints: [],
        lowBalance: false,
        balanceSol: null,
        auth: { mode: 'none', required: false, infoRequiresAuth: false },
        limits: {
          maxBodyBytes: 65536,
          maxTxOutflowLamports: '100000000',
          maxPriorityFeeLamports: '1000000',
          sponsoredPerIpPerHour: 10,
          sponsoredPerIpPerDay: 50,
          sponsoredCooldownSec: 5,
          selfPayPerIpPer10m: 30,
        },
        policy: {
          geoRestricted: false,
          screeningEnabled: true,
          allowPublicOnboardingSubsidy: false,
          allowMicroSubsidy: false,
          allowedTargetPrograms: [],
        },
        capabilities: ['fee-quote', 'v1-tx'],
      })
    }
    if (req.method === 'POST' && u.pathname === '/v1/relay/submit') {
      const chunks = []
      req.on('data', (c) => chunks.push(c))
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'))
        const accounts = Array.isArray(body.accounts) ? body.accounts : []
        const isBlocked = accounts.some((a) => a.pubkey === '22222222222222222222222222222222')
        if (isBlocked) {
          return writeJson(403, { ok: false, code: 'POLICY_DENIED', error: 'Blocked' })
        }
        // Intentionally omit relayerPubkey, openedPagesCount, and feeMode
        return writeJson(200, {
          ok: true,
          cluster: 'devnet',
          status: 'confirmed',
          signature: '1'.repeat(64),
        })
      })
      return
    }
    writeJson(404, { ok: false, code: 'NOT_FOUND', error: 'Not found' })
  })
  await new Promise((resolve) => missingFieldsServer.listen(0, '127.0.0.1', resolve))
  const port3 = missingFieldsServer.address().port
  try {
    const report3 = await runConformanceSuite({
      url: `http://127.0.0.1:${port3}`,
      cluster: 'devnet',
      expectSyntheticConfirm: false,
      testBlockedAddress: '22222222222222222222222222222222',
    })
    const c24 = report3.results.find((r) => r.id === 24)
    assert.ok(c24, 'missing check 24')
    assert.equal(c24.passed, false, 'Codex #13: Check #24 MUST reject control receipt missing relayerPubkey/openedPagesCount/feeMode')
    assert.match(c24.detail, /non-conforming/i, 'Codex R11 #13: Check #24 must exercise the missing-fields non-conforming receipt branch')
  } finally {
    await new Promise((resolve) => missingFieldsServer.close(resolve))
  }

  // Codex R11 #13 & #14: Reject idempotentReplay=true on Check #24 control and missing selfPayPerIpPer10m on Check #2
  const replayAndLimitsServer = http.createServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1')
    const writeJson = (status, body) => {
      res.writeHead(status, {
        'content-type': 'application/json',
        'x-content-type-options': 'nosniff',
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
      })
      res.end(JSON.stringify(body))
    }
    if (req.method === 'GET' && u.pathname === '/health') return writeJson(200, { ok: true })
    if (req.method === 'GET' && u.pathname === '/v1/info') {
      return writeJson(200, {
        spec: 'audren-gateway/v1',
        configured: true,
        protocolVersion: 2,
        cluster: 'devnet',
        programId: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3',
        allowedPoolIds: [0],
        escrowShards: [0, 1],
        rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
        rootHistory: { poolId: 0, pda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY', rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY', vkId: 0 },
        relayerPubkey: '11111111111111111111111111111111',
        relayerPubkeys: ['11111111111111111111111111111111'],
        feeOwner: '11111111111111111111111111111111',
        feeModel: 'free',
        acceptedFeeMints: [],
        balanceSol: null,
        lowBalance: false,
        auth: { mode: 'none', required: false, infoRequiresAuth: false },
        // Intentionally omit selfPayPerIpPer10m
        limits: {
          maxBodyBytes: 65536,
          maxTxOutflowLamports: '100000000',
          maxPriorityFeeLamports: '1000000',
          sponsoredPerIpPerHour: 10,
          sponsoredPerIpPerDay: 50,
          sponsoredCooldownSec: 5,
        },
        policy: {
          geoRestricted: false,
          screeningEnabled: true,
          allowPublicOnboardingSubsidy: false,
          allowMicroSubsidy: false,
          allowedTargetPrograms: [],
        },
        capabilities: ['fee-quote', 'v1-tx'],
      })
    }
    if (req.method === 'POST' && u.pathname === '/v1/relay/submit') {
      const chunks = []
      req.on('data', (c) => chunks.push(c))
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'))
        const accounts = Array.isArray(body.accounts) ? body.accounts : []
        const isBlocked = accounts.some((a) => a.pubkey === '22222222222222222222222222222222')
        if (isBlocked) {
          return writeJson(403, { ok: false, code: 'POLICY_DENIED', error: 'Blocked' })
        }
        return writeJson(200, {
          ok: true,
          cluster: 'devnet',
          status: 'confirmed',
          signature: '1'.repeat(64),
          relayerPubkey: '11111111111111111111111111111111',
          openedPagesCount: 0,
          feeMode: 'sponsored',
          idempotentReplay: true,
        })
      })
      return
    }
    writeJson(404, { ok: false, code: 'NOT_FOUND', error: 'Not found' })
  })
  await new Promise((resolve) => replayAndLimitsServer.listen(0, '127.0.0.1', resolve))
  const port4 = replayAndLimitsServer.address().port
  try {
    const report4 = await runConformanceSuite({
      url: `http://127.0.0.1:${port4}`,
      cluster: 'devnet',
      expectSyntheticConfirm: false,
      testBlockedAddress: '22222222222222222222222222222222',
    })
    const c2 = report4.results.find((r) => r.id === 2)
    assert.ok(c2, 'missing check 2')
    assert.equal(c2.passed, false, 'Codex R11 #14: Check #2 MUST reject /v1/info missing limits.selfPayPerIpPer10m')
    const c24 = report4.results.find((r) => r.id === 24)
    assert.ok(c24, 'missing check 24')
    assert.equal(c24.passed, false, 'Codex R11 #13: Check #24 MUST reject idempotentReplay control receipt')
    assert.match(c24.detail, /idempotentReplay/i)
  } finally {
    await new Promise((resolve) => replayAndLimitsServer.close(resolve))
  }

  // Codex R12 #22 & #23: Reject u64 overflow (> 2^64-1), missing auth/policy fields on Check #2,
  // and missing fresh confirmation `slot` or non-boolean `idempotentReplay` on Check #24.
  const r12StrictServer = http.createServer((req, res) => {
    const u = new URL(req.url || '/', 'http://127.0.0.1')
    const writeJson = (status, body) => {
      res.writeHead(status, {
        'content-type': 'application/json',
        'x-content-type-options': 'nosniff',
        'cache-control': 'no-store',
        'referrer-policy': 'no-referrer',
      })
      res.end(JSON.stringify(body))
    }
    if (req.method === 'GET' && u.pathname === '/health') return writeJson(200, { ok: true })
    if (req.method === 'GET' && u.pathname === '/v1/info') {
      return writeJson(200, {
        spec: 'audren-gateway/v1',
        configured: true,
        protocolVersion: 2,
        cluster: 'devnet',
        programId: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3',
        allowedPoolIds: [0],
        escrowShards: [0, 1],
        rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
        rootHistory: { poolId: 0, pda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY', rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY', vkId: 0 },
        relayerPubkey: '11111111111111111111111111111111',
        relayerPubkeys: ['11111111111111111111111111111111'],
        feeOwner: '11111111111111111111111111111111',
        feeModel: 'free',
        acceptedFeeMints: [],
        balanceSol: null,
        lowBalance: false,
        auth: { mode: 'none', required: false }, // missing infoRequiresAuth
        limits: {
          maxBodyBytes: 65536,
          maxTxOutflowLamports: '18446744073709551616', // u64::MAX + 1!
          maxPriorityFeeLamports: '1000000',
          sponsoredPerIpPerHour: 10,
          sponsoredPerIpPerDay: 50,
          sponsoredCooldownSec: 5,
          selfPayPerIpPer10m: 40,
        },
        policy: {
          geoRestricted: false,
          screeningEnabled: true,
          allowPublicOnboardingSubsidy: false,
          allowMicroSubsidy: false,
          allowedTargetPrograms: [],
        },
        capabilities: ['fee-quote', 'v1-tx'],
      })
    }
    if (req.method === 'POST' && u.pathname === '/v1/relay/submit') {
      const chunks = []
      req.on('data', (c) => chunks.push(c))
      req.on('end', () => {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'))
        const accounts = Array.isArray(body.accounts) ? body.accounts : []
        const isBlocked = accounts.some((a) => a.pubkey === '22222222222222222222222222222222')
        if (isBlocked) {
          return writeJson(403, { ok: false, code: 'POLICY_DENIED', error: 'Blocked' })
        }
        // Fresh 200 receipt omitting `slot` and supplying non-boolean `idempotentReplay`
        return writeJson(200, {
          ok: true,
          cluster: 'devnet',
          status: 'confirmed',
          signature: '1'.repeat(64),
          relayerPubkey: '11111111111111111111111111111111',
          openedPagesCount: 0,
          feeMode: 'sponsored',
          idempotentReplay: 'false',
        })
      })
      return
    }
    writeJson(404, { ok: false, code: 'NOT_FOUND', error: 'Not found' })
  })
  await new Promise((resolve) => r12StrictServer.listen(0, '127.0.0.1', resolve))
  const port5 = r12StrictServer.address().port
  try {
    const report5 = await runConformanceSuite({
      url: `http://127.0.0.1:${port5}`,
      cluster: 'devnet',
      expectSyntheticConfirm: false,
      testBlockedAddress: '22222222222222222222222222222222',
    })
    const c2 = report5.results.find((r) => r.id === 2)
    assert.ok(c2, 'missing check 2')
    assert.equal(c2.passed, false, 'Codex R12 #22: Check #2 MUST reject u64::MAX+1 and missing auth.infoRequiresAuth')
    const c24 = report5.results.find((r) => r.id === 24)
    assert.ok(c24, 'missing check 24')
    assert.equal(c24.passed, false, 'Codex R12 #23: Check #24 MUST reject fresh 200 missing slot or non-boolean idempotentReplay')
  } finally {
    await new Promise((resolve) => r12StrictServer.close(resolve))
  }

  // Codex R13 #10 + R14 #4/#7/#9: Valid control MUST pass Check #2, malformed discovery fields
  // MUST fail Check #2 cleanly without crashing subsequent checks, and fresh HTTP 200 confirmations
  // missing `slot` (or with negative `slot`) MUST fail Check #13.
  for (const [label, patch, expectCheck2Pass] of [
    ['valid control discovery', {}, true],
    ['negative allowedPoolIds', { allowedPoolIds: [0, -1] }, false],
    ['overflow allowedPoolIds (> u32::MAX)', { allowedPoolIds: [4294967296] }, false],
    ['empty allowedPoolIds', { allowedPoolIds: [] }, false],
    ['non-string acceptedFeeMints', { acceptedFeeMints: [42] }, false],
    ['malformed relayerPubkeys entry', { relayerPubkeys: ['bad'] }, false],
    ['invalid base58 feeOwner (32 ASCII zeroes)', { feeOwner: '0'.repeat(32) }, false],
    ['invalid base58 relayerPubkey (32 ASCII zeroes)', { relayerPubkey: '0'.repeat(32) }, false],
    ['empty rootHistory object', { rootHistory: {} }, false],
    ['null rootHistory', { rootHistory: null }, false],
    ['rootHistory vkId > 255', { rootHistory: { poolId: 0, pda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY', rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY', vkId: 256 } }, false],
    ['rootHistory cross-pool mismatch', { rootHistory: { poolId: 42, pda: '11111111111111111111111111111111', rootsPda: '11111111111111111111111111111111', vkId: 0 } }, false],
    ['rootHistory non-numeric slotCount', { rootHistory: { poolId: 0, pda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY', rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY', vkId: 0, slotCount: '1' } }, false],
    ['empty escrowShards', { escrowShards: [] }, false],
    ['holdingsGate boolean false (must be object or null)', { policy: { geoRestricted: false, screeningEnabled: false, allowPublicOnboardingSubsidy: false, allowMicroSubsidy: false, allowedTargetPrograms: [], holdingsGate: false } }, false],
    ['holdingsGate poolId > u32::MAX', { capabilities: ['fee-quote', 'v1-tx', 'auto-open-page', 'holdings-gate'], policy: { geoRestricted: false, screeningEnabled: false, allowPublicOnboardingSubsidy: false, allowMicroSubsidy: false, allowedTargetPrograms: [], holdingsGate: { mode: 'require_proof', verifierDomain: 'gw.test', poolId: 4294967296, mint: 'So11111111111111111111111111111111111111112', minThreshold: '100', requireExpiry: true, challengeBucketSec: 60, grantFeeExempt: false, tierLabel: 't', maxRootAgeSlots: '64' } } }, false],
    ['holdingsGate minThreshold > u64::MAX', { capabilities: ['fee-quote', 'v1-tx', 'auto-open-page', 'holdings-gate'], policy: { geoRestricted: false, screeningEnabled: false, allowPublicOnboardingSubsidy: false, allowMicroSubsidy: false, allowedTargetPrograms: [], holdingsGate: { mode: 'require_proof', verifierDomain: 'gw.test', poolId: 0, mint: 'So11111111111111111111111111111111111111112', minThreshold: '18446744073709551616', requireExpiry: true, challengeBucketSec: 60, grantFeeExempt: false, tierLabel: 't', maxRootAgeSlots: '64' } } }, false],
    ['holdingsGate non-canonical maxRootAgeSlots', { capabilities: ['fee-quote', 'v1-tx', 'auto-open-page', 'holdings-gate'], policy: { geoRestricted: false, screeningEnabled: false, allowPublicOnboardingSubsidy: false, allowMicroSubsidy: false, allowedTargetPrograms: [], holdingsGate: { mode: 'require_proof', verifierDomain: 'gw.test', poolId: 0, mint: 'So11111111111111111111111111111111111111112', minThreshold: '100', requireExpiry: true, challengeBucketSec: 60, grantFeeExempt: false, tierLabel: 't', maxRootAgeSlots: '012' } } }, false],
  ]) {
    const r14InfoServer = http.createServer((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1')
      const writeJson = (status, body) => {
        res.statusCode = status
        res.setHeader('connection', 'close')
        res.setHeader('content-type', 'application/json')
        res.setHeader('x-content-type-options', 'nosniff')
        res.setHeader('cache-control', 'no-store')
        res.setHeader('referrer-policy', 'no-referrer')
        res.end(JSON.stringify(body))
      }
      if (req.method === 'GET' && u.pathname === '/health') {
        return writeJson(200, {
          ok: true,
          configured: true,
          spec: 'audren-gateway/v1',
          cluster: 'devnet',
          programId: AUDREN_PROGRAM_ID,
          rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
        })
      }
      if (req.method === 'GET' && u.pathname === '/v1/info') {
        return writeJson(200, {
          spec: 'audren-gateway/v1',
          cluster: 'devnet',
          configured: true,
          protocolVersion: 2,
          programId: AUDREN_PROGRAM_ID,
          rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
          rootHistory: {
            poolId: 0,
            pda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
            rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
            vkId: 0,
          },
          allowedPoolIds: [0],
          escrowShards: [0, 1],
          relayerPubkey: '11111111111111111111111111111111',
          relayerPubkeys: ['11111111111111111111111111111111'],
          feeOwner: '11111111111111111111111111111111',
          feeModel: 'free',
          acceptedFeeMints: [],
          balanceSol: null,
          lowBalance: false,
          auth: { mode: 'none', required: false, infoRequiresAuth: false },
          limits: {
            maxBodyBytes: 65536,
            maxTxOutflowLamports: '1000000000',
            maxPriorityFeeLamports: '1000000',
            sponsoredPerIpPerHour: 10,
            sponsoredPerIpPerDay: 50,
            sponsoredCooldownSec: 5,
            selfPayPerIpPer10m: 40,
          },
          policy: {
            geoRestricted: false,
            screeningEnabled: false,
            allowPublicOnboardingSubsidy: false,
            allowMicroSubsidy: false,
            allowedTargetPrograms: [],
          },
          capabilities: ['fee-quote', 'v1-tx', 'auto-open-page'],
          ...patch,
        })
      }
      writeJson(404, { ok: false, code: 'NOT_FOUND', error: 'Not found' })
    })
    await new Promise((resolve) => r14InfoServer.listen(0, '127.0.0.1', resolve))
    const p14 = r14InfoServer.address().port
    try {
      const rep14 = await runConformanceSuite({
        url: `http://127.0.0.1:${p14}`,
        cluster: 'devnet',
        expectSyntheticConfirm: false,
      })
      assert.equal(rep14.results.length, 24, `R14 #7: suite MUST complete all 24 checks for ${label}`)
      const c2 = rep14.results.find((r) => r.id === 2)
      assert.ok(c2, 'missing check 2')
      assert.equal(
        c2.passed,
        expectCheck2Pass,
        `R14 #7/#9: Check #2 expected ${expectCheck2Pass} for ${label}, got ${c2.passed} (${c2.detail})`,
      )
    } finally {
      r14InfoServer.closeAllConnections?.()
      await new Promise((resolve) => r14InfoServer.close(resolve))
    }
  }

  // Codex R14 #4 + Claude R15 L2 + Codex R15 #4/Low #1:
  // With `allowedTargetPrograms: null`, Checks #13, #14, and #15 MUST ALL PASS on a valid fresh
  // HTTP 200 receipt (`slot: 123`), and MUST ALL FAIL on omitted `slot`, `slot: -1`, or an
  // `idempotentReplay: true` receipt reporting `openedPagesCount: 1`.
  // Also Check #24 MUST reject an HTTP 202 control receipt with `slot: -1`.
  for (const [label, httpStatus, receiptPatch, expectPass] of [
    ['valid fresh 200 confirmed with slot=123', 200, { status: 'confirmed', slot: 123 }, true],
    ['omitted slot on fresh 200 confirmed', 200, { status: 'confirmed' }, false],
    ['negative slot on fresh 200 confirmed', 200, { status: 'confirmed', slot: -1 }, false],
    ['idempotentReplay=true with openedPagesCount=1', 200, { status: 'confirmed', idempotentReplay: true, openedPagesCount: 1 }, false],
    ['non-string warning on valid 200 confirmed', 200, { status: 'confirmed', slot: 123, warning: 17 }, false],
    ['HTTP 202 pending with negative slot', 202, { status: 'sent_unconfirmed', slot: -1 }, false],
    ['HTTP 402 with mismatched INVALID_REQUEST code', 402, { ok: false, code: 'INVALID_REQUEST', error: 'wrong code' }, false],
    ['HTTP 422 with mismatched INVALID_REQUEST code', 422, { ok: false, code: 'INVALID_REQUEST', error: 'wrong code' }, false],
  ]) {
    const receiptCheckServer = http.createServer((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1')
      const writeJson = (status, body) => {
        res.statusCode = status
        res.setHeader('connection', 'close')
        res.setHeader('content-type', 'application/json')
        res.setHeader('x-content-type-options', 'nosniff')
        res.setHeader('cache-control', 'no-store')
        res.setHeader('referrer-policy', 'no-referrer')
        res.end(JSON.stringify(body))
      }
      if (req.method === 'GET' && u.pathname === '/health') {
        return writeJson(200, {
          ok: true,
          configured: true,
          spec: 'audren-gateway/v1',
          cluster: 'devnet',
          programId: AUDREN_PROGRAM_ID,
          rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
        })
      }
      if (req.method === 'GET' && u.pathname === '/v1/info') {
        return writeJson(200, {
          spec: 'audren-gateway/v1',
          cluster: 'devnet',
          configured: true,
          protocolVersion: 2,
          programId: AUDREN_PROGRAM_ID,
          rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
          rootHistory: {
            poolId: 0,
            pda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
            rootsPda: 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY',
            vkId: 0,
          },
          allowedPoolIds: [0],
          escrowShards: [0, 1],
          relayerPubkey: '11111111111111111111111111111111',
          relayerPubkeys: ['11111111111111111111111111111111'],
          feeOwner: '11111111111111111111111111111111',
          feeModel: 'free',
          acceptedFeeMints: [],
          balanceSol: null,
          lowBalance: false,
          auth: { mode: 'none', required: false, infoRequiresAuth: false },
          limits: {
            maxBodyBytes: 65536,
            maxTxOutflowLamports: '1000000000',
            maxPriorityFeeLamports: '1000000',
            sponsoredPerIpPerHour: 10,
            sponsoredPerIpPerDay: 50,
            sponsoredCooldownSec: 5,
            selfPayPerIpPer10m: 40,
          },
          policy: {
            geoRestricted: false,
            screeningEnabled: true,
            allowPublicOnboardingSubsidy: false,
            allowMicroSubsidy: false,
            allowedTargetPrograms: null,
          },
          capabilities: ['fee-quote', 'v1-tx', 'auto-open-page'],
        })
      }
      if (req.method === 'GET' && u.pathname === '/v1/fee-quote') {
        const op = u.searchParams.get('op')
        if (op !== 'transfer' && op !== 'withdraw' && op !== 'exec_escrow') {
          return writeJson(400, { ok: false, code: 'INVALID_REQUEST', error: 'Invalid op' })
        }
        return writeJson(200, {
          ok: true,
          cluster: 'devnet',
          op,
          relayerPubkey: '11111111111111111111111111111111',
          feeOwner: '11111111111111111111111111111111',
          billingMode: 'sponsored',
          feeSide: op === 'transfer' ? 'shielded_cm2' : 'in',
          feeMint: u.searchParams.get('mint') || 'So11111111111111111111111111111111111111112',
          feeTokenProgram: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
          feeDecimals: 9,
          feeRecipient: '11111111111111111111111111111111',
          feeShieldedAddress: null,
          feeRecipientExists: true,
          needsFeeAtaSetup: false,
          relayerFee: '0',
          minFlatFeeUnits: '0',
          feeBps: 0,
          maxFeeBps: null,
          estimatedRelayCostLamports: '5000',
          estimatedRelayCostUsd: null,
          validUntilUnix: Math.floor(Date.now() / 1000) + 60,
          reason: 'Sponsored test fixture',
        })
      }
      if (req.method === 'POST' && u.pathname === '/v1/relay/submit') {
        const chunks = []
        req.on('data', (c) => chunks.push(c))
        req.on('end', () => {
          let isBlocked = false
          try {
            const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'))
            const accounts = Array.isArray(parsed.accounts) ? parsed.accounts : []
            isBlocked = accounts.some((a) => a.pubkey === '22222222222222222222222222222222')
          } catch {
            // ignore non-JSON payloads
          }
          if (isBlocked) {
            return writeJson(403, { ok: false, code: 'POLICY_DENIED', error: 'Blocked' })
          }
          if (httpStatus >= 400) {
            return writeJson(httpStatus, receiptPatch)
          }
          writeJson(httpStatus, {
            ok: true,
            cluster: 'devnet',
            signature: base58Encode(new Uint8Array(64).fill(95)),
            relayerPubkey: '11111111111111111111111111111111',
            openedPagesCount: 0,
            feeMode: 'sponsored',
            ...receiptPatch,
          })
        })
        return
      }
      writeJson(404, { ok: false, code: 'NOT_FOUND', error: 'Not found' })
    })
    await new Promise((resolve) => receiptCheckServer.listen(0, '127.0.0.1', resolve))
    const pSlot = receiptCheckServer.address().port
    try {
      const repSlot = await runConformanceSuite({
        url: `http://127.0.0.1:${pSlot}`,
        cluster: 'devnet',
        expectSyntheticConfirm: false,
        testBlockedAddress: '22222222222222222222222222222222',
      })
      for (const checkId of [13, 14, 15]) {
        const c = repSlot.results.find((r) => r.id === checkId)
        assert.ok(c, `missing check ${checkId}`)
        assert.equal(
          c.passed,
          expectPass,
          `R15 #4/L2: Check #${checkId} expected ${expectPass} for ${label}, got ${c.passed} (${c.detail})`,
        )
      }
      const c24 = repSlot.results.find((r) => r.id === 24)
      assert.ok(c24, 'missing check 24')
      assert.equal(
        c24.passed,
        expectPass,
        `R15/R16 #4: Check #24 expected ${expectPass} for ${label}, got ${c24.passed} (${c24.detail})`,
      )
    } finally {
      receiptCheckServer.closeAllConnections?.()
      await new Promise((resolve) => receiptCheckServer.close(resolve))
    }
  }
})

test('R17 hardening: 3-way rootHistory/holdingsGate/allowedTargetPrograms parity, 422 SIMULATION_INCOMPLETE reject, fee-quote pubkey checks, and 4-probe 429 diagnostic', async () => {
  const { runConformanceSuite } = await import('../dist/cli.js')
  const ROOTS0 = 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY'
  const baseInfo = (patch = {}) => ({
    spec: 'audren-gateway/v1',
    configured: true,
    protocolVersion: 2,
    cluster: 'devnet',
    programId: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3',
    rootsPda: ROOTS0,
    rootHistory: { poolId: 0, pda: ROOTS0, rootsPda: ROOTS0, vkId: 0 },
    allowedPoolIds: [0],
    escrowShards: [0, 1],
    relayerPubkey: '11111111111111111111111111111111',
    relayerPubkeys: ['11111111111111111111111111111111'],
    feeOwner: '11111111111111111111111111111111',
    feeModel: 'free',
    acceptedFeeMints: [],
    balanceSol: null,
    lowBalance: false,
    auth: { mode: 'none', required: false, infoRequiresAuth: false },
    limits: {
      maxBodyBytes: 65536,
      maxTxOutflowLamports: '1000000000',
      maxPriorityFeeLamports: '1000000',
      sponsoredPerIpPerHour: 10,
      sponsoredPerIpPerDay: 50,
      sponsoredCooldownSec: 5,
      selfPayPerIpPer10m: 40,
    },
    policy: {
      geoRestricted: false,
      screeningEnabled: false,
      allowPublicOnboardingSubsidy: false,
      allowMicroSubsidy: false,
      allowedTargetPrograms: null,
    },
    capabilities: ['fee-quote', 'v1-tx', 'auto-open-page'],
    ...patch,
  })
  const baseQuote = (op, mint, patch = {}) => ({
    ok: true,
    cluster: 'devnet',
    op,
    relayerPubkey: '11111111111111111111111111111111',
    feeOwner: '11111111111111111111111111111111',
    billingMode: 'sponsored',
    feeSide: op === 'transfer' ? 'shielded_cm2' : 'in',
    feeMint: mint || 'So11111111111111111111111111111111111111112',
    feeTokenProgram: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
    feeDecimals: 9,
    feeRecipient: '11111111111111111111111111111111',
    feeShieldedAddress: null,
    feeRecipientExists: true,
    needsFeeAtaSetup: false,
    relayerFee: '0',
    minFlatFeeUnits: '0',
    feeBps: 0,
    maxFeeBps: null,
    estimatedRelayCostLamports: '5000',
    estimatedRelayCostUsd: null,
    validUntilUnix: Math.floor(Date.now() / 1000) + 60,
    reason: 'Sponsored test fixture',
    ...patch,
  })

  const runWithMock = async (handlers) => {
    const srv = http.createServer((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1')
      const writeJson = (status, body, extraHeaders = {}) => {
        res.writeHead(status, {
          'content-type': 'application/json',
          'x-content-type-options': 'nosniff',
          'cache-control': 'no-store',
          'referrer-policy': 'no-referrer',
          ...extraHeaders,
        })
        res.end(JSON.stringify(body))
      }
      if (req.method === 'GET' && u.pathname === '/health') {
        return writeJson(200, {
          ok: true,
          status: 'ok',
          cluster: 'devnet',
          protocolVersion: 2,
          programId: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3',
          rootsPda: ROOTS0,
        })
      }
      if (req.method === 'GET' && u.pathname === '/v1/info') {
        return writeJson(200, handlers.info())
      }
      if (req.method === 'GET' && u.pathname === '/v1/fee-quote') {
        const op = u.searchParams.get('op')
        if (op !== 'transfer' && op !== 'withdraw' && op !== 'exec_escrow') {
          return writeJson(400, { ok: false, code: 'INVALID_REQUEST', error: 'Invalid op' })
        }
        return handlers.quote(u, op, writeJson)
      }
      if (req.method === 'POST' && u.pathname === '/v1/relay/submit') {
        return handlers.submit(writeJson)
      }
      return writeJson(404, { ok: false, code: 'NOT_FOUND', error: 'Not found' })
    })
    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve))
    const port = srv.address().port
    try {
      return await runConformanceSuite({
        url: `http://127.0.0.1:${port}`,
        cluster: 'devnet',
        expectSyntheticConfirm: false,
      })
    } finally {
      srv.closeAllConnections?.()
      await new Promise((resolve) => srv.close(resolve))
    }
  }

  // 1) Check #2 discovery parity cases (Codex R17 #19, #20 + Claude R17 #2)
  const infoCases = [
    ['rootHistory slotCount=null rejected', { rootHistory: { poolId: 0, pda: ROOTS0, rootsPda: ROOTS0, vkId: 0, slotCount: null } }, false],
    ['rootHistory stableSlot=-1 rejected', { rootHistory: { poolId: 0, pda: ROOTS0, rootsPda: ROOTS0, vkId: 0, stableSlot: -1 } }, false],
    ['rootHistory slotCount=105 rejected', { rootHistory: { poolId: 0, pda: ROOTS0, rootsPda: ROOTS0, vkId: 0, slotCount: 105 } }, false],
    ['rootHistory valid string u64 latestSlot + bounds accepted', { rootHistory: { poolId: 0, pda: ROOTS0, rootsPda: ROOTS0, vkId: 0, slotCount: 104, epochCount: 44, latestSlot: '1', stableSlot: 0, stableEpochId: '0', epochInterval: 64 } }, true],
    ['policy.holdingsGate=null rejected', { policy: { geoRestricted: false, screeningEnabled: false, allowPublicOnboardingSubsidy: false, allowMicroSubsidy: false, allowedTargetPrograms: null, holdingsGate: null } }, false],
    ['policy.holdingsGate.mint=32-zeroes rejected', { capabilities: ['fee-quote', 'v1-tx', 'auto-open-page', 'holdings-gate'], policy: { geoRestricted: false, screeningEnabled: false, allowPublicOnboardingSubsidy: false, allowMicroSubsidy: false, allowedTargetPrograms: null, holdingsGate: { mode: 'require_proof', verifierDomain: '127.0.0.1', poolId: 0, mint: '0'.repeat(32), minThreshold: '100', requireExpiry: true, challengeBucketSec: 60, grantFeeExempt: false, tierLabel: 'vip' } } }, false],
    ['policy.allowedTargetPrograms=["bad"] rejected', { policy: { geoRestricted: false, screeningEnabled: false, allowPublicOnboardingSubsidy: false, allowMicroSubsidy: false, allowedTargetPrograms: ['bad'] } }, false],
  ]
  for (const [label, patch, expectPass] of infoCases) {
    const rep = await runWithMock({
      info: () => baseInfo(patch),
      quote: (u, op, writeJson) => writeJson(200, baseQuote(op, u.searchParams.get('mint'))),
      submit: (writeJson) => writeJson(422, { ok: false, code: 'SIMULATION_FAILED', error: 'Sim failed' }),
    })
    const c2 = rep.results.find((r) => r.id === 2)
    assert.equal(c2?.passed, expectPass, `R17 Check #2 (${label}): expected ${expectPass}, got ${c2?.passed}`)
  }

  // 2) Codex R17 #21: HTTP 422 SIMULATION_INCOMPLETE MUST fail Checks #13, #14, #15
  const rep422 = await runWithMock({
    info: () => baseInfo(),
    quote: (u, op, writeJson) => writeJson(200, baseQuote(op, u.searchParams.get('mint'))),
    submit: (writeJson) => writeJson(422, { ok: false, code: 'SIMULATION_INCOMPLETE', error: 'Incomplete' }),
  })
  for (const id of [13, 14, 15]) {
    const c = rep422.results.find((r) => r.id === id)
    assert.equal(c?.passed, false, `R17 #21: Check #${id} must reject HTTP 422 SIMULATION_INCOMPLETE`)
  }

  // 3) Codex R17 #22: Check #24 MUST reject invalid relayerPubkey="bad" in fee quote
  const repBadPk = await runWithMock({
    info: () => baseInfo(),
    quote: (u, op, writeJson) => writeJson(200, baseQuote(op, u.searchParams.get('mint'), { relayerPubkey: 'bad' })),
    submit: (writeJson) => writeJson(422, { ok: false, code: 'SIMULATION_FAILED', error: 'Sim failed' }),
  })
  assert.equal(repBadPk.results.find((r) => r.id === 24)?.passed, false, 'R17 #22: Check #24 must reject invalid relayerPubkey')

  // 4) Codex R17 #23: Check #24 must NOT claim "all quotes rate-limited" when transfer+amount returns 200
  const repPartial429 = await runWithMock({
    info: () => baseInfo(),
    quote: (u, op, writeJson) => {
      if (op === 'transfer' && u.searchParams.has('amount')) {
        return writeJson(200, baseQuote(op, u.searchParams.get('mint')))
      }
      return writeJson(429, { ok: false, code: 'RATE_LIMITED', error: 'Slow down' }, { 'retry-after': '10' })
    },
    submit: (writeJson) => writeJson(422, { ok: false, code: 'SIMULATION_FAILED', error: 'Sim failed' }),
  })
  const c24Partial = repPartial429.results.find((r) => r.id === 24)
  assert.equal(c24Partial?.passed, false)
  assert.doesNotMatch(c24Partial?.detail ?? '', /all quotes rate-limited/i, 'R17 #23: must not claim all quotes rate-limited when transfer+amount returned 200')
})

test('7. Round 18 conformance discovery, shielded address, mixed outcomes & null quote hardening', async () => {
  const ROOTS0 = 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY'
  const USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
  const baseInfo = (patch = {}) => ({
    spec: 'audren-gateway/v1',
    configured: true,
    protocolVersion: 2,
    cluster: 'devnet',
    programId: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3',
    rootsPda: ROOTS0,
    allowedPoolIds: [0],
    relayerPubkey: '11111111111111111111111111111111',
    feeOwner: '11111111111111111111111111111111',
    feeModel: 'free',
    acceptedFeeMints: [],
    balanceSol: null,
    lowBalance: false,
    auth: { mode: 'none', required: false, infoRequiresAuth: false },
    limits: {
      maxBodyBytes: 65536,
      maxTxOutflowLamports: '1000000000',
      maxPriorityFeeLamports: '1000000',
      sponsoredPerIpPerHour: 10,
      sponsoredPerIpPerDay: 50,
      sponsoredCooldownSec: 5,
      selfPayPerIpPer10m: 40,
    },
    policy: {
      geoRestricted: false,
      screeningEnabled: false,
      allowPublicOnboardingSubsidy: false,
      allowMicroSubsidy: false,
      allowedTargetPrograms: null,
    },
    capabilities: ['fee-quote', 'v1-tx', 'auto-open-page'],
    ...patch,
  })
  const baseQuote = (op, mint, patch = {}) => ({
    ok: true,
    cluster: 'devnet',
    op,
    relayerPubkey: '11111111111111111111111111111111',
    feeOwner: '11111111111111111111111111111111',
    billingMode: 'sponsored',
    feeSide: op === 'transfer' ? 'shielded_cm2' : 'in',
    feeMint: mint || 'So11111111111111111111111111111111111111112',
    feeTokenProgram: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
    feeDecimals: 9,
    feeRecipient: '11111111111111111111111111111111',
    feeShieldedAddress: null,
    feeRecipientExists: true,
    needsFeeAtaSetup: false,
    relayerFee: '0',
    minFlatFeeUnits: '0',
    feeBps: 0,
    maxFeeBps: null,
    estimatedRelayCostLamports: '5000',
    estimatedRelayCostUsd: null,
    validUntilUnix: Math.floor(Date.now() / 1000) + 60,
    reason: 'Sponsored test fixture',
    ...patch,
  })
  const runWithMock = async (handlers) => {
    const srv = http.createServer((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1')
      const writeJson = (status, body, extraHeaders = {}) => {
        res.writeHead(status, {
          'content-type': 'application/json',
          'x-content-type-options': 'nosniff',
          'cache-control': 'no-store',
          'referrer-policy': 'no-referrer',
          ...extraHeaders,
        })
        res.end(JSON.stringify(body))
      }
      if (req.method === 'GET' && u.pathname === '/health') {
        return writeJson(200, {
          ok: true,
          status: 'ok',
          cluster: 'devnet',
          protocolVersion: 2,
          programId: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3',
          rootsPda: ROOTS0,
        })
      }
      if (req.method === 'GET' && u.pathname === '/v1/info') {
        return writeJson(200, handlers.info())
      }
      if (req.method === 'GET' && u.pathname === '/v1/fee-quote') {
        const op = u.searchParams.get('op')
        if (op !== 'transfer' && op !== 'withdraw' && op !== 'exec_escrow') {
          return writeJson(400, { ok: false, code: 'INVALID_REQUEST', error: 'Invalid op' })
        }
        return handlers.quote(u, op, writeJson)
      }
      if (req.method === 'POST' && u.pathname === '/v1/relay/submit') {
        return handlers.submit(writeJson)
      }
      return writeJson(404, { ok: false, code: 'NOT_FOUND', error: 'Not found' })
    })
    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve))
    const port = srv.address().port
    try {
      return await runConformanceSuite({
        url: `http://127.0.0.1:${port}`,
        cluster: 'devnet',
        expectSyntheticConfirm: false,
      })
    } finally {
      srv.closeAllConnections?.()
      await new Promise((resolve) => srv.close(resolve))
    }
  }

  // 1) Codex R18 #17 (Claude F2), #20, #21 + Codex R19 #23: Positive control FIRST, then Check #2 negatives
  const repBase = await runWithMock({
    info: () => baseInfo(),
    quote: (u, op, writeJson) => writeJson(200, baseQuote(op, u.searchParams.get('mint'))),
    submit: (writeJson) => writeJson(422, { ok: false, code: 'SIMULATION_FAILED', error: 'Sim failed' }),
  })
  assert.equal(
    repBase.results.find((r) => r.id === 2)?.passed,
    true,
    `R19 #23 positive control: clean baseInfo() MUST pass Check #2, got: ${repBase.results.find((r) => r.id === 2)?.detail}`,
  )
  const check2Cases = [
    [
      'whitespace-only tierLabel rejected',
      {
        capabilities: ['fee-quote', 'v1-tx', 'auto-open-page', 'holdings-gate'],
        policy: {
          geoRestricted: false,
          screeningEnabled: false,
          allowPublicOnboardingSubsidy: false,
          allowMicroSubsidy: false,
          allowedTargetPrograms: null,
          holdingsGate: {
            mode: 'require_proof',
            verifierDomain: '127.0.0.1',
            poolId: 0,
            mint: USDC,
            minThreshold: '100',
            requireExpiry: true,
            challengeBucketSec: 60,
            grantFeeExempt: false,
            tierLabel: '   ',
          },
        },
      },
    ],
    [
      'holdings-gate capability without policy.holdingsGate rejected',
      { capabilities: ['fee-quote', 'v1-tx', 'auto-open-page', 'holdings-gate'] },
    ],
    [
      'policy.holdingsGate without holdings-gate capability rejected',
      {
        capabilities: ['fee-quote', 'v1-tx', 'auto-open-page'],
        policy: {
          geoRestricted: false,
          screeningEnabled: false,
          allowPublicOnboardingSubsidy: false,
          allowMicroSubsidy: false,
          allowedTargetPrograms: null,
          holdingsGate: {
            mode: 'require_proof',
            verifierDomain: '127.0.0.1',
            poolId: 0,
            mint: USDC,
            minThreshold: '100',
            requireExpiry: true,
            challengeBucketSec: 60,
            grantFeeExempt: false,
            tierLabel: 'VIP',
          },
        },
      },
    ],
    ['invalid relayerShieldedAddress rejected', { relayerShieldedAddress: 'x' }],
  ]
  for (const [label, patch] of check2Cases) {
    const rep = await runWithMock({
      info: () => baseInfo(patch),
      quote: (u, op, writeJson) => writeJson(200, baseQuote(op, u.searchParams.get('mint'))),
      submit: (writeJson) => writeJson(422, { ok: false, code: 'SIMULATION_FAILED', error: 'Sim failed' }),
    })
    assert.equal(rep.results.find((r) => r.id === 2)?.passed, false, `R18 Check #2 (${label}) must fail`)
  }

  // 2) Codex R18 #20: Check #24 rejects unusable feeShieldedAddress="x" on paid shielded_cm2 quote
  const repBadFeeAddr = await runWithMock({
    info: () => baseInfo(),
    quote: (u, op, writeJson) =>
      writeJson(
        200,
        baseQuote(op, u.searchParams.get('mint'), {
          billingMode: 'self_paying',
          feeSide: op === 'transfer' ? 'shielded_cm2' : 'in',
          feeShieldedAddress: op === 'transfer' ? 'x' : null,
          relayerFee: '1',
        }),
      ),
    submit: (writeJson) => writeJson(422, { ok: false, code: 'SIMULATION_FAILED', error: 'Sim failed' }),
  })
  assert.equal(
    repBadFeeAddr.results.find((r) => r.id === 24)?.passed,
    false,
    'R18 #20: Check #24 must reject unusable feeShieldedAddress="x"',
  )

  // 3) Codex R18 #24:
  // (a) valid transfer-with-amount 200 + three 429s must NOT report "no valid 200 fee quote observed"
  const repMixed200 = await runWithMock({
    info: () => baseInfo(),
    quote: (u, op, writeJson) => {
      if (op === 'transfer' && u.searchParams.has('amount')) {
        return writeJson(200, baseQuote(op, u.searchParams.get('mint')))
      }
      return writeJson(429, { ok: false, code: 'RATE_LIMITED', error: 'Slow down' }, { 'retry-after': '10' })
    },
    submit: (writeJson) => writeJson(422, { ok: false, code: 'SIMULATION_FAILED', error: 'Sim failed' }),
  })
  const c24Mixed200 = repMixed200.results.find((r) => r.id === 24)
  assert.equal(c24Mixed200?.passed, false)
  assert.doesNotMatch(c24Mixed200?.detail ?? '', /no valid 200 fee quote observed/i)
  assert.doesNotMatch(c24Mixed200?.detail ?? '', /all quotes rate-limited/i)

  // (b) two candidate mints where mint1 returns 402 and mint2 returns 429 must NOT claim "all quotes rate-limited"
  const rep402Then429 = await runWithMock({
    info: () => baseInfo({ acceptedFeeMints: [USDC] }),
    quote: (u, _op, writeJson) => {
      const m = u.searchParams.get('mint')
      if (m === USDC) {
        return writeJson(402, { ok: false, code: 'FEE_REQUIRED', error: 'Fee required' })
      }
      return writeJson(429, { ok: false, code: 'RATE_LIMITED', error: 'Slow down' }, { 'retry-after': '10' })
    },
    submit: (writeJson) => writeJson(422, { ok: false, code: 'SIMULATION_FAILED', error: 'Sim failed' }),
  })
  const c24_402_429 = rep402Then429.results.find((r) => r.id === 24)
  assert.equal(c24_402_429?.passed, false)
  assert.doesNotMatch(c24_402_429?.detail ?? '', /all quotes rate-limited/i)

  // 4) Codex R18 #25: HTTP 200 with JSON `null` body fails Check #24 cleanly without throwing TypeError
  const repNullQuote = await runWithMock({
    info: () => baseInfo(),
    quote: (_u, _op, writeJson) => writeJson(200, null),
    submit: (writeJson) => writeJson(422, { ok: false, code: 'SIMULATION_FAILED', error: 'Sim failed' }),
  })
  assert.equal(repNullQuote.results.find((r) => r.id === 24)?.passed, false, 'R18 #25: JSON null quote must fail Check #24 cleanly')
})

test('8. Round 19 conformance hardening: paid shielded_cm2 null address, TRANSACTION_REVERTED signature, null-JSON error bodies & 4th-probe diagnostic', async () => {
  const ROOTS0 = 'CYEmGCa5K5bqPZnthwmea9gxn7m3hkG3tKLjoFf2ysVY'
  const USDC = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
  const VALID_SIG64 = base58Encode(new Uint8Array(64).fill(77))
  const baseInfo = (patch = {}) => ({
    spec: 'audren-gateway/v1',
    configured: true,
    protocolVersion: 2,
    cluster: 'devnet',
    programId: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3',
    rootsPda: ROOTS0,
    allowedPoolIds: [0],
    relayerPubkey: '11111111111111111111111111111111',
    feeOwner: '11111111111111111111111111111111',
    feeModel: 'free',
    acceptedFeeMints: [],
    balanceSol: null,
    lowBalance: false,
    auth: { mode: 'none', required: false, infoRequiresAuth: false },
    limits: {
      maxBodyBytes: 65536,
      maxTxOutflowLamports: '1000000000',
      maxPriorityFeeLamports: '1000000',
      sponsoredPerIpPerHour: 10,
      sponsoredPerIpPerDay: 50,
      sponsoredCooldownSec: 5,
      selfPayPerIpPer10m: 40,
    },
    policy: {
      geoRestricted: false,
      screeningEnabled: false,
      allowPublicOnboardingSubsidy: false,
      allowMicroSubsidy: false,
      allowedTargetPrograms: null,
    },
    capabilities: ['fee-quote', 'v1-tx', 'auto-open-page'],
    ...patch,
  })
  const baseQuote = (op, mint, patch = {}) => ({
    ok: true,
    cluster: 'devnet',
    op,
    relayerPubkey: '11111111111111111111111111111111',
    feeOwner: '11111111111111111111111111111111',
    billingMode: 'sponsored',
    feeSide: op === 'transfer' ? 'shielded_cm2' : 'in',
    feeMint: mint || 'So11111111111111111111111111111111111111112',
    feeTokenProgram: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
    feeDecimals: 9,
    feeRecipient: '11111111111111111111111111111111',
    feeShieldedAddress: null,
    feeRecipientExists: true,
    needsFeeAtaSetup: false,
    relayerFee: '0',
    minFlatFeeUnits: '0',
    feeBps: 0,
    maxFeeBps: null,
    estimatedRelayCostLamports: '5000',
    estimatedRelayCostUsd: null,
    validUntilUnix: Math.floor(Date.now() / 1000) + 60,
    reason: 'Sponsored test fixture',
    ...patch,
  })
  const runWithMock = async (handlers) => {
    const srv = http.createServer((req, res) => {
      const u = new URL(req.url ?? '/', 'http://127.0.0.1')
      const writeJson = (status, body, extraHeaders = {}) => {
        res.writeHead(status, {
          'content-type': 'application/json',
          'x-content-type-options': 'nosniff',
          'cache-control': 'no-store',
          'referrer-policy': 'no-referrer',
          ...extraHeaders,
        })
        res.end(JSON.stringify(body))
      }
      if (req.method === 'GET' && u.pathname === '/health') {
        return writeJson(200, {
          ok: true,
          status: 'ok',
          cluster: 'devnet',
          protocolVersion: 2,
          programId: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3',
          rootsPda: ROOTS0,
        })
      }
      if (req.method === 'GET' && u.pathname === '/v1/info') {
        return handlers.info(u, writeJson)
      }
      if (req.method === 'GET' && u.pathname === '/v1/fee-quote') {
        if (handlers.rawQuote) return handlers.rawQuote(u, writeJson)
        const op = u.searchParams.get('op')
        if (op !== 'transfer' && op !== 'withdraw' && op !== 'exec_escrow') {
          return writeJson(400, { ok: false, code: 'INVALID_REQUEST', error: 'Invalid op' })
        }
        return handlers.quote(u, op, writeJson)
      }
      if (req.method === 'POST' && u.pathname === '/v1/relay/submit') {
        return handlers.submit(writeJson)
      }
      return writeJson(404, { ok: false, code: 'NOT_FOUND', error: 'Not found' })
    })
    await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve))
    const port = srv.address().port
    try {
      return await runConformanceSuite({
        url: `http://127.0.0.1:${port}`,
        cluster: 'devnet',
        expectSyntheticConfirm: false,
      })
    } finally {
      srv.closeAllConnections?.()
      await new Promise((resolve) => srv.close(resolve))
    }
  }

  // 1) Codex R19 #17: paid self_paying shielded_cm2 quote with null feeShieldedAddress fails Check #24
  const repNullPaidCm2 = await runWithMock({
    info: (_u, writeJson) => writeJson(200, baseInfo()),
    quote: (u, op, writeJson) =>
      writeJson(
        200,
        baseQuote(op, u.searchParams.get('mint'), {
          billingMode: 'self_paying',
          feeSide: op === 'transfer' ? 'shielded_cm2' : 'in',
          feeShieldedAddress: null,
          relayerFee: '1',
        }),
      ),
    submit: (writeJson) => writeJson(422, { ok: false, code: 'SIMULATION_FAILED', error: 'Sim failed' }),
  })
  assert.equal(
    repNullPaidCm2.results.find((r) => r.id === 24)?.passed,
    false,
    'R19 #17: paid self_paying shielded_cm2 with feeShieldedAddress=null must fail Check #24',
  )

  // 2) Codex R19 #22: 422 TRANSACTION_REVERTED requires valid 64-byte Base58 signature
  const repRevertNoSig = await runWithMock({
    info: (_u, writeJson) => writeJson(200, baseInfo()),
    quote: (u, op, writeJson) => writeJson(200, baseQuote(op, u.searchParams.get('mint'))),
    submit: (writeJson) => writeJson(422, { ok: false, code: 'TRANSACTION_REVERTED', error: 'Reverted' }),
  })
  for (const id of [13, 14, 15]) {
    assert.equal(
      repRevertNoSig.results.find((r) => r.id === id)?.passed,
      false,
      `R19 #22: Check #${id} must reject 422 TRANSACTION_REVERTED without signature`,
    )
  }
  const repRevertWithSig = await runWithMock({
    info: (_u, writeJson) => writeJson(200, baseInfo()),
    quote: (u, op, writeJson) => writeJson(200, baseQuote(op, u.searchParams.get('mint'))),
    submit: (writeJson) =>
      writeJson(422, { ok: false, code: 'TRANSACTION_REVERTED', error: 'Reverted', signature: VALID_SIG64 }),
  })
  for (const id of [13, 14, 15]) {
    assert.equal(
      repRevertWithSig.results.find((r) => r.id === id)?.passed,
      true,
      `R19 #22: Check #${id} must accept 422 TRANSACTION_REVERTED with valid 64-byte signature`,
    )
  }

  // 3) Claude R19 #9: HTTP 400 with JSON `null` on /v1/info?cluster=... & /v1/fee-quote?cluster=... fails Check #3 cleanly
  const repNullClusterErr = await runWithMock({
    info: (u, writeJson) => {
      if (u.searchParams.get('cluster') && u.searchParams.get('cluster') !== 'devnet') {
        return writeJson(400, null)
      }
      return writeJson(200, baseInfo())
    },
    rawQuote: (u, writeJson) => {
      if (u.searchParams.get('cluster') && u.searchParams.get('cluster') !== 'devnet') {
        return writeJson(400, null)
      }
      const op = u.searchParams.get('op')
      if (op !== 'transfer' && op !== 'withdraw' && op !== 'exec_escrow') {
        return writeJson(400, { ok: false, code: 'INVALID_REQUEST', error: 'Invalid op' })
      }
      return writeJson(200, baseQuote(op, u.searchParams.get('mint')))
    },
    submit: (writeJson) => writeJson(422, { ok: false, code: 'SIMULATION_FAILED', error: 'Sim failed' }),
  })
  const c3 = repNullClusterErr.results.find((r) => r.id === 3)
  assert.equal(c3?.passed, false, 'Claude R19 #9: null JSON 400 body must fail Check #3 cleanly')
  assert.doesNotMatch(c3?.detail ?? '', /TypeError/i, 'Claude R19 #9: must not throw TypeError on null JSON')

  // 4) Codex R19 #24 / Claude R19 #10: transfer-with-amount 503 fails Check #24 with distinct amt:503 & failed list
  const repAmt503 = await runWithMock({
    info: (_u, writeJson) => writeJson(200, baseInfo({ acceptedFeeMints: [USDC] })),
    quote: (u, op, writeJson) => {
      if (op === 'transfer' && u.searchParams.has('amount')) {
        return writeJson(503, { ok: false, code: 'RPC_UNAVAILABLE', error: 'RPC down' })
      }
      return writeJson(200, baseQuote(op, u.searchParams.get('mint')))
    },
    submit: (writeJson) => writeJson(422, { ok: false, code: 'SIMULATION_FAILED', error: 'Sim failed' }),
  })
  const c24Amt503 = repAmt503.results.find((r) => r.id === 24)
  assert.equal(c24Amt503?.passed, false)
  assert.match(c24Amt503?.detail ?? '', /quote=200\(amt:503\)\/200\/200/)
  assert.match(c24Amt503?.detail ?? '', /failed:\s*[^)]*transfer\(200\/503\)/)
})
