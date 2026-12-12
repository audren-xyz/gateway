import assert from 'node:assert/strict'
import test from 'node:test'
import { ed25519 } from '@noble/curves/ed25519.js'
import { getTrustedFreezeAuthorityMints, loadGatewayConfig, loadRelayerSigners } from '../src/config.ts'
import { computeFeeQuoteDraft, lamportsToNetTokenUnits } from '../src/pricing.ts'
import { reconcilePendingBroadcasts } from '../src/cron/reconcile.ts'
import { createTieredTollHook } from '../src/hooks/examples/tiered-toll.ts'
import {
  SCREENING_SCHEMA,
  canonicalScreeningSigningBytes,
  clearScreeningCache,
} from '../src/hooks/screen.ts'
import {
  clearGatewayRuntimeCaches,
  computeExecSimGrossOutBasisFromBalances,
  handleGatewayRequest,
} from '../src/router.ts'
import { SolanaRpcJsonError, clearGenesisHashCacheForTests } from '../src/solana/rpc.ts'
import {
  ASSET_MODE_PUBLIC,
  DEFAULT_AUDREN_PROGRAM_ID_STR,
  WITHDRAW_FLAG_UNWRAP_WSOL,
  derivePoolPda,
  deriveVaultAuthPda,
  deriveVaultGuardPda,
} from '../src/solana/audren.ts'
import {
  CLASSIC_TOKEN_PROGRAM_ID_STR,
  WSOL_MINT_STR,
  base58Decode,
  base58Encode,
  deriveAta,
  toBase64,
  toHex,
} from '../src/solana/codec.ts'
import {
  createSqliteGuard,
  makeClassicWsolAtaB58,
  makeMockExecCtx,
  makePubkey,
  makeSigner,
  makeSplTokenAccountBytes,
  makeValidExecEscrowPayload,
  makeValidTransactPayload,
} from './helpers.mjs'

const signer = makeSigner(12)
const coldFeeOwner = makePubkey(88)
const RPC_URL = 'https://mock-rpc.audren.test'

function installMockRpc(handler) {
  const orig = globalThis.fetch
  const calls = []
  globalThis.fetch = async (url, init) => {
    const u = String(url)
    if (u === RPC_URL) {
      const req = JSON.parse(String(init?.body ?? '{}'))
      calls.push(req.method)
      const result = await handler(req.method, req.params)
      if (result && result.__rpcError) {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: req.id, error: result.__rpcError }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        )
      }
      return new Response(JSON.stringify({ jsonrpc: '2.0', id: req.id, result }), {
        status: 200,
        headers: { 'content-type': 'application/json' },
      })
    }
    return orig(url, init)
  }
  return {
    calls,
    restore() {
      globalThis.fetch = orig
    },
  }
}

function makePoolStateMockAccount(poolId = 0, pausedLevel = 0, vkId = 0) {
  const buf = new Uint8Array(256)
  buf.set(new TextEncoder().encode('AUDQPL01'), 0)
  buf[8] = 2 // PROTOCOL_VERSION
  buf[9] = 255 // bump
  buf[10] = pausedLevel // PL_OFF_PAUSED
  const dv = new DataView(buf.buffer)
  dv.setUint32(12, poolId, true) // PL_OFF_POOL_ID
  dv.setBigUint64(16, 32n, true) // PL_OFF_ROOT_EPOCH_INTERVAL
  buf[24] = vkId // PL_OFF_VK_ID
  dv.setBigUint64(96, 1_000_000n, true) // PL_OFF_NOTE_RENT_FEE
  dv.setBigUint64(104, 120_000n, true) // PL_OFF_NF_RENT_FEE
  dv.setBigUint64(112, 6_000_000n, true) // PL_OFF_KEM_RENT_FEE
  return {
    lamports: 2_000_000,
    owner: DEFAULT_AUDREN_PROGRAM_ID_STR,
    data: [toBase64(buf), 'base64'],
  }
}

const POOL0_PDA_B58 = base58Encode(derivePoolPda(0, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
const DEFAULT_UNINIT_VAULT_GUARDS = new Set([
  base58Encode(deriveVaultGuardPda(0, WSOL_MINT_STR, DEFAULT_AUDREN_PROGRAM_ID_STR).address),
  base58Encode(deriveVaultGuardPda(0, makePubkey(177).b58, DEFAULT_AUDREN_PROGRAM_ID_STR).address),
])

function defaultAccountMock(addr, opts = {}) {
  if (opts.accounts && addr in opts.accounts) return opts.accounts[addr]
  if (addr === signer.pubkeyB58) {
    return {
      lamports: opts.payerLamports ?? 5_000_000_000,
      owner: '11111111111111111111111111111111',
      data: ['', 'base64'],
    }
  }
  if (addr === POOL0_PDA_B58) {
    return makePoolStateMockAccount(0, 0)
  }
  if (DEFAULT_UNINIT_VAULT_GUARDS.has(addr)) {
    return null
  }
  // Treat Audren page accounts as already initialized by default
  return {
    lamports: 10_000_000,
    owner: DEFAULT_AUDREN_PROGRAM_ID_STR,
    data: [toBase64(new Uint8Array(64).fill(1)), 'base64'],
  }
}

function buildStandardRpcHandler(opts = {}) {
  const slot = opts.slot ?? 500
  return (method, params) => {
    if (method === 'getGenesisHash') {
      return opts.genesisHash ?? '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d'
    }
    if (method === 'getMinimumBalanceForRentExemption') {
      const len = params[0] ?? 0
      return Math.max(890_880, (len + 128) * 6_960)
    }
    if (method === 'getEpochInfo') {
      return {
        epoch: 800,
        absoluteSlot: opts.epochAbsoluteSlot ?? slot + 20_000,
        blockHeight: opts.blockHeight ?? 10_005,
      }
    }
    if (method === 'getLatestBlockhash') {
      return {
        value: {
          blockhash: base58Encode(new Uint8Array(32).fill(33)),
          lastValidBlockHeight: 10_000,
        },
      }
    }
    if (method === 'getMultipleAccounts') {
      const addrs = params[0]
      return {
        context: { slot: opts.preSlot ?? slot },
        value: addrs.map((a) => defaultAccountMock(a, opts)),
      }
    }
    if (method === 'simulateTransaction') {
      if (opts.simErr) {
        return { context: { slot: opts.simSlot ?? slot }, value: { err: opts.simErr, logs: [], accounts: [] } }
      }
      const watch = params[1]?.accounts?.addresses ?? []
      return {
        context: { slot: opts.simSlot ?? slot },
        value: {
          err: null,
          logs: ['Program log: ok'],
          unitsConsumed: 150_000,
          accounts: watch.map((a) => {
            if (opts.postAccounts && a in opts.postAccounts) return opts.postAccounts[a]
            if (a === signer.pubkeyB58) {
              return {
                lamports: (opts.payerLamports ?? 5_000_000_000) - (opts.simCostLamports ?? 2_000_000),
                owner: '11111111111111111111111111111111',
                data: ['', 'base64'],
              }
            }
            return defaultAccountMock(a, opts)
          }),
        },
      }
    }
    if (method === 'sendTransaction') {
      if (opts.sendError) return { __rpcError: opts.sendError }
      if (opts.signature) return opts.signature
      if (typeof params?.[0] === 'string') {
        const wire = Buffer.from(params[0], 'base64')
        if (wire.length >= 65 && wire[0] === 0x81 && wire[1] >= 1) {
          const sigStart = wire.length - wire[1] * 64
          if (sigStart >= 0) return base58Encode(wire.subarray(sigStart, sigStart + 64))
        }
      }
      return base58Encode(new Uint8Array(64).fill(77))
    }
    if (method === 'getSignatureStatuses') {
      const ctxSlot = opts.statusContextSlot ?? slot + 20_000
      if (opts.confirmStatus === 'timeout') return { context: { slot: ctxSlot }, value: [null] }
      if (opts.confirmStatus === 'reverted') {
        return {
          context: { slot: ctxSlot },
          value: [{ confirmationStatus: 'confirmed', err: { InstructionError: [0, 'Custom'] }, slot: slot + 1 }],
        }
      }
      return {
        context: { slot: ctxSlot },
        value: [{ confirmationStatus: 'confirmed', err: null, slot: slot + 1 }],
      }
    }
    if (method === 'getBlockHeight') return opts.blockHeight ?? 10_005
    throw new Error(`Unhandled RPC method: ${method}`)
  }
}

test('GET /health, GET /v1/info, OPTIONS CORS, 413 body cap, unmatched routes 404, and ADMIN_TOKEN isolation', async () => {
  clearGatewayRuntimeCaches()
  const { rpc } = createSqliteGuard()
  const mock = installMockRpc(
    buildStandardRpcHandler({ genesisHash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG' }),
  )
  try {
    const env = {
      CLUSTER: 'devnet',
      RPC_URL: RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_OWNER_PUBKEY: coldFeeOwner.b58,
      CORS_EXTRA_ALLOW_HEADERS: 'payment-signature',
    }
    const ctx = makeMockExecCtx()

    // OPTIONS CORS
    const optRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', { method: 'OPTIONS' }),
      env,
      ctx,
      { guardOverride: rpc },
    )
    assert.equal(optRes.status, 204)
    const allowHeaders = optRes.headers.get('access-control-allow-headers') ?? ''
    assert.ok(allowHeaders.includes('content-type'))
    assert.ok(allowHeaders.includes('authorization'))
    assert.ok(allowHeaders.includes('x-api-key'))
    assert.ok(allowHeaders.includes('payment-signature'))

    // GET /health
    const healthRes = await handleGatewayRequest(
      new Request('https://gw.test/health'),
      env,
      ctx,
      { guardOverride: rpc },
    )
    assert.equal(healthRes.status, 200)
    const health = await healthRes.json()
    assert.equal(health.spec, 'audren-gateway/v1')
    assert.equal(health.cluster, 'devnet')
    assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff')

    // GET /v1/info exposes feeOwner and strictly balanceSol: null
    const infoRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/info'),
      env,
      ctx,
      { guardOverride: rpc },
    )
    assert.equal(infoRes.status, 200)
    const info = await infoRes.json()
    assert.equal(info.balanceSol, null)
    assert.equal(info.feeOwner, coldFeeOwner.b58)
    assert.equal(info.relayerPubkey, signer.pubkeyB58)

    // Cluster mismatch -> 400 CLUSTER_MISMATCH
    const badCluster = await handleGatewayRequest(
      new Request('https://gw.test/v1/info?cluster=mainnet'),
      env,
      ctx,
      { guardOverride: rpc },
    )
    assert.equal(badCluster.status, 400)
    assert.equal((await badCluster.json()).code, 'CLUSTER_MISMATCH')

    // 413 PAYLOAD_TOO_LARGE before JSON parsing
    const bigRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        body: 'x'.repeat(33_000),
      }),
      env,
      ctx,
      { guardOverride: rpc },
    )
    assert.equal(bigRes.status, 413)
    assert.equal((await bigRes.json()).code, 'PAYLOAD_TOO_LARGE')

    // Non-gateway paths always return 404 NOT_FOUND
    for (const nonGatewayPath of ['/v1/swap/quote', '/v1/aggregators', '/v1/checkpoint']) {
      const notFoundRes = await handleGatewayRequest(
        new Request(`https://gw.test${nonGatewayPath}`),
        env,
        ctx,
        { guardOverride: rpc },
      )
      assert.equal(notFoundRes.status, 404)
      assert.equal((await notFoundRes.json()).code, 'NOT_FOUND')
    }

    // /v1/stats returns 404 when ADMIN_TOKEN unset, 401 on wrong token, 200 on valid token
    const stats404 = await handleGatewayRequest(
      new Request('https://gw.test/v1/stats'),
      env,
      ctx,
      { guardOverride: rpc },
    )
    assert.equal(stats404.status, 404)

    const envAdmin = { ...env, ADMIN_TOKEN: 'super-secret-admin' }
    const stats401 = await handleGatewayRequest(
      new Request('https://gw.test/v1/stats', { headers: { authorization: 'Bearer wrong' } }),
      envAdmin,
      ctx,
      { guardOverride: rpc },
    )
    assert.equal(stats401.status, 401)

    const stats200 = await handleGatewayRequest(
      new Request('https://gw.test/v1/stats', {
        headers: { authorization: 'Bearer super-secret-admin' },
      }),
      envAdmin,
      ctx,
      { guardOverride: rpc },
    )
    assert.equal(stats200.status, 200)
    assert.equal((await stats200.json()).ok, true)
  } finally {
    mock.restore()
  }
})

test('POST /v1/relay/submit confirmed 200, cold FEE_OWNER_PUBKEY onchain fee check, and anti-oracle SPL owner screening', async () => {
  clearGatewayRuntimeCaches()
  clearScreeningCache()
  const { rpc } = createSqliteGuard()

  // 1. Confirmed 200 on free mode private Transact
  let mock = installMockRpc(buildStandardRpcHandler({ genesisHash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG' }))
  try {
    const env = {
      CLUSTER: 'devnet',
      RPC_URL: RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_MODEL: 'free',
    }
    const payload = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 31 })
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.1' },
        body: JSON.stringify({ cluster: 'devnet', ...payload }),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc, getClientIp: (req) => req.headers.get('cf-connecting-ip') ?? 'unknown' },
    )
    assert.equal(res.status, 200)
    const body = await res.json()
    assert.equal(body.status, 'confirmed')
    assert.equal(body.relayerPubkey, signer.pubkeyB58)
  } finally {
    mock.restore()
  }

  // 2. SPL recipient token account whose real `owner` is sanctioned triggers opaque 403 POLICY_DENIED
  const sanctionedWallet = makePubkey(210).b58
  const recipientAta = base58Encode(
    deriveAta(base58Decode(sanctionedWallet), base58Decode(CLASSIC_TOKEN_PROGRAM_ID_STR), base58Decode(WSOL_MINT_STR)),
  )
  const splBytes = makeSplTokenAccountBytes({
    mintB58: WSOL_MINT_STR,
    ownerB58: sanctionedWallet,
    amount: 5_000_000n,
  })
  const screenSeed = new Uint8Array(32).fill(9)
  const screenPubHex = toHex(ed25519.getPublicKey(screenSeed))
  const nowSec = Math.floor(Date.now() / 1000)
  const snapPayload = {
    schema: SCREENING_SCHEMA,
    version: 1,
    updatedAt: nowSec - 10,
    verifiedAt: nowSec - 5,
    sources: ['ofac-sdn'],
    addresses: [sanctionedWallet],
  }
  const snapJson = JSON.stringify({
    ...snapPayload,
    signatureHex: toHex(ed25519.sign(canonicalScreeningSigningBytes(snapPayload), screenSeed)),
  })

  mock = installMockRpc(
    buildStandardRpcHandler({
      accounts: {
        [recipientAta]: {
          lamports: 2_039_280,
          owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
          data: [toBase64(splBytes), 'base64'],
        },
      },
      postAccounts: {
        [recipientAta]: {
          lamports: 2_039_280,
          owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
          data: [toBase64(splBytes), 'base64'],
        },
      },
    }),
  )
  try {
    const env = {
      CLUSTER: 'devnet',
      RPC_URL: RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_MODEL: 'free',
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
    const withdrawPayload = makeValidTransactPayload({
      payerB58: signer.pubkeyB58,
      nf0Byte: 32,
      outputMask: 0,
      assetMode: ASSET_MODE_PUBLIC,
      flags: 0,
      publicAmountOut: 1_000_000n,
      relayerFee: 0n,
      recipientAccountB58: recipientAta,
    })
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.2' },
        body: JSON.stringify(withdrawPayload),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc, getClientIp: (req) => req.headers.get('cf-connecting-ip') ?? 'unknown' },
    )
    assert.equal(res.status, 403)
    const body = await res.json()
    assert.equal(body.code, 'POLICY_DENIED')
    assert.equal(body.error, 'Request denied by operator policy.')
  } finally {
    mock.restore()
  }

  // 3. Core force-normalizes leaky custom onBeforeBroadcast 403 messages into opaque 403 POLICY_DENIED
  mock = installMockRpc(buildStandardRpcHandler())
  try {
    const env = {
      CLUSTER: 'devnet',
      RPC_URL: RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_MODEL: 'free',
    }
    const payload = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 33 })
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.3' },
        body: JSON.stringify(payload),
      }),
      env,
      makeMockExecCtx(),
      {
        guardOverride: rpc,
        getClientIp: (req) => req.headers.get('cf-connecting-ip') ?? 'unknown',
        extraHooks: [
          {
            onBeforeBroadcast() {
              return {
                allow: false,
                status: 403,
                code: 'LEAKY_OFAC_MATCH',
                error: 'Secret matched wallet XYZ on SDN list!',
              }
            },
          },
        ],
      },
    )
    assert.equal(res.status, 403)
    const body = await res.json()
    assert.equal(body.code, 'POLICY_DENIED')
    assert.equal(body.error, 'Request denied by operator policy.')
  } finally {
    mock.restore()
  }

  // 4. Onchain mode verifies cold FEE_OWNER_PUBKEY native SOL delta and rejects 402 when insufficient
  mock = installMockRpc(
    buildStandardRpcHandler({
      accounts: {
        [coldFeeOwner.b58]: { lamports: 1_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] },
      },
      postAccounts: {
        [coldFeeOwner.b58]: { lamports: 4_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] },
      },
    }),
  )
  try {
    const env = {
      CLUSTER: 'devnet',
      RPC_URL: RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_MODEL: 'onchain',
      FEE_OWNER_PUBKEY: coldFeeOwner.b58,
      FEE_SCHEDULE_JSON: JSON.stringify({
        [WSOL_MINT_STR]: { minFeeBaseUnits: '2500000', costMultiplierBps: 11000 },
      }),
    }
    const okWithdraw = makeValidTransactPayload({
      payerB58: signer.pubkeyB58,
      nf0Byte: 34,
      outputMask: 0,
      assetMode: ASSET_MODE_PUBLIC,
      flags: WITHDRAW_FLAG_UNWRAP_WSOL,
      publicAmountOut: 100_000_000n,
      relayerFee: 3_000_000n,
      feeRecipientB58: coldFeeOwner.b58,
    })
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.4' },
        body: JSON.stringify(okWithdraw),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc, getClientIp: (req) => req.headers.get('cf-connecting-ip') ?? 'unknown' },
    )
    assert.equal(res.status, 200)
    assert.equal((await res.json()).feeMode, 'self_paying')
  } finally {
    mock.restore()
  }
})

test('Slot skew returns 503 SLOT_SKEW, revert returns 422 TRANSACTION_REVERTED, and reconcile makes 0 RPC calls when idle', async () => {
  clearGatewayRuntimeCaches()
  const { rpc } = createSqliteGuard()

  // Reconcile makes ZERO RPC calls when pending_broadcasts is empty
  let mock = installMockRpc(buildStandardRpcHandler())
  try {
    const cfg = loadGatewayConfig({ CLUSTER: 'devnet', RPC_URL })
    const summary = await reconcilePendingBroadcasts(cfg, rpc)
    assert.equal(summary.checked, 0)
    assert.equal(mock.calls.length, 0)
  } finally {
    mock.restore()
  }

  // Slot skew -> 503 SLOT_SKEW
  mock = installMockRpc(
    buildStandardRpcHandler({
      genesisHash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
      preSlot: 100,
      simSlot: 101,
    }),
  )
  try {
    const env = {
      CLUSTER: 'devnet',
      RPC_URL: RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_MODEL: 'free',
    }
    const payload = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 41 })
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.5' },
        body: JSON.stringify(payload),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(res.status, 503)
    assert.equal((await res.json()).code, 'SLOT_SKEW')
  } finally {
    mock.restore()
  }

  // On-chain revert -> 422 TRANSACTION_REVERTED with signature
  mock = installMockRpc(
    buildStandardRpcHandler({
      confirmStatus: 'reverted',
      genesisHash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
    }),
  )
  try {
    const env = {
      CLUSTER: 'devnet',
      RPC_URL: RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_MODEL: 'free',
    }
    const payload = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 42 })
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.6' },
        body: JSON.stringify(payload),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(res.status, 422)
    const body = await res.json()
    assert.equal(body.code, 'TRANSACTION_REVERTED')
    assert.ok(body.signature)
  } finally {
    mock.restore()
  }

  // Fee quote with targetProgramId triggers tiered-toll hook & admin refill unwraps WSOL
  const wsolAta = makeClassicWsolAtaB58(signer.pubkeyB58)
  const wsolBytes = makeSplTokenAccountBytes({
    mintB58: WSOL_MINT_STR,
    ownerB58: signer.pubkeyB58,
    amount: 20_000_000n,
  })
  mock = installMockRpc(
    buildStandardRpcHandler({
      payerLamports: 30_000_000,
      accounts: {
        [wsolAta]: {
          lamports: 22_039_280,
          owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
          data: [toBase64(wsolBytes), 'base64'],
        },
      },
      postAccounts: {
        [signer.pubkeyB58]: {
          lamports: 49_994_000,
          owner: '11111111111111111111111111111111',
          data: ['', 'base64'],
        },
      },
    }),
  )
  try {
    const partnerProg = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4'
    const env = {
      CLUSTER: 'devnet',
      RPC_URL: RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_MODEL: 'onchain',
      ADMIN_TOKEN: 'refill-secret',
      FEE_SCHEDULE_JSON: JSON.stringify({
        [WSOL_MINT_STR]: { minFeeBaseUnits: '1000000', bps: 25 },
      }),
    }
    const qRes = await handleGatewayRequest(
      new Request(
        `https://gw.test/v1/fee-quote?op=exec_escrow&mint=${WSOL_MINT_STR}&amount=1000000000&targetProgramId=${partnerProg}`,
      ),
      env,
      makeMockExecCtx(),
      {
        guardOverride: rpc,
        extraHooks: [createTieredTollHook({ partnerRouterProgramIds: [partnerProg] })],
      },
    )
    assert.equal(qRes.status, 200)
    const qBody = await qRes.json()
    assert.equal(qBody.feeBps, 0)

    const refillRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/admin/refill', {
        method: 'POST',
        headers: { authorization: 'Bearer refill-secret' },
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(refillRes.status, 200)
    const rBody = await refillRes.json()
    assert.equal(rBody.results[0].action, 'unwrapped')
  } finally {
    mock.restore()
  }
})

test('Security regressions: recipient ATA siphon blocked in free mode, hybrid junk-mint blocked, invalid config fails closed 503', async () => {
  clearGatewayRuntimeCaches()
  const { rpc } = createSqliteGuard()

  // 1. Invalid FEE_OWNER_PUBKEY fails closed 503 POLICY_ERROR
  const badCfgRes = await handleGatewayRequest(
    new Request('https://gw.test/v1/info'),
    {
      CLUSTER: 'devnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_OWNER_PUBKEY: 'not-a-valid-pubkey',
    },
    makeMockExecCtx(),
    { guardOverride: rpc },
  )
  assert.equal(badCfgRes.status, 503)
  assert.equal((await badCfgRes.json()).code, 'POLICY_ERROR')

  // 2. Withdraw recipient setupAta blocked with 402 FEE_REQUIRED in free mode (prevents liquid SOL close-account siphon)
  const recipOwner = makePubkey(144)
  const recipAta = base58Encode(
    deriveAta(recipOwner.bytes, base58Decode(CLASSIC_TOKEN_PROGRAM_ID_STR), base58Decode(WSOL_MINT_STR)),
  )
  const mock = installMockRpc(
    buildStandardRpcHandler({
      genesisHash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
      accounts: {
        [recipAta]: null,
      },
    }),
  )
  try {
    const envFree = {
      CLUSTER: 'devnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_MODEL: 'free',
    }
    const withdrawWithSetup = makeValidTransactPayload({
      payerB58: signer.pubkeyB58,
      nf0Byte: 71,
      outputMask: 0,
      assetMode: ASSET_MODE_PUBLIC,
      flags: 0,
      publicAmountOut: 1_000n,
      relayerFee: 0n,
      recipientAccountB58: recipAta,
    })
    const siphonRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.88' },
        body: JSON.stringify({
          ...withdrawWithSetup,
          setupAtas: [
            { owner: recipOwner.b58, mint: WSOL_MINT_STR, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID_STR },
          ],
        }),
      }),
      envFree,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(siphonRes.status, 402)
    assert.equal((await siphonRes.json()).code, 'FEE_REQUIRED')

    // 3. Hybrid mode without onboarding subsidy rejects unpaid transfer (no silent fallthrough)
    const envHybrid = {
      CLUSTER: 'devnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_MODEL: 'hybrid',
      ALLOW_PUBLIC_ONBOARDING_SUBSIDY: 'false',
      FEE_SCHEDULE_JSON: JSON.stringify({ [WSOL_MINT_STR]: { minFeeBaseUnits: '2000000' } }),
    }
    const unpaidTransfer = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 72 })
    const hybridRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.89' },
        body: JSON.stringify(unpaidTransfer),
      }),
      envHybrid,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(hybridRes.status, 402)
    assert.equal((await hybridRes.json()).code, 'FEE_REQUIRED')

    // 4. Operator typos in CLUSTER / FEE_MODEL / AUTH_MODE / FEE_SCHEDULE_JSON / PROGRAM_ID / ALLOWED_POOL_IDS / JWT_JWKS_URL / AUDITED_SWAP_ROUTER_PROGRAMS / PRICE_FEED_URL / bps>maxFeeBps fail closed 503 POLICY_ERROR
    for (const badPatch of [
      { CLUSTER: 'mainnet-beta' },
      { FEE_MODEL: 'on-chain' },
      { AUTH_MODE: 'api-key' },
      { FEE_SCHEDULE_JSON: '{bad-json' },
      { FEE_SCHEDULE_JSON: JSON.stringify({ 'not-a-mint': { minFeeBaseUnits: '1' } }) },
      { PROGRAM_ID: 'not-a-pubkey' },
      { ALLOWED_POOL_IDS: 'pool-zero' },
      { AUDITED_SWAP_ROUTER_PROGRAMS: 'not-a-valid-router' },
      { PRICE_FEED_URL: 'http://127.0.0.1:8080/prices' },
      { ALLOWED_PRE_IX_RULES_JSON: '{bad-json' },
      { RELAYER_FVK_JSON: '{bad-fvk' },
      { AUTH_MODE: 'jwt', JWT_JWKS_URL: 'https://<your-idp>/.well-known/jwks.json' },
      { FEE_SCHEDULE_JSON: JSON.stringify({ [WSOL_MINT_STR]: { bps: 500, maxFeeBps: 450 } }) },
    ]) {
      const badRes = await handleGatewayRequest(
        new Request('https://gw.test/v1/info'),
        { ...envFree, ...badPatch },
        makeMockExecCtx(),
        { guardOverride: rpc },
      )
      assert.equal(badRes.status, 503)
      assert.equal((await badRes.json()).code, 'POLICY_ERROR')
    }

    // 5. P1-8: /v1/fee-quote strictly rejects u64::MAX overflow amount & invalid outputCount/missingAtaCount/extraAtaMints
    for (const badQuery of [
      'op=withdraw&amount=18446744073709551616',
      'op=withdraw&outputCount=abc',
      'op=withdraw&outputCount=9',
      'op=withdraw&missingAtaCount=-1',
      'op=withdraw&extraAtaMints=not-a-valid-mint',
    ]) {
      const fqBad = await handleGatewayRequest(
        new Request(`https://gw.test/v1/fee-quote?${badQuery}`),
        envFree,
        makeMockExecCtx(),
        { guardOverride: rpc },
      )
      assert.equal(fqBad.status, 400, `expected 400 for ${badQuery}`)
      assert.equal((await fqBad.json()).code, 'INVALID_REQUEST')
    }
  } finally {
    mock.restore()
  }
})

test('Security & parity invariants: zero-seed rejection, Devnet USDC freeze trust, batch toll scaling, CORS expose-headers, unwrapWsol mint guard, exempt budget & maxFeeBps', async () => {
  // 1. All-zero 32-byte placeholder seed MUST be rejected by loadRelayerSigners
  const zeroSeedB64 = toBase64(new Uint8Array(32))
  assert.equal(loadRelayerSigners({ RELAYER_SECRETS_JSON: JSON.stringify([zeroSeedB64]) }).length, 0)

  // 2. Cluster-aware trusted FreezeAuthority mints: Devnet USDC trusted ONLY on devnet
  const devnetUsdc = '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU'
  assert.equal(getTrustedFreezeAuthorityMints('devnet').has(devnetUsdc), true)
  assert.equal(getTrustedFreezeAuthorityMints('mainnet').has(devnetUsdc), false)

  // 3. Zero-floor non-WSOL mint without PRICE_FEED_URL is NOT advertised in acceptedFeeMints
  const zeroUsdcCfg = loadGatewayConfig({
    CLUSTER: 'mainnet',
    FEE_MODEL: 'onchain',
    FEE_SCHEDULE_JSON: JSON.stringify({
      EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v: { minFeeBaseUnits: '0', bps: 25 },
    }),
  })
  assert.equal(zeroUsdcCfg.acceptedFeeMints.has('EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'), false)

  // 4. Multi-instruction private batch scales commercial minFeeBaseUnits & flatTollBaseUnits by instructionCount
  const batchCfg = loadGatewayConfig({
    CLUSTER: 'mainnet',
    FEE_MODEL: 'onchain',
    FEE_SCHEDULE_JSON: JSON.stringify({
      [WSOL_MINT_STR]: { minFeeBaseUnits: '2000000', flatTollBaseUnits: '500000', costMultiplierBps: 11000 },
    }),
  })
  const q1 = computeFeeQuoteDraft({
    cfg: batchCfg,
    op: 'transfer',
    feeMint: WSOL_MINT_STR,
    feeDecimals: 9,
    basisAmount: null,
    estimatedCostLamports: 1_000_000n,
    missingAtaCount: 0,
    instructionCount: 1,
    feeExempt: false,
    mintSafeForSelfPay: true,
    hasShieldedFvk: true,
    callerOverride: null,
    solPriceUsd: null,
    feeTokenPriceUsd: null,
  })
  const q4 = computeFeeQuoteDraft({
    cfg: batchCfg,
    op: 'transfer',
    feeMint: WSOL_MINT_STR,
    feeDecimals: 9,
    basisAmount: null,
    estimatedCostLamports: 1_000_000n,
    missingAtaCount: 0,
    instructionCount: 4,
    feeExempt: false,
    mintSafeForSelfPay: true,
    hasShieldedFvk: true,
    callerOverride: null,
    solPriceUsd: null,
    feeTokenPriceUsd: null,
  })
  assert.equal(q1.ok, true)
  assert.equal(q4.ok, true)
  if (q1.ok && q4.ok) {
    assert.equal(q1.draft.requiredNetUnits, 2_500_000n)
    assert.equal(q4.draft.requiredNetUnits, 10_000_000n)
  }

  // 5. CORS exposes retry-after, www-authenticate, payment-required; unwrapWsol rejects non-WSOL mint; fee-quote returns maxFeeBps
  clearGatewayRuntimeCaches()
  const { rpc } = createSqliteGuard()
  const mock = installMockRpc(
    buildStandardRpcHandler({ genesisHash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG' }),
  )
  try {
    const env = {
      CLUSTER: 'devnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_MODEL: 'onchain',
      FEE_SCHEDULE_JSON: JSON.stringify({
        [WSOL_MINT_STR]: { minFeeBaseUnits: '2000000', bps: 25, maxFeeBps: 450 },
      }),
    }
    const optRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', { method: 'OPTIONS' }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    const exposed = (optRes.headers.get('access-control-expose-headers') ?? '').toLowerCase()
    assert.ok(exposed.includes('payment-required'))
    assert.ok(exposed.includes('www-authenticate'))

    const badUnwrap = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=withdraw&unwrapWsol=true&mint=${devnetUsdc}`),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(badUnwrap.status, 400)
    assert.equal((await badUnwrap.json()).code, 'INVALID_REQUEST')

    const okQuote = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=withdraw&mint=${WSOL_MINT_STR}&amount=1000000000`),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(okQuote.status, 200)
    assert.equal((await okQuote.json()).maxFeeBps, 450)
  } finally {
    mock.restore()
  }

  // 6. Fee-exempt reservations use kind=2 (never pollute hasActiveSelfPay) and respect maxDailyExemptLamports
  const { rpc: guardRpc } = createSqliteGuard()
  const b1 = await guardRpc.begin({ clientIp: '198.51.100.77', nullifiers: ['aa'.repeat(32)] })
  assert.equal(b1.allowed, true)
  const exAuth = await guardRpc.authorizeSpend({
    ipHash: b1.ipHash,
    opKind: 'transfer',
    nullifiers: ['aa'.repeat(32)],
    lockOwner: b1.lockOwner,
    sponsoredLamports: 0,
    exemptLamports: 6_000_000,
    selfPaying: false,
    feeExempt: true,
    limits: {
      maxDailySponsoredLamports: 50_000_000,
      maxDailyExemptLamports: 10_000_000,
      ipMaxSponsoredPerHour: 10,
      ipMaxSponsoredPerDay: 20,
      ipCooldownSec: 0,
      selfPayPerIpPer10m: 40,
    },
  })
  assert.equal(exAuth.allowed, true)
  // Concurrent request from same backend IP MUST NOT see hasActiveSelfPay=true
  const b2 = await guardRpc.begin({ clientIp: '198.51.100.77', nullifiers: ['bb'.repeat(32)] })
  assert.equal(b2.allowed, true)
  assert.equal(b2.hasActiveSelfPay, false)
  // Second exempt spend exceeding 10M daily cap MUST be denied 429 RATE_LIMITED
  const exDenied = await guardRpc.authorizeSpend({
    ipHash: b2.ipHash,
    opKind: 'transfer',
    nullifiers: ['bb'.repeat(32)],
    lockOwner: b2.lockOwner,
    sponsoredLamports: 0,
    exemptLamports: 6_000_000,
    selfPaying: false,
    feeExempt: true,
    limits: {
      maxDailySponsoredLamports: 50_000_000,
      maxDailyExemptLamports: 10_000_000,
      ipMaxSponsoredPerHour: 10,
      ipMaxSponsoredPerDay: 20,
      ipCooldownSec: 0,
      selfPayPerIpPer10m: 40,
    },
  })
  assert.equal(exDenied.allowed, false)
  assert.equal(exDenied.status, 429)

  // 6b. MAX_DAILY_EXEMPT_SOL=0 (maxDailyExemptLamports=0) acts as a 0-SOL kill switch, not unlimited
  const bZero = await guardRpc.begin({ clientIp: '198.51.100.78', nullifiers: ['cc'.repeat(32)] })
  assert.equal(bZero.allowed, true)
  const exZeroDenied = await guardRpc.authorizeSpend({
    ipHash: bZero.ipHash,
    opKind: 'transfer',
    nullifiers: ['cc'.repeat(32)],
    lockOwner: bZero.lockOwner,
    sponsoredLamports: 0,
    exemptLamports: 5_000,
    selfPaying: false,
    feeExempt: true,
    limits: {
      maxDailySponsoredLamports: 50_000_000,
      maxDailyExemptLamports: 0,
      ipMaxSponsoredPerHour: 10,
      ipMaxSponsoredPerDay: 20,
      ipCooldownSec: 0,
      selfPayPerIpPer10m: 40,
    },
  })
  assert.equal(exZeroDenied.allowed, false)
  assert.equal(exZeroDenied.status, 429)

  // 6c. 202 sent_unconfirmed exempt broadcasts persist and commit exemptLamports on settlePendingBroadcast
  await guardRpc.recordPendingBroadcast({
    signature: 'ExemptPendingSig111111111111111111111111111111',
    payerPubkey: signer.pubkeyB58,
    ipHash: b1.ipHash,
    opKind: 'transfer',
    selfPaying: false,
    feeExempt: true,
    sponsoredLamports: 0,
    exemptLamports: 6_000_000,
    burnedFeeLamports: 5_000,
    lastValidBlockHeight: 50_000,
    reservationId: exAuth.reservationId,
    nullifiers: ['aa'.repeat(32)],
    lockOwner: b1.lockOwner,
  })
  const settled = await guardRpc.settlePendingBroadcast({
    signature: 'ExemptPendingSig111111111111111111111111111111',
    outcome: 'confirmed',
  })
  assert.equal(settled, true)
  // Now 6M is committed in daily_spend.exempt_lamports, so another 5M against a 10M cap MUST be denied
  const b3 = await guardRpc.begin({ clientIp: '198.51.100.79', nullifiers: ['dd'.repeat(32)] })
  const exAfterSettle = await guardRpc.authorizeSpend({
    ipHash: b3.ipHash,
    opKind: 'transfer',
    nullifiers: ['dd'.repeat(32)],
    lockOwner: b3.lockOwner,
    sponsoredLamports: 0,
    exemptLamports: 5_000_000,
    selfPaying: false,
    feeExempt: true,
    limits: {
      maxDailySponsoredLamports: 50_000_000,
      maxDailyExemptLamports: 10_000_000,
      ipMaxSponsoredPerHour: 10,
      ipMaxSponsoredPerDay: 20,
      ipCooldownSec: 0,
      selfPayPerIpPer10m: 40,
    },
  })
  assert.equal(exAfterSettle.allowed, false)
  assert.equal(exAfterSettle.status, 429)

  // 7. Cloudflare Workers (`workerd`) throws synchronously on `redirect: 'error'` — enforce zero occurrences in cloudflare/src
  const { readdirSync, readFileSync } = await import('node:fs')
  const { join } = await import('node:path')
  const scanDir = (dir) => {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, ent.name)
      if (ent.isDirectory()) {
        scanDir(full)
      } else if (ent.name.endsWith('.ts')) {
        const src = readFileSync(full, 'utf8')
        assert.equal(
          /redirect\s*:\s*['"]error['"]/.test(src),
          false,
          `${full} must use redirect: 'manual' (Cloudflare workerd throws on redirect: 'error')`,
        )
      }
    }
  }
  scanDir(new URL('../src', import.meta.url).pathname)
})

test('Hybrid micro-subsidy evaluates accepted output mint on zero-fee ExecViaEscrow (e.g. JitoSOL->WSOL) without whale bypass', async () => {
  clearGatewayRuntimeCaches()
  const { rpc } = createSqliteGuard()
  const nonFeeInputMint = makePubkey(177).b58 // e.g. JitoSOL / cUSDC / kPrimeUSDC
  const vaultAuth = deriveVaultAuthPda(0, DEFAULT_AUDREN_PROGRAM_ID_STR).address
  const vaultOutWsolAta = base58Encode(
    deriveAta(vaultAuth, base58Decode(CLASSIC_TOKEN_PROGRAM_ID_STR), base58Decode(WSOL_MINT_STR)),
  )
  const hybridEnv = {
    CLUSTER: 'mainnet',
    RPC_URL: RPC_URL,
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
    FEE_MODEL: 'hybrid',
    ALLOW_MICRO_SUBSIDY: 'true',
    FEE_SCHEDULE_JSON: JSON.stringify({
      [WSOL_MINT_STR]: {
        minFeeBaseUnits: '2000000',
        flatTollBaseUnits: '0',
        bps: 25,
        maxFeeBps: 450,
        costMultiplierBps: 11500,
      },
    }),
  }

  // 1. Micro swap (0.0197 WSOL output, below 4.5% floor threshold) -> sponsored 200
  const preVaultBytes = makeSplTokenAccountBytes({
    mintB58: WSOL_MINT_STR,
    ownerB58: base58Encode(vaultAuth),
    amount: 100_000_000n,
  })
  const postMicroVaultBytes = makeSplTokenAccountBytes({
    mintB58: WSOL_MINT_STR,
    ownerB58: base58Encode(vaultAuth),
    amount: 119_700_000n, // +0.0197 WSOL
  })
  let mock = installMockRpc(
    buildStandardRpcHandler({
      accounts: {
        [vaultOutWsolAta]: {
          lamports: 2_039_280,
          owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
          data: [toBase64(preVaultBytes), 'base64'],
        },
      },
      postAccounts: {
        [vaultOutWsolAta]: {
          lamports: 2_039_280,
          owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
          data: [toBase64(postMicroVaultBytes), 'base64'],
        },
      },
    }),
  )
  try {
    const payload = makeValidExecEscrowPayload({
      payerB58: signer.pubkeyB58,
      nf0Byte: 71,
      mintInB58: nonFeeInputMint,
      mintOutB58: WSOL_MINT_STR,
      amountIn: 15_000_000n,
      minAmountOut: 19_500_000n,
      relayerFee: 0n,
      feeOnOutput: false,
    })
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.81' },
        body: JSON.stringify({ cluster: 'mainnet', ...payload }),
      }),
      hybridEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(res.status, 200)
    const body = await res.json()
    assert.equal(body.feeMode, 'sponsored')
    assert.equal(body.status, 'confirmed')
  } finally {
    mock.restore()
  }

  // 2. Whale swap (10 WSOL simulated output, even with spoofed minAmountOut=1) -> rejected 402 FEE_REQUIRED
  const postWhaleVaultBytes = makeSplTokenAccountBytes({
    mintB58: WSOL_MINT_STR,
    ownerB58: base58Encode(vaultAuth),
    amount: 10_100_000_000n, // +10 WSOL
  })
  mock = installMockRpc(
    buildStandardRpcHandler({
      accounts: {
        [vaultOutWsolAta]: {
          lamports: 2_039_280,
          owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
          data: [toBase64(preVaultBytes), 'base64'],
        },
      },
      postAccounts: {
        [vaultOutWsolAta]: {
          lamports: 2_039_280,
          owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
          data: [toBase64(postWhaleVaultBytes), 'base64'],
        },
      },
    }),
  )
  try {
    const payload = makeValidExecEscrowPayload({
      payerB58: signer.pubkeyB58,
      nf0Byte: 72,
      mintInB58: nonFeeInputMint,
      mintOutB58: WSOL_MINT_STR,
      amountIn: 8_000_000_000n,
      minAmountOut: 1n,
      relayerFee: 0n,
      feeOnOutput: false,
    })
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.82' },
        body: JSON.stringify({ cluster: 'mainnet', ...payload }),
      }),
      hybridEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(res.status, 402)
    const body = await res.json()
    assert.equal(body.code, 'FEE_REQUIRED')
  } finally {
    mock.restore()
  }
})

test('Security hardening: auto-CORS for Mode 3 holdings gate, dust-prefunded withdraw ATA siphon blocked, 502 SIMULATION_INCOMPLETE, and processed-revert safety', async () => {
  clearGatewayRuntimeCaches()
  const { rpc } = createSqliteGuard()

  // 1. OPTIONS auto-exposes x-audren-holdings-proof whenever a holdingsGateInfo hook is registered
  const optRes = await handleGatewayRequest(
    new Request('https://gw.test/v1/relay/submit', { method: 'OPTIONS' }),
    {
      CLUSTER: 'mainnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
    },
    makeMockExecCtx(),
    {
      guardOverride: rpc,
      extraHooks: [
        {
          holdingsGateInfo: {
            mode: 'sponsor_if_proven',
            mint: WSOL_MINT_STR,
            minThreshold: '1000000',
            verifierDomain: 'gw.test',
            poolId: 0,
            requireExpiry: true,
            challengeBucketSec: 3600,
            grantFeeExempt: true,
            tierLabel: 'vip',
          },
        },
      ],
    },
  )
  assert.equal(optRes.status, 204)
  assert.ok(
    (optRes.headers.get('access-control-allow-headers') ?? '').includes('x-audren-holdings-proof'),
    'OPTIONS must automatically allow x-audren-holdings-proof when holdingsGateInfo is active',
  )

  // 2. Dust-prefunded withdraw_recipient ATA siphon attack blocked by deterministic cost floor
  // Attacker pre-funds uninitialized ATA (System-owned, 0 bytes) with 2,039,280 lamports so simulation
  // debits only ~900k lamports, pays 1,500,000 lamports fee (< full ATA+NF floor ~3M), hoping to reclaim
  // dust before broadcast. Deterministic floor with existingLamports=0n rejects 402 INSUFFICIENT_FEE.
  const attackerOwner = base58Encode(new Uint8Array(32).fill(0x91))
  const recipientAtaBytes = deriveAta(
    base58Decode(attackerOwner),
    base58Decode(CLASSIC_TOKEN_PROGRAM_ID_STR),
    base58Decode(WSOL_MINT_STR),
  )
  const recipientAtaB58 = base58Encode(recipientAtaBytes)
  const relayerWsolAta = base58Encode(
    deriveAta(signer.pubkey, base58Decode(CLASSIC_TOKEN_PROGRAM_ID_STR), base58Decode(WSOL_MINT_STR)),
  )
  const preFeeAtaBytes = makeSplTokenAccountBytes({
    mintB58: WSOL_MINT_STR,
    ownerB58: signer.pubkeyB58,
    amount: 0n,
  })
  const postFeeAtaBytes = makeSplTokenAccountBytes({
    mintB58: WSOL_MINT_STR,
    ownerB58: signer.pubkeyB58,
    amount: 1_500_000n,
  })
  let mock = installMockRpc(
    buildStandardRpcHandler({
      simCostLamports: 950_000, // simulates dust pre-funding hiding ATA rent
      accounts: {
        [recipientAtaB58]: {
          lamports: 2_039_280,
          owner: '11111111111111111111111111111111',
          data: ['', 'base64'],
        },
        [relayerWsolAta]: {
          lamports: 2_039_280,
          owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
          data: [toBase64(preFeeAtaBytes), 'base64'],
        },
      },
      postAccounts: {
        [relayerWsolAta]: {
          lamports: 2_039_280,
          owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
          data: [toBase64(postFeeAtaBytes), 'base64'],
        },
      },
    }),
  )
  try {
    const withdrawPayload = makeValidTransactPayload({
      payerB58: signer.pubkeyB58,
      assetMode: ASSET_MODE_PUBLIC,
      outputMask: 0,
      nf0Byte: 93,
      mintB58: WSOL_MINT_STR,
      recipientAccountB58: recipientAtaB58,
      feeRecipientB58: relayerWsolAta,
      publicAmountOut: 1_000_000_000n,
      relayerFee: 1_500_000n,
    })
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.91' },
        body: JSON.stringify({
          cluster: 'mainnet',
          ...withdrawPayload,
          setupAtas: [
            { owner: attackerOwner, mint: WSOL_MINT_STR, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID_STR },
          ],
        }),
      }),
      {
        CLUSTER: 'mainnet',
        RPC_URL,
        RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
        FEE_MODEL: 'onchain',
      },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    const body = await res.json()
    assert.equal(res.status, 402, JSON.stringify(body))
    assert.equal(body.code, 'INSUFFICIENT_FEE')
  } finally {
    mock.restore()
  }

  // 3. Missing post-simulation payer account fails closed with 502 SIMULATION_INCOMPLETE
  mock = installMockRpc(
    buildStandardRpcHandler({
      genesisHash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
      postAccounts: {
        [signer.pubkeyB58]: null,
      },
    }),
  )
  try {
    const privPayload = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 94 })
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.92' },
        body: JSON.stringify({ cluster: 'devnet', ...privPayload }),
      }),
      {
        CLUSTER: 'devnet',
        RPC_URL,
        RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
        FEE_MODEL: 'free',
      },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(res.status, 502)
    const body = await res.json()
    assert.equal(body.code, 'SIMULATION_INCOMPLETE')
  } finally {
    mock.restore()
  }
})

test('Zero-friction Mainnet starter defaults, multi-format RELAYER_SECRETS_JSON & GET / root discovery', async () => {
  const s1 = makeSigner(7)
  const s2 = makeSigner(8)
  const keypair64 = new Uint8Array(64)
  keypair64.set(s1.secret32, 0)
  keypair64.set(s1.pubkey, 32)
  const keypair64B64 = toBase64(keypair64)
  const keypair64B58 = base58Encode(keypair64)
  const seed32B58 = base58Encode(s1.secret32)
  const keypair64Nums = Array.from(keypair64)
  const s2Keypair64 = new Uint8Array(64)
  s2Keypair64.set(s2.secret32, 0)
  s2Keypair64.set(s2.pubkey, 32)

  // 1. All 4 safe Solana hot-payer key formats parse cleanly with zero configErrors
  const validInputs = [
    JSON.stringify([s1.secretB64]),
    JSON.stringify([keypair64B64]),
    JSON.stringify([keypair64B58]),
    JSON.stringify(keypair64Nums),
    JSON.stringify([keypair64Nums, Array.from(s2Keypair64)]),
    keypair64B58, // Bare Phantom / Solflare 64-byte Base58 export
    JSON.stringify(keypair64B58), // Quoted Base58 JSON string
    s1.secretB64, // Bare canonical padded Base64 32-byte seed
    keypair64B64, // Bare canonical padded Base64 64-byte keypair
  ]
  for (const raw of validInputs) {
    const cfg = loadGatewayConfig({
      CLUSTER: 'mainnet',
      RPC_URL: 'https://solana.api.pocket.network',
      FEE_MODEL: 'hybrid',
      ALLOW_PUBLIC_ONBOARDING_SUBSIDY: 'true',
      CORS_ORIGINS: '*',
      RELAYER_SECRETS_JSON: raw,
    })
    assert.equal(cfg.configErrors.length, 0, `unexpected configErrors for format: ${raw.slice(0, 24)}`)
    assert.equal(cfg.cluster, 'mainnet')
    assert.equal(cfg.feeModel, 'hybrid')
    assert.equal(cfg.allowPublicOnboardingSubsidy, true)
    assert.equal(cfg.acceptedFeeMints.has(WSOL_MINT_STR), true)
    const signers = loadRelayerSigners({ RELAYER_SECRETS_JSON: raw })
    assert.ok(signers.length >= 1, `expected >= 1 signer for format: ${raw.slice(0, 24)}`)
    assert.equal(signers[0].pubkeyB58, s1.pubkeyB58)
  }

  // 2. Public Solana addresses (32B Base58), unpadded/non-canonical Base64, all-zero seeds,
  //    corrupted 64-byte pubkey tails, mixed bad entries & garbage fail closed with 0 signers
  const badTail = new Uint8Array(keypair64)
  badTail[63] ^= 0xff
  const invalidInputs = [
    s1.pubkeyB58, // Public Solana address pasted by mistake MUST NEVER be treated as a secret seed!
    seed32B58, // 32-byte Base58 rejected (Phantom/Solflare always export 64-byte Base58 keypairs)
    s1.secretB64.replace(/=+$/, ''), // Unpadded Base64 rejected
    '2' + '1'.repeat(42), // 43-char garbage rejected
    JSON.stringify([toBase64(new Uint8Array(32))]),
    base58Encode(new Uint8Array(32)),
    JSON.stringify(Array.from(new Uint8Array(64))),
    JSON.stringify([toBase64(badTail)]),
    base58Encode(badTail),
    JSON.stringify(Array.from(badTail)),
    JSON.stringify([s1.secretB64, 'not-a-valid-key']),
    'not-a-valid-key',
    '{}',
  ]
  for (const raw of invalidInputs) {
    const cfg = loadGatewayConfig({ CLUSTER: 'mainnet', RELAYER_SECRETS_JSON: raw })
    assert.ok(cfg.configErrors.length > 0, `expected configErrors for invalid secret: ${raw.slice(0, 24)}`)
    assert.equal(
      loadRelayerSigners({ RELAYER_SECRETS_JSON: raw }).length,
      0,
      `loadRelayerSigners must fail closed to [] for invalid secret: ${raw.slice(0, 24)}`,
    )
  }
  // Empty array stays unconfigured without POLICY_ERROR
  assert.equal(loadGatewayConfig({ CLUSTER: 'mainnet', RELAYER_SECRETS_JSON: '[]' }).configErrors.length, 0)

  // 3. GET / returns 200 discovery JSON with security headers and redacts relayerPubkey when gated
  const { rpc } = createSqliteGuard()
  const rootRes = await handleGatewayRequest(
    new Request('https://gw.test/'),
    {
      CLUSTER: 'mainnet',
      RPC_URL: 'https://solana.api.pocket.network',
      FEE_MODEL: 'hybrid',
      ALLOW_PUBLIC_ONBOARDING_SUBSIDY: 'true',
      CORS_ORIGINS: '*',
      RELAYER_SECRETS_JSON: keypair64B58,
    },
    makeMockExecCtx(),
    { guardOverride: rpc },
  )
  assert.equal(rootRes.status, 200)
  assert.equal(rootRes.headers.get('x-content-type-options'), 'nosniff')
  assert.equal(rootRes.headers.get('cache-control'), 'no-store')
  const rootJson = await rootRes.json()
  assert.equal(rootJson.ok, true)
  assert.equal(rootJson.spec, 'audren-gateway/v1')
  assert.equal(rootJson.cluster, 'mainnet')
  assert.equal(rootJson.configured, true)
  assert.equal(rootJson.relayerPubkey, s1.pubkeyB58)
  assert.equal(rootJson.endpoints.health, '/health')

  const gatedRootRes = await handleGatewayRequest(
    new Request('https://gw.test/'),
    {
      CLUSTER: 'mainnet',
      RPC_URL: 'https://solana.api.pocket.network',
      RELAYER_SECRETS_JSON: keypair64B58,
      REQUIRE_AUTH_ON_INFO: 'true',
    },
    makeMockExecCtx(),
    { guardOverride: rpc },
  )
  assert.equal(gatedRootRes.status, 200)
  const gatedJson = await gatedRootRes.json()
  assert.equal(gatedJson.relayerPubkey, undefined)

  // Typoed REQUIRE_AUTH_ON_INFO triggers configErrors -> GET / fails closed (ok: false, no relayerPubkey)
  const typoGatedRes = await handleGatewayRequest(
    new Request('https://gw.test/'),
    {
      CLUSTER: 'mainnet',
      RPC_URL: 'https://solana.api.pocket.network',
      RELAYER_SECRETS_JSON: keypair64B58,
      REQUIRE_AUTH_ON_INFO: 'yep',
    },
    makeMockExecCtx(),
    { guardOverride: rpc },
  )
  assert.equal(typoGatedRes.status, 200)
  const typoJson = await typoGatedRes.json()
  assert.equal(typoJson.ok, false)
  assert.equal(typoJson.configured, false)
  assert.equal(typoJson.relayerPubkey, undefined)
})

test('submit validates optional heapSize, encodes v1 heapSize config, and recognizes bloXroute as audited router', async () => {
  clearGatewayRuntimeCaches()
  const { rpc } = createSqliteGuard()
  const env = {
    CLUSTER: 'mainnet',
    RPC_URL,
    SEND_RPC_URL: RPC_URL,
    FEE_MODEL: 'free',
    CORS_ORIGINS: '*',
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
  }

  // 1. Default config includes bloXroute router in auditedSwapRouters
  const cfg = loadGatewayConfig(env)
  assert.equal(cfg.auditedSwapRouters.has('BLXJD1miMgFTjCNR9B9KRPnhXMQZQaANvC7EGRVeTphD'), true)

  // 2. Invalid heapSize values fail fast with 400 INVALID_REQUEST before hitting RPC
  const basePayload = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    targetProgramId: 'BLXJD1miMgFTjCNR9B9KRPnhXMQZQaANvC7EGRVeTphD',
  })
  for (const badHeap of [1000, 32767, 40000, 263168, '262144', 65536.5]) {
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ...basePayload, heapSize: badHeap }),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(res.status, 400, `Expected 400 for bad heapSize=${String(badHeap)}`)
    const json = await res.json()
    assert.equal(json.code, 'INVALID_REQUEST')
  }

  // 3. Valid heapSize=262144 + bloXroute audited router succeeds and encodes CONFIG_MASK_HEAP_SIZE (0x10)
  //    AND preserves priorityFeeLamports > 5_000 (proving bloXroute is NOT treated as an untrusted CPI target)
  let capturedWireB64 = null
  const mock = installMockRpc((method, params) => {
    if (method === 'sendTransaction') {
      capturedWireB64 = params[0]
      return '5BloXrouteAuditTestSig1111111111111111111111111111111111111111111111111111111111111'
    }
    if (method === 'getSignatureStatuses') {
      return { value: [{ confirmationStatus: 'confirmed', err: null, slot: 501 }] }
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })
  try {
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          ...basePayload,
          computeUnitLimit: 720_000,
          heapSize: 262_144,
          priorityFeeLamports: '15000',
        }),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    const json = await res.json()
    assert.equal(res.status, 200, `Expected 200, got ${res.status}: ${JSON.stringify(json)}`)
    assert.equal(json.ok, true)
    assert.ok(capturedWireB64, 'sendTransaction must have been invoked')
    const wire = Buffer.from(capturedWireB64, 'base64')
    assert.equal(wire[0], 0x81, 'must be Solana Transaction v1')
    const configMask = wire.readUInt32LE(4)
    assert.equal((configMask & 0b10000) !== 0, true, 'CONFIG_MASK_HEAP_SIZE bit must be set')
    const numAddrs = wire[41]
    const cfgStart = 42 + numAddrs * 32
    const priorityFee = wire.readBigUInt64LE(cfgStart)
    assert.equal(priorityFee, 15_000n, 'audited bloXroute router must NOT be clamped to 5,000 lamports')
    const encodedHeap = wire.readUInt32LE(cfgStart + 8 + 4 + 4)
    assert.equal(encodedHeap, 262_144, 'encoded TransactionConfig.heapSize must equal 262144')
  } finally {
    mock.restore()
  }
})

test('PoolState.paused (PAUSE_SOFT vs PAUSE_HARD_FREEZE) and 429 OUTFLOW_CAP_EXCEEDED / 503 POOL_PAUSED without strike', async () => {
  clearGatewayRuntimeCaches()
  const {
    ASSET_MODE_PRIVATE,
    ASSET_MODE_PUBLIC,
    DEFAULT_AUDREN_PROGRAM_ID_STR,
    PAUSE_HARD_FREEZE,
    PAUSE_SOFT,
    WITHDRAW_FLAG_UNWRAP_WSOL,
    derivePoolPda,
  } = await import('../src/solana/audren.ts')

  const makePoolStateBytes = (pausedLevel) => {
    const buf = new Uint8Array(256)
    buf.set(new TextEncoder().encode('AUDQPL01'), 0)
    buf[8] = 2 // PROTOCOL_VERSION
    buf[9] = 255 // bump
    buf[10] = pausedLevel // PL_OFF_PAUSED
    const dv = new DataView(buf.buffer)
    dv.setUint32(12, 0, true) // PL_OFF_POOL_ID
    dv.setBigUint64(16, 32n, true) // PL_OFF_ROOT_EPOCH_INTERVAL
    buf[24] = 0 // PL_OFF_VK_ID
    dv.setBigUint64(96, 1_000_000n, true) // PL_OFF_NOTE_RENT_FEE
    dv.setBigUint64(104, 120_000n, true) // PL_OFF_NF_RENT_FEE
    dv.setBigUint64(112, 6_000_000n, true) // PL_OFF_KEM_RENT_FEE
    return Buffer.from(buf).toString('base64')
  }

  const pool0B58 = base58Encode(derivePoolPda(0, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const env = {
    CLUSTER: 'mainnet',
    RPC_URL,
    SEND_RPC_URL: RPC_URL,
    FEE_MODEL: 'free',
    CORS_ORIGINS: '*',
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
  }
  const { rpc } = createSqliteGuard()

  // 1. PAUSE_HARD_FREEZE (2): rejects even whole-note full-exit withdraw with 503 POOL_HARD_FROZEN
  const hardFreezeMock = installMockRpc((method, params) => {
    if (method === 'getMultipleAccounts') {
      const addrs = params[0]
      const base = buildStandardRpcHandler()(method, params)
      return {
        ...base,
        value: addrs.map((a, idx) =>
          a === pool0B58
            ? {
                lamports: 2_000_000,
                owner: DEFAULT_AUDREN_PROGRAM_ID_STR,
                data: [makePoolStateBytes(PAUSE_HARD_FREEZE), 'base64'],
              }
            : base.value[idx],
        ),
      }
    }
    return buildStandardRpcHandler()(method, params)
  })
  try {
    const fullExitPayload = makeValidTransactPayload({
      payerB58: signer.pubkeyB58,
      assetMode: ASSET_MODE_PUBLIC,
      outputMask: 0,
      flags: WITHDRAW_FLAG_UNWRAP_WSOL,
      publicAmountOut: 1_000_000n,
      nf0Byte: 91,
    })
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(fullExitPayload),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(res.status, 503)
    const json = await res.json()
    assert.equal(json.code, 'POOL_HARD_FROZEN')
  } finally {
    hardFreezeMock.restore()
  }

  // 2. PAUSE_SOFT (1): blocks private transfer (503 POOL_PAUSED) but allows whole-note full exit (200)
  const softPauseMock = installMockRpc((method, params) => {
    if (method === 'getMultipleAccounts') {
      const addrs = params[0]
      const base = buildStandardRpcHandler()(method, params)
      return {
        ...base,
        value: addrs.map((a, idx) =>
          a === pool0B58
            ? {
                lamports: 2_000_000,
                owner: DEFAULT_AUDREN_PROGRAM_ID_STR,
                data: [makePoolStateBytes(PAUSE_SOFT), 'base64'],
              }
            : base.value[idx],
        ),
      }
    }
    return buildStandardRpcHandler()(method, params)
  })
  try {
    const privTransfer = makeValidTransactPayload({
      payerB58: signer.pubkeyB58,
      assetMode: ASSET_MODE_PRIVATE,
      outputMask: 0x03,
      nf0Byte: 92,
    })
    const resPriv = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(privTransfer),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(resPriv.status, 503)
    assert.equal((await resPriv.json()).code, 'POOL_PAUSED')

    const fullExit = makeValidTransactPayload({
      payerB58: signer.pubkeyB58,
      assetMode: ASSET_MODE_PUBLIC,
      outputMask: 0,
      flags: WITHDRAW_FLAG_UNWRAP_WSOL,
      publicAmountOut: 1_000_000n,
      nf0Byte: 93,
    })
    const resExit = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(fullExit),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(resExit.status, 200)
  } finally {
    softPauseMock.restore()
  }

  // 3. Simulation Custom(6033) OutflowCapExceeded -> 429 OUTFLOW_CAP_EXCEEDED with Retry-After: 15
  const capMock = installMockRpc((method, params) => {
    if (method === 'simulateTransaction') {
      return {
        context: { slot: 500 },
        value: {
          err: { InstructionError: [0, { Custom: 6033 }] },
          logs: [
            `Program ${DEFAULT_AUDREN_PROGRAM_ID_STR} invoke [1]`,
            `Program ${DEFAULT_AUDREN_PROGRAM_ID_STR} failed: custom program error: 0x1791`,
          ],
          accounts: [],
        },
      }
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })
  try {
    const withdrawCap = makeValidTransactPayload({
      payerB58: signer.pubkeyB58,
      assetMode: ASSET_MODE_PUBLIC,
      outputMask: 0,
      flags: WITHDRAW_FLAG_UNWRAP_WSOL,
      publicAmountOut: 1_000_000n,
      nf0Byte: 94,
    })
    const resCap = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(withdrawCap),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(resCap.status, 429)
    assert.equal(resCap.headers.get('retry-after'), '15')
    const jsonCap = await resCap.json()
    assert.equal(jsonCap.code, 'OUTFLOW_CAP_EXCEEDED')
  } finally {
    capMock.restore()
  }

  // 4. Simulation Custom(6027) on whole-note full exit -> 503 POOL_HARD_FROZEN (only hard-freeze blocks full exit)
  const hardFreezeSimMock = installMockRpc((method, params) => {
    if (method === 'simulateTransaction') {
      return {
        context: { slot: 500 },
        value: {
          err: { InstructionError: [0, { Custom: 6027 }] },
          logs: [
            `Program ${DEFAULT_AUDREN_PROGRAM_ID_STR} invoke [1]`,
            `Program ${DEFAULT_AUDREN_PROGRAM_ID_STR} failed: custom program error: 0x178b`,
          ],
          accounts: [],
        },
      }
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })
  try {
    const withdrawHardSim = makeValidTransactPayload({
      payerB58: signer.pubkeyB58,
      assetMode: ASSET_MODE_PUBLIC,
      outputMask: 0,
      flags: WITHDRAW_FLAG_UNWRAP_WSOL,
      publicAmountOut: 1_000_000n,
      nf0Byte: 95,
    })
    const resHardSim = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(withdrawHardSim),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(resHardSim.status, 503)
    const jsonHardSim = await resHardSim.json()
    assert.equal(jsonHardSim.code, 'POOL_HARD_FROZEN')
  } finally {
    hardFreezeSimMock.restore()
  }

  // 5. Pre-flight VaultGuard fast-reject returns 429 OUTFLOW_CAP_EXCEEDED with zero simulateTransaction call
  //    and caps unauthenticated floods via policy_throttle_1m without poisoning fail_1h
  const { deriveVaultGuardPda } = await import('../src/solana/audren.ts')
  const wsolVgB58 = base58Encode(deriveVaultGuardPda(0, WSOL_MINT_STR, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const makeVaultGuardBytes = (maxSingleTx, maxOutflow) => {
    const buf = new Uint8Array(96)
    buf.set(new TextEncoder().encode('AUDQVG01'), 0)
    buf[8] = 2 // PROTOCOL_VERSION
    buf[9] = 255 // bump
    buf[10] = 1 // enabled
    const dv = new DataView(buf.buffer)
    dv.setUint32(12, 0, true) // pool_id
    buf.set(base58Decode(WSOL_MINT_STR), 16) // mint
    dv.setBigUint64(48, maxOutflow, true) // max_outflow
    dv.setBigUint64(56, 1_000n, true) // window_slots
    dv.setBigUint64(64, 0n, true) // used_outflow
    dv.setBigUint64(72, 500n, true) // last_slot
    dv.setBigUint64(80, maxSingleTx, true) // max_single_tx
    return Buffer.from(buf).toString('base64')
  }
  let simCallsOnPreflightCap = 0
  let preflightMultiCalls = 0
  const preflightVgMock = installMockRpc((method, params) => {
    if (method === 'simulateTransaction') {
      simCallsOnPreflightCap++
    }
    if (method === 'getMultipleAccounts') {
      preflightMultiCalls++
      const addrs = params[0]
      const base = buildStandardRpcHandler({ slot: 500 })(method, params)
      return {
        ...base,
        value: addrs.map((a, idx) =>
          a === wsolVgB58
            ? {
                lamports: 2_000_000,
                owner: DEFAULT_AUDREN_PROGRAM_ID_STR,
                data: [makeVaultGuardBytes(500_000n, 1_000_000n), 'base64'],
              }
            : base.value[idx],
        ),
      }
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })
  try {
    const { core: freshCore, rpc: freshRpc } = createSqliteGuard()
    const { POLICY_THROTTLE_PER_IP_PER_MIN } = await import('../src/guard-core.ts')
    for (let i = 0; i < POLICY_THROTTLE_PER_IP_PER_MIN; i++) {
      const oversizedWithdraw = makeValidTransactPayload({
        payerB58: signer.pubkeyB58,
        assetMode: ASSET_MODE_PUBLIC,
        outputMask: 0,
        flags: WITHDRAW_FLAG_UNWRAP_WSOL,
        publicAmountOut: 1_000_000n, // exceeds max_single_tx = 500_000n
        nf0Byte: 100 + i,
      })
      const resFast = await handleGatewayRequest(
        new Request('https://gw.test/v1/relay/submit', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(oversizedWithdraw),
        }),
        env,
        makeMockExecCtx(),
        { guardOverride: freshRpc },
      )
      assert.equal(resFast.status, 429)
      assert.equal(
        resFast.headers.get('retry-after'),
        null,
        'Static maxSingleTx violation MUST NOT emit a bogus Retry-After hint',
      )
      const fastBody = await resFast.json()
      assert.equal(fastBody.code, 'OUTFLOW_CAP_EXCEEDED')
      assert.match(fastBody.error, /maxSingleTx=500000/)
    }
    assert.equal(
      simCallsOnPreflightCap,
      0,
      'Pre-flight VaultGuard check MUST short-circuit before simulateTransaction',
    )
    const multiCallsBeforeFloodCap = preflightMultiCalls
    // 21st request within 60s MUST be capped by policy_throttle_1m with 429 RATE_LIMITED before any RPC call
    const resFlood = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          makeValidTransactPayload({
            payerB58: signer.pubkeyB58,
            assetMode: ASSET_MODE_PUBLIC,
            outputMask: 0,
            flags: WITHDRAW_FLAG_UNWRAP_WSOL,
            publicAmountOut: 1_000_000n,
            nf0Byte: 199,
          }),
        ),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: freshRpc },
    )
    assert.equal(resFlood.status, 429)
    assert.equal(resFlood.headers.get('retry-after'), '15')
    assert.equal((await resFlood.json()).code, 'RATE_LIMITED')
    assert.equal(preflightMultiCalls, multiCallsBeforeFloodCap, 'policy_throttle_1m MUST reject before RPC calls')
    // Verify fail_1h was NOT poisoned: once 60s elapse, guard.begin succeeds cleanly
    const afterMinute = freshCore.begin(
      { clientIp: 'unknown', nullifiers: ['aa'.repeat(32)] },
      Date.now() + 61_000,
    )
    assert.equal(afterMinute.allowed, true, 'policy_throttle_1m MUST NOT poison fail_1h after 60s window expires')
  } finally {
    preflightVgMock.restore()
  }
})

test('P0 regression: priorityFeeLamports accepts number or decimal string, rejects invalid BEFORE guard.begin, and never leaks locks on unexpected throw', async () => {
  clearGatewayRuntimeCaches()
  const { ASSET_MODE_PUBLIC, WITHDRAW_FLAG_UNWRAP_WSOL } = await import('../src/solana/audren.ts')
  const env = {
    CLUSTER: 'mainnet',
    RPC_URL,
    SEND_RPC_URL: RPC_URL,
    FEE_MODEL: 'free',
    SPONSORED_PER_IP_PER_HOUR: '20',
    SPONSORED_PER_IP_PER_DAY: '50',
    SPONSORED_COOLDOWN_SEC: '0',
    CORS_ORIGINS: '*',
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
  }
  const { core, rpc } = createSqliteGuard()
  let capturedWireB64 = null
  const mock = installMockRpc((method, params) => {
    if (method === 'sendTransaction') {
      capturedWireB64 = params[0]
      return '5' + '1'.repeat(87)
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })
  try {
    // 1. Numeric priorityFeeLamports: 1000 -> 200 OK (was crashing with TypeError: raw.trim is not a function!)
    const numericPayload = {
      ...makeValidTransactPayload({
        payerB58: signer.pubkeyB58,
        assetMode: ASSET_MODE_PUBLIC,
        outputMask: 0,
        flags: WITHDRAW_FLAG_UNWRAP_WSOL,
        publicAmountOut: 1_000_000n,
        nf0Byte: 201,
      }),
      priorityFeeLamports: 1000,
    }
    const resNum = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(numericPayload),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(resNum.status, 200, `Expected 200 for numeric priorityFeeLamports, got ${resNum.status}`)
    {
      const wire = Buffer.from(capturedWireB64, 'base64')
      const cfgStart = 42 + wire[41] * 32
      assert.equal(wire.readBigUInt64LE(cfgStart), 1_000n)
    }

    // 2. Numeric 0 -> 200 OK and encodes 0n (NOT defaulted to 1000n)
    const zeroPayload = {
      ...makeValidTransactPayload({
        payerB58: signer.pubkeyB58,
        assetMode: ASSET_MODE_PUBLIC,
        outputMask: 0,
        flags: WITHDRAW_FLAG_UNWRAP_WSOL,
        publicAmountOut: 1_000_000n,
        nf0Byte: 202,
      }),
      priorityFeeLamports: 0,
    }
    const resZero = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(zeroPayload),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(resZero.status, 200)
    {
      const wire = Buffer.from(capturedWireB64, 'base64')
      const cfgStart = 42 + wire[41] * 32
      assert.equal(wire.readBigUInt64LE(cfgStart), 0n)
    }

    // 3. Decimal string "2000" -> 200 OK
    const strPayload = {
      ...makeValidTransactPayload({
        payerB58: signer.pubkeyB58,
        assetMode: ASSET_MODE_PUBLIC,
        outputMask: 0,
        flags: WITHDRAW_FLAG_UNWRAP_WSOL,
        publicAmountOut: 1_000_000n,
        nf0Byte: 203,
      }),
      priorityFeeLamports: '2000',
    }
    const resStr = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(strPayload),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(resStr.status, 200)
    {
      const wire = Buffer.from(capturedWireB64, 'base64')
      const cfgStart = 42 + wire[41] * 32
      assert.equal(wire.readBigUInt64LE(cfgStart), 2_000n)
    }

    // 4. Invalid priorityFeeLamports MUST return 400 INVALID_REQUEST BEFORE acquiring any DO lock!
    // (The 3 prior confirmed txs retain their 10s post-confirm grace lock, so count must NOT increase!)
    const inflightBeforeBad = core.stats(1_000_000n).activeInflightNullifiers
    const badValues = [-5, 1.5, {}, null, true, '', 'abc', '-10', '18446744073709551616']
    for (const bad of badValues) {
      const badPayload = {
        ...makeValidTransactPayload({
          payerB58: signer.pubkeyB58,
          assetMode: ASSET_MODE_PUBLIC,
          outputMask: 0,
          flags: WITHDRAW_FLAG_UNWRAP_WSOL,
          publicAmountOut: 1_000_000n,
          nf0Byte: 204,
        }),
        priorityFeeLamports: bad,
      }
      const resBad = await handleGatewayRequest(
        new Request('https://gw.test/v1/relay/submit', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(badPayload),
        }),
        env,
        makeMockExecCtx(),
        { guardOverride: rpc },
      )
      assert.equal(resBad.status, 400, `Expected 400 for priorityFeeLamports=${JSON.stringify(bad)}`)
      assert.equal((await resBad.json()).code, 'INVALID_REQUEST')
      assert.equal(
        core.stats(1_000_000n).activeInflightNullifiers,
        inflightBeforeBad,
        'Invalid priorityFeeLamports must never leak nullifier lock',
      )
    }

    // 5. Unexpected uncaught throw AFTER guard.begin (e.g. transient DO failure in authorizeSpend)
    //    MUST return 500 INTERNAL_ERROR AND release the nullifier lock via `finally`!
    const throwingPayload = makeValidTransactPayload({
      payerB58: signer.pubkeyB58,
      assetMode: ASSET_MODE_PUBLIC,
      outputMask: 0,
      flags: WITHDRAW_FLAG_UNWRAP_WSOL,
      publicAmountOut: 1_000_000n,
      nf0Byte: 205,
    })
    const crashingGuard = {
      ...rpc,
      authorizeSpend: async () => {
        throw new Error('simulated unexpected DO internal crash')
      },
    }
    const resThrow = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(throwingPayload),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: crashingGuard },
    )
    assert.equal(resThrow.status, 500)
    assert.equal(
      core.stats(1_000_000n).activeInflightNullifiers,
      inflightBeforeBad,
      'Unexpected post-begin crash MUST release in-flight nullifier lock via finally',
    )
  } finally {
    mock.restore()
  }
})

test('Canonical API cleanliness: /v1/info omits removed duplicate fields, /v1/stats exposes exemptLamports, and /v1/fee-quote drops ?action= alias', async () => {
  clearGatewayRuntimeCaches()
  const env = {
    CLUSTER: 'mainnet',
    RPC_URL,
    SEND_RPC_URL: RPC_URL,
    FEE_MODEL: 'onchain',
    FEE_OWNER_PUBKEY: makePubkey(77).b58,
    ADMIN_TOKEN: 'admin-secret-clean-check',
    CORS_ORIGINS: '*',
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
  }
  const { rpc } = createSqliteGuard()
  const mock = installMockRpc(buildStandardRpcHandler({ slot: 500 }))
  try {
    // /v1/info omits removed policy.addressScreening & rentSchedule.pageRentPerNoteLamports
    const infoRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/info'),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(infoRes.status, 200)
    const info = await infoRes.json()
    assert.equal(typeof info.policy.screeningEnabled, 'boolean')
    assert.equal('addressScreening' in info.policy, false)
    assert.equal(typeof info.rentSchedule.noteRentPerLeafLamports, 'string')
    assert.equal('pageRentPerNoteLamports' in info.rentSchedule, false)

    // /v1/stats includes exemptLamports
    const statsRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/stats', {
        headers: { authorization: 'Bearer admin-secret-clean-check' },
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(statsRes.status, 200)
    const statsBody = await statsRes.json()
    assert.equal(typeof statsBody.stats.exemptLamports, 'string')

    // /v1/fee-quote does not alias ?action=withdraw (canonical ?op=withdraw only)
    const ignoredParamRes = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?action=withdraw&mint=${WSOL_MINT_STR}&amount=1000000000`),
      { ...env, FEE_MODEL: 'free' },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(ignoredParamRes.status, 200)
    const ignoredParamJson = await ignoredParamRes.json()
    assert.equal(ignoredParamJson.op, 'transfer', '?action= MUST NOT be aliased to op')

    const canonicalParamRes = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=withdraw&mint=${WSOL_MINT_STR}&amount=1000000000`),
      { ...env, FEE_MODEL: 'free' },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(canonicalParamRes.status, 200)
    const canonicalParamJson = await canonicalParamRes.json()
    assert.equal(canonicalParamJson.op, 'withdraw')
  } finally {
    mock.restore()
  }
})

test('VaultGuard & PoolState fail-closed on malformed/mismatched bytes, u64 overflow -> 400, rolling cap emits Retry-After: 15, and paused rent schedule zeroes fees', async () => {
  clearGatewayRuntimeCaches()
  const {
    ASSET_MODE_PUBLIC,
    DEFAULT_AUDREN_PROGRAM_ID_STR,
    PAUSE_SOFT,
    WITHDRAW_FLAG_UNWRAP_WSOL,
    deriveVaultGuardPda,
  } = await import('../src/solana/audren.ts')
  const { fetchLiveRentSchedule } = await import('../src/solana/rpc.ts')
  const { WSOL_MINT } = await import('../src/solana/codec.ts')

  const wsolVgB58 = base58Encode(deriveVaultGuardPda(0, WSOL_MINT_STR, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const env = {
    CLUSTER: 'mainnet',
    RPC_URL,
    SEND_RPC_URL: RPC_URL,
    FEE_MODEL: 'free',
    CORS_ORIGINS: '*',
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
  }

  // 1. Paused PoolState zeroes noteRentPerLeafLamports & nfPageRentPerNfLamports
  clearGatewayRuntimeCaches()
  const pausedRentMock = installMockRpc((method, params) => {
    if (method === 'getMultipleAccounts') {
      const addrs = params[0]
      return {
        context: { slot: 500 },
        value: addrs.map((a) => (a === POOL0_PDA_B58 ? makePoolStateMockAccount(0, PAUSE_SOFT) : null)),
      }
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })
  try {
    const sched = await fetchLiveRentSchedule(RPC_URL, DEFAULT_AUDREN_PROGRAM_ID_STR, 0)
    assert.equal(sched.noteRentPerLeafLamports, 0n)
    assert.equal(sched.nfPageRentPerNfLamports, 0n)
  } finally {
    pausedRentMock.restore()
    clearGatewayRuntimeCaches()
  }

  // 2. Malformed PoolState bytes owned by PROGRAM_ID -> fail-closed 503 RPC_UNAVAILABLE (0 simulations)
  let simCalls = 0
  const badPoolMock = installMockRpc((method, params) => {
    if (method === 'simulateTransaction') simCalls++
    if (method === 'getMultipleAccounts') {
      const base = buildStandardRpcHandler({ slot: 500 })(method, params)
      const addrs = params[0]
      return {
        ...base,
        value: addrs.map((a, idx) =>
          a === POOL0_PDA_B58
            ? { lamports: 2_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: [Buffer.alloc(16, 0xde).toString('base64'), 'base64'] }
            : base.value[idx],
        ),
      }
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })
  try {
    const { rpc } = createSqliteGuard()
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          makeValidTransactPayload({
            payerB58: signer.pubkeyB58,
            assetMode: ASSET_MODE_PUBLIC,
            outputMask: 0,
            flags: WITHDRAW_FLAG_UNWRAP_WSOL,
            publicAmountOut: 1_000_000n,
            nf0Byte: 210,
          }),
        ),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(res.status, 503)
    assert.equal((await res.json()).code, 'RPC_UNAVAILABLE')
    assert.equal(simCalls, 0)
  } finally {
    badPoolMock.restore()
  }

  // 3. VaultGuard owned by PROGRAM_ID with mismatched poolId -> fail-closed 503 RPC_UNAVAILABLE
  const mismatchedVgBuf = new Uint8Array(96)
  mismatchedVgBuf.set(new TextEncoder().encode('AUDQVG01'), 0)
  mismatchedVgBuf[8] = 2
  mismatchedVgBuf[9] = 255
  mismatchedVgBuf[10] = 1 // enabled
  new DataView(mismatchedVgBuf.buffer).setUint32(12, 99, true) // WRONG poolId = 99 (expected 0)
  const badVgMock = installMockRpc((method, params) => {
    if (method === 'simulateTransaction') simCalls++
    if (method === 'getMultipleAccounts') {
      const base = buildStandardRpcHandler({ slot: 500 })(method, params)
      const addrs = params[0]
      return {
        ...base,
        value: addrs.map((a, idx) =>
          a === wsolVgB58
            ? { lamports: 2_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: [Buffer.from(mismatchedVgBuf).toString('base64'), 'base64'] }
            : base.value[idx],
        ),
      }
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })
  try {
    const { rpc } = createSqliteGuard()
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          makeValidTransactPayload({
            payerB58: signer.pubkeyB58,
            assetMode: ASSET_MODE_PUBLIC,
            outputMask: 0,
            flags: WITHDRAW_FLAG_UNWRAP_WSOL,
            publicAmountOut: 1_000_000n,
            nf0Byte: 211,
          }),
        ),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(res.status, 503)
    assert.equal((await res.json()).code, 'RPC_UNAVAILABLE')
    assert.equal(simCalls, 0)
  } finally {
    badVgMock.restore()
  }

  // 4. Rolling-window VaultGuard exhaustion (requestedOutflow <= maxSingleTx, but used + req > maxOutflow)
  //    MUST return 429 OUTFLOW_CAP_EXCEEDED WITH Retry-After: 15, AND requestedOutflow > u64Max -> 400!
  const rollingVgBuf = new Uint8Array(96)
  rollingVgBuf.set(new TextEncoder().encode('AUDQVG01'), 0)
  rollingVgBuf[8] = 2
  rollingVgBuf[9] = 255
  rollingVgBuf[10] = 1 // enabled
  const vgDv = new DataView(rollingVgBuf.buffer)
  vgDv.setUint32(12, 0, true) // poolId = 0
  rollingVgBuf.set(WSOL_MINT, 16)
  vgDv.setBigUint64(48, 1_000_000n, true) // VG_OFF_MAX_OUTFLOW
  vgDv.setBigUint64(56, 3600n, true) // VG_OFF_WINDOW_SLOTS
  vgDv.setBigUint64(64, 900_000n, true) // VG_OFF_USED_OUTFLOW (near cap!)
  vgDv.setBigUint64(72, 500n, true) // VG_OFF_LAST_SLOT (= current slot 500)
  vgDv.setBigUint64(80, 500_000n, true) // VG_OFF_MAX_SINGLE_TX
  const rollingVgMock = installMockRpc((method, params) => {
    if (method === 'simulateTransaction') simCalls++
    if (method === 'getMultipleAccounts') {
      const base = buildStandardRpcHandler({ slot: 500 })(method, params)
      const addrs = params[0]
      return {
        ...base,
        value: addrs.map((a, idx) =>
          a === wsolVgB58
            ? { lamports: 2_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: [Buffer.from(rollingVgBuf).toString('base64'), 'base64'] }
            : base.value[idx],
        ),
      }
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })
  try {
    const { rpc } = createSqliteGuard()
    const resRolling = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          makeValidTransactPayload({
            payerB58: signer.pubkeyB58,
            assetMode: ASSET_MODE_PUBLIC,
            outputMask: 0,
            flags: WITHDRAW_FLAG_UNWRAP_WSOL,
            publicAmountOut: 200_000n, // <= max_single_tx (500_000), but 900_000 + 200_000 > 1_000_000
            nf0Byte: 212,
          }),
        ),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(resRolling.status, 429)
    assert.equal(resRolling.headers.get('retry-after'), '15', 'Rolling-window cap MUST emit Retry-After: 15')
    assert.equal((await resRolling.json()).code, 'OUTFLOW_CAP_EXCEEDED')

    // u64 overflow: publicAmountOut = u64::MAX, relayerFee = 10n -> 400 INVALID_REQUEST
    const resOverflow = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          makeValidTransactPayload({
            payerB58: signer.pubkeyB58,
            assetMode: ASSET_MODE_PUBLIC,
            outputMask: 0,
            flags: WITHDRAW_FLAG_UNWRAP_WSOL,
            publicAmountOut: (1n << 64n) - 1n,
            relayerFee: 10n,
            nf0Byte: 213,
          }),
        ),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(resOverflow.status, 400)
    assert.equal((await resOverflow.json()).code, 'INVALID_REQUEST')
    assert.equal(simCalls, 0)
  } finally {
    rollingVgMock.restore()
  }
})

test('Custom onQuoteFee sponsored override with subsidyKind=none succeeds cleanly, and Token-2022 gross-up re-validates maxFeeBps/basisAmount', async () => {
  clearGatewayRuntimeCaches()
  const { ASSET_MODE_PUBLIC, WITHDRAW_FLAG_UNWRAP_WSOL } = await import('../src/solana/audren.ts')
  const { TOKEN_2022_PROGRAM_ID_STR } = await import('../src/solana/codec.ts')
  const feeOwner = makePubkey(79).b58
  const t22Mint = makePubkey(84).b58

  // Build Token-2022 Mint account with TransferFeeConfig (TLV type 1, 500 bps = 5%, maxFee = 10_000_000)
  const makeT22FeeMintAccount = (bps, maxFee) => {
    const buf = new Uint8Array(166 + 4 + 108)
    buf[44] = 6 // decimals
    buf[45] = 1 // isInitialized
    buf[165] = 1 // AccountType::Mint
    const dv = new DataView(buf.buffer)
    dv.setUint16(166, 1, true) // ExtensionType::TransferFeeConfig = 1
    dv.setUint16(168, 108, true) // length = 108
    // olderTransferFee @ 170 + 72 = 242: epoch(8) + maxFee(8) + bps(2)
    dv.setBigUint64(242, 0n, true)
    dv.setBigUint64(250, BigInt(maxFee), true)
    dv.setUint16(258, bps, true)
    // newerTransferFee @ 170 + 90 = 260
    dv.setBigUint64(260, 0n, true)
    dv.setBigUint64(268, BigInt(maxFee), true)
    dv.setUint16(276, bps, true)
    return {
      lamports: 2_000_000,
      owner: TOKEN_2022_PROGRAM_ID_STR,
      data: [Buffer.from(buf).toString('base64'), 'base64'],
    }
  }

  const baseEnv = {
    CLUSTER: 'mainnet',
    RPC_URL,
    SEND_RPC_URL: RPC_URL,
    FEE_MODEL: 'onchain',
    FEE_OWNER_PUBKEY: feeOwner,
    CORS_ORIGINS: '*',
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
    FEE_SCHEDULE_JSON: JSON.stringify({
      [WSOL_MINT_STR]: { minFeeBaseUnits: '500000', bps: 25, maxFeeBps: 500 },
      [t22Mint]: { minFeeBaseUnits: '48000', bps: 0, maxFeeBps: 500 },
    }),
  }

  const t22VaultGuardB58 = base58Encode(
    deriveVaultGuardPda(0, base58Decode(t22Mint), DEFAULT_AUDREN_PROGRAM_ID_STR).address,
  )

  const mock = installMockRpc((method, params) => {
    if (method === 'getMultipleAccounts') {
      const base = buildStandardRpcHandler({ slot: 500 })(method, params)
      const addrs = params[0]
      return {
        ...base,
        value: addrs.map((a, idx) => {
          if (a === t22Mint) return makeT22FeeMintAccount(500, 10_000_000)
          if (a === t22VaultGuardB58) return null
          return base.value[idx]
        }),
      }
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })
  try {
    // 1. Custom onQuoteFee returning sponsored + subsidyKind: 'none' succeeds on submit (200, feeMode: 'sponsored')
    const { rpc } = createSqliteGuard()
    const resHookSponsor = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(
          makeValidTransactPayload({
            payerB58: signer.pubkeyB58,
            assetMode: ASSET_MODE_PUBLIC,
            outputMask: 0,
            flags: WITHDRAW_FLAG_UNWRAP_WSOL,
            publicAmountOut: 100_000_000n,
            relayerFee: 0n,
            nf0Byte: 215,
          }),
        ),
      }),
      baseEnv,
      makeMockExecCtx(),
      {
        guardOverride: rpc,
        extraHooks: [
          {
            onQuoteFee: (_ctx, draft) => ({
              ...draft,
              billingMode: 'sponsored',
              requiredNetUnits: 0n,
              subsidyKind: 'none',
            }),
          },
        ],
      },
    )
    const hookJson = await resHookSponsor.json()
    assert.equal(resHookSponsor.status, 200, `Expected 200 for custom sponsored onQuoteFee, got ${resHookSponsor.status}: ${JSON.stringify(hookJson)}`)
    assert.equal(hookJson.feeMode, 'sponsored')

    // 2. Token-2022 2-hop gross-up pushes fee above maxFeeBps (500 bps of 1_000_000 = 50_000;
    //    net=48_000 <= 50_000, but 2-hop 5% gross-up -> ~53_186 > 50_000!).
    //    In FEE_MODEL=onchain -> 400 AMOUNT_TOO_SMALL; in hybrid + ALLOW_MICRO_SUBSIDY=true -> sponsored!
    const resT22Onchain = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=withdraw&mint=${t22Mint}&amount=1000000`),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(resT22Onchain.status, 400)
    assert.equal((await resT22Onchain.json()).code, 'AMOUNT_TOO_SMALL')

    const resT22Hybrid = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=withdraw&mint=${t22Mint}&amount=1000000`),
      { ...baseEnv, FEE_MODEL: 'hybrid', ALLOW_MICRO_SUBSIDY: 'true', SPONSORED_COOLDOWN_SEC: '0' },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(resT22Hybrid.status, 200)
    const hybridQuote = await resT22Hybrid.json()
    assert.equal(hybridQuote.billingMode, 'sponsored')
    assert.equal(hybridQuote.relayerFee, '0')

    // 3. Submit-time Token-2022 2-hop gross-up re-validation parity:
    //    FEE_MODEL=onchain -> 400 AMOUNT_TOO_SMALL; hybrid + ALLOW_MICRO_SUBSIDY -> 200 feeMode='sponsored'!
    const resT22SubmitOnchain = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.84' },
        body: JSON.stringify(
          makeValidTransactPayload({
            payerB58: signer.pubkeyB58,
            assetMode: ASSET_MODE_PUBLIC,
            outputMask: 0,
            flags: 0,
            publicAmountOut: 1_000_000n,
            relayerFee: 0n,
            mintB58: t22Mint,
            tokenProgramB58: TOKEN_2022_PROGRAM_ID_STR,
            nf0Byte: 216,
          }),
        ),
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    const t22SubmitOnchainJson = await resT22SubmitOnchain.json()
    assert.equal(
      resT22SubmitOnchain.status,
      400,
      `Expected 400 AMOUNT_TOO_SMALL for T22 submit onchain, got ${resT22SubmitOnchain.status}: ${JSON.stringify(t22SubmitOnchainJson)}`,
    )
    assert.equal(t22SubmitOnchainJson.code, 'AMOUNT_TOO_SMALL')

    const resT22SubmitHybrid = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.85' },
        body: JSON.stringify(
          makeValidTransactPayload({
            payerB58: signer.pubkeyB58,
            assetMode: ASSET_MODE_PUBLIC,
            outputMask: 0,
            flags: 0,
            publicAmountOut: 1_000_000n,
            relayerFee: 0n,
            mintB58: t22Mint,
            tokenProgramB58: TOKEN_2022_PROGRAM_ID_STR,
            nf0Byte: 217,
          }),
        ),
      }),
      { ...baseEnv, FEE_MODEL: 'hybrid', ALLOW_MICRO_SUBSIDY: 'true', SPONSORED_COOLDOWN_SEC: '0' },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    const t22SubmitHybridJson = await resT22SubmitHybrid.json()
    assert.equal(
      resT22SubmitHybrid.status,
      200,
      `Expected 200 sponsored for T22 submit hybrid micro-subsidy, got ${resT22SubmitHybrid.status}: ${JSON.stringify(t22SubmitHybridJson)}`,
    )
    assert.equal(t22SubmitHybridJson.feeMode, 'sponsored')
  } finally {
    mock.restore()
  }
})

test('Proactive OpenPage lock-renewal failure drops proactive ixs AND decrements finalTxConfig.computeUnitLimit', async () => {
  clearGatewayRuntimeCaches()
  const {
    ASSET_MODE_PRIVATE,
    DEFAULT_AUDREN_PROGRAM_ID_STR,
    deriveBundlePda,
    deriveRentVaultPda,
    deriveTreePda,
  } = await import('../src/solana/audren.ts')
  const { CU_LIMIT_TRANSACT_PRIVATE } = await import('@audren-xyz/sdk')

  const treeB58 = base58Encode(deriveTreePda(0, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const rentVaultB58 = base58Encode(deriveRentVaultPda(0, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const nextBundle1B58 = base58Encode(deriveBundlePda(0, 1n, DEFAULT_AUDREN_PROGRAM_ID_STR).address)

  // Tree at nextBundleIndex = 290 (>= 286/318 lookahead threshold) so proactive OpenPage(nextBundle1) is planned
  const treeBuf = new Uint8Array(4_816)
  treeBuf.set(new TextEncoder().encode('AUDQTR01'), 0)
  treeBuf[8] = 2
  treeBuf[9] = 255 // TR_OFF_BUMP = 9
  treeBuf[10] = 254 // TR_OFF_RENT_BUMP = 10
  const tdv = new DataView(treeBuf.buffer)
  tdv.setUint32(12, 0, true) // TR_OFF_POOL_ID = 12
  tdv.setBigUint64(16, 290n, true) // TR_OFF_NEXT_BUNDLE = 16 (triggers bundle lookahead!)
  tdv.setBigUint64(56, 290n >> 8n, true) // TR_OFF_SUBROOT_COUNT = 56
  for (let h = 0; h < 26; h++) {
    if ((290 >> h) & 1) {
      treeBuf[80 + h] = 1
      treeBuf[144 + (2 * h) * 32 + 31] = 1
    }
  }

  let capturedWireB64 = null
  const mock = installMockRpc((method, params) => {
    if (method === 'sendTransaction') {
      capturedWireB64 = params[0]
      return '5' + '2'.repeat(87)
    }
    if (method === 'getMultipleAccounts') {
      const base = buildStandardRpcHandler({ slot: 500 })(method, params)
      const addrs = params[0]
      return {
        ...base,
        value: addrs.map((a, idx) => {
          if (a === treeB58) {
            return { lamports: 5_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: [Buffer.from(treeBuf).toString('base64'), 'base64'] }
          }
          if (a === rentVaultB58) {
            return { lamports: 500_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
          }
          if (a === nextBundle1B58) {
            return null // triggers proactive OpenPage!
          }
          return base.value[idx]
        }),
      }
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })

  const { rpc: baseGuard } = createSqliteGuard()
  let renewCalls = 0
  const droppingGuard = {
    ...baseGuard,
    renewOpenPageLock: async () => {
      renewCalls++
      return { allowed: false, retryAfterSec: 2 }
    },
  }

  const env = {
    CLUSTER: 'mainnet',
    RPC_URL,
    SEND_RPC_URL: RPC_URL,
    FEE_MODEL: 'free',
    CORS_ORIGINS: '*',
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
  }
  try {
    const payload = makeValidTransactPayload({
      payerB58: signer.pubkeyB58,
      assetMode: ASSET_MODE_PRIVATE,
      outputMask: 0x03,
      nf0Byte: 220,
    })
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: droppingGuard },
    )
    assert.equal(res.status, 200)
    assert.equal(renewCalls, 1, 'Proactive open_page_locks renewal must have been attempted')
    const wire = Buffer.from(capturedWireB64, 'base64')
    const numAddrs = wire[41]
    const cfgStart = 42 + numAddrs * 32
    // TransactionConfig order: priorityFee(8) + computeUnitLimit(4)
    const encodedCu = wire.readUInt32LE(cfgStart + 8)
    // Proactive OpenPage (+40_000 CU) MUST have been dropped from computeUnitLimit!
    assert.equal(
      encodedCu,
      CU_LIMIT_TRANSACT_PRIVATE,
      `Expected dropped proactive CU -> ${CU_LIMIT_TRANSACT_PRIVATE}, got ${encodedCu}`,
    )
  } finally {
    mock.restore()
  }
})

test('Cron hardening: open-page-lookahead rotates across funded signers, and refill verifies Classic WSOL owner & keeps grace TTL on ambiguous send error', async () => {
  clearGatewayRuntimeCaches()
  const { runOpenPageLookahead } = await import('../src/cron/open-page-lookahead.ts')
  const { runWsolRefill } = await import('../src/cron/refill.ts')
  const { loadGatewayConfig } = await import('../src/config.ts')
  const {
    DEFAULT_AUDREN_PROGRAM_ID_STR,
    deriveBundlePda,
    deriveRentVaultPda,
    deriveTreePda,
  } = await import('../src/solana/audren.ts')
  const { CLASSIC_TOKEN_PROGRAM_ID_STR, TOKEN_2022_PROGRAM_ID_STR, deriveAta, CLASSIC_TOKEN_PROGRAM_ID, WSOL_MINT } =
    await import('../src/solana/codec.ts')

  const signer0 = makeSigner(31) // unfunded (0 lamports)
  const signer1 = makeSigner(32) // funded (2 SOL)
  const treeB58 = base58Encode(deriveTreePda(0, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const rentVaultB58 = base58Encode(deriveRentVaultPda(0, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const nextBundle1B58 = base58Encode(deriveBundlePda(0, 1n, DEFAULT_AUDREN_PROGRAM_ID_STR).address)

  const treeBuf = new Uint8Array(4_816)
  treeBuf.set(new TextEncoder().encode('AUDQTR01'), 0)
  treeBuf[8] = 2
  treeBuf[9] = 255
  treeBuf[10] = 254
  const tdv = new DataView(treeBuf.buffer)
  tdv.setUint32(12, 0, true)
  tdv.setBigUint64(16, 290n, true) // triggers bundle lookahead!
  tdv.setBigUint64(56, 290n >> 8n, true)
  for (let h = 0; h < 26; h++) {
    if ((290 >> h) & 1) {
      treeBuf[80 + h] = 1
      treeBuf[144 + (2 * h) * 32 + 31] = 1
    }
  }

  const poolAccount = makePoolStateMockAccount(0, 0)

  let sentWireB64 = null
  const lookaheadMock = installMockRpc((method, params) => {
    if (method === 'sendTransaction') {
      sentWireB64 = params[0]
      const wire = Buffer.from(params[0], 'base64')
      const sigStart = wire.length - wire[1] * 64
      return base58Encode(wire.subarray(sigStart, sigStart + 64))
    }
    if (method === 'getMultipleAccounts') {
      const addrs = params[0]
      return {
        context: { slot: 500 },
        value: addrs.map((a) => {
          if (a === POOL0_PDA_B58) return poolAccount
          if (a === signer0.pubkeyB58) return { lamports: 0, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
          if (a === signer1.pubkeyB58) return { lamports: 2_000_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
          if (a === treeB58) return { lamports: 5_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: [Buffer.from(treeBuf).toString('base64'), 'base64'] }
          if (a === rentVaultB58) return { lamports: 500_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
          if (a === nextBundle1B58) return null
          return { lamports: 2_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: [Buffer.alloc(64).toString('base64'), 'base64'] }
        }),
      }
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })
  try {
    const cfg = loadGatewayConfig({ CLUSTER: 'mainnet', RPC_URL, SEND_RPC_URL: RPC_URL })
    const { rpc } = createSqliteGuard()
    const summary = await runOpenPageLookahead({ cfg, signers: [signer0, signer1], guard: rpc })
    assert.equal(summary.pagesSubmitted, 1)
    assert.ok(sentWireB64)
    // First address in v1 wire message (offset 42..74) is the fee payer -> MUST be funded signer1, NOT unfunded signer0!
    const wire = Buffer.from(sentWireB64, 'base64')
    const feePayerB58 = base58Encode(wire.subarray(42, 74))
    assert.equal(feePayerB58, signer1.pubkeyB58, 'Lookahead cron MUST rotate to funded signer1 when signer0 is empty')
  } finally {
    lookaheadMock.restore()
  }

  // Refill cron:
  // (a) Non-Classic-Token-owned WSOL ATA is skipped safely (wsolBalance treated as 0)
  // (b) Ambiguous transport error during sendTransaction retains grace TTL instead of releasing lock immediately
  const wsolAta0B58 = base58Encode(deriveAta(signer0.pubkey, CLASSIC_TOKEN_PROGRAM_ID, WSOL_MINT))
  const wsolAta1B58 = base58Encode(deriveAta(signer1.pubkey, CLASSIC_TOKEN_PROGRAM_ID, WSOL_MINT))
  const wsolBytes = new Uint8Array(165)
  new DataView(wsolBytes.buffer).setBigUint64(64, 50_000_000n, true) // 0.05 WSOL

  let releasedGraceCalls = []
  const { rpc: refillGuardBase } = createSqliteGuard()
  const trackedRefillGuard = {
    ...refillGuardBase,
    releaseRefillLock: async (req) => {
      releasedGraceCalls.push(req.graceTtlMs ?? 0)
      return refillGuardBase.releaseRefillLock(req)
    },
  }
  const refillMock = installMockRpc((method, params) => {
    if (method === 'getMultipleAccounts') {
      const addrs = params[0]
      return {
        context: { slot: 500 },
        value: addrs.map((a) => {
          if (a === signer0.pubkeyB58) return { lamports: 50_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
          if (a === signer1.pubkeyB58) return { lamports: 50_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
          // signer0 WSOL ATA has wrong owner (Token-2022 instead of Classic Token) -> MUST skip!
          if (a === wsolAta0B58) return { lamports: 52_039_280, owner: TOKEN_2022_PROGRAM_ID_STR, data: [Buffer.from(wsolBytes).toString('base64'), 'base64'] }
          // signer1 WSOL ATA has valid Classic Token owner
          if (a === wsolAta1B58) return { lamports: 52_039_280, owner: CLASSIC_TOKEN_PROGRAM_ID_STR, data: [Buffer.from(wsolBytes).toString('base64'), 'base64'] }
          return null
        }),
      }
    }
    if (method === 'simulateTransaction') {
      return {
        context: { slot: 500 },
        value: {
          err: null,
          logs: [],
          accounts: [{ lamports: 100_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }],
        },
      }
    }
    if (method === 'sendTransaction') {
      throw new Error('504 Gateway Timeout (ambiguous send)')
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })
  try {
    const cfg = loadGatewayConfig({ CLUSTER: 'mainnet', RPC_URL, SEND_RPC_URL: RPC_URL })
    const results = await runWsolRefill({ cfg, signers: [signer0, signer1], guard: trackedRefillGuard })
    assert.equal(results[0].action, 'skipped_low_wsol', 'Non-Classic-Token-owned WSOL ATA must be ignored')
    assert.equal(results[1].action, 'sent_unconfirmed', 'Ambiguous refill send must report sent_unconfirmed')
    assert.ok(
      typeof results[1].signature === 'string' && results[1].signature.length >= 43,
      'Ambiguous refill send MUST preserve deterministic local tx signature',
    )
    assert.ok(
      releasedGraceCalls.some((ttl) => ttl > 0),
      `Ambiguous send error in refill MUST retain positive graceTtlMs, got ${JSON.stringify(releasedGraceCalls)}`,
    )
  } finally {
    refillMock.restore()
  }
})

test('reconcilePendingBroadcasts skips <30s rows, prunes nullifiers strictly after settlement, and protects unsettled WAL rows', async () => {
  const { RECONCILE_MIN_AGE_MS, reconcilePendingBroadcasts } = await import('../src/cron/reconcile.ts')
  const { db, core, rpc } = createSqliteGuard()
  const baseNow = Date.now()
  const cfg = loadGatewayConfig({ CLUSTER: 'devnet', RPC_URL, SEND_RPC_URL: RPC_URL })

  // 1. Fresh row (< 30s old) is skipped with ZERO RPC calls!
  const bYoung = core.begin({ clientIp: '198.51.100.1', nullifiers: ['nf-young'], payloadHash: '1'.repeat(64) }, baseNow)
  core.recordPendingBroadcast(
    {
      signature: 'sig-young',
      payerPubkey: signer.pubkeyB58,
      opKind: 'transfer',
      selfPaying: false,
      sponsoredLamports: 10_000,
      burnedFeeLamports: 5_000,
      lastValidBlockHeight: 1000,
      nullifiers: ['nf-young'],
      lockOwner: bYoung.lockOwner,
      payloadHash: '1'.repeat(64),
    },
    baseNow,
  )
  let rpcCalls = 0
  const youngMock = installMockRpc(() => {
    rpcCalls += 1
    return null
  })
  try {
    const summaryYoung = await reconcilePendingBroadcasts(cfg, rpc, baseNow + RECONCILE_MIN_AGE_MS - 1_000)
    assert.equal(summaryYoung.checked, 0)
    assert.equal(summaryYoung.stillPending, 1)
    assert.equal(rpcCalls, 0, 'Rows younger than 30s MUST be skipped with 0 RPC calls')
  } finally {
    youngMock.restore()
  }

  // 2. Mature row (>= 30s) + second young row: pruneExpiredNullifiers runs AFTER settlement AND preserves young WAL nullifier
  const matureNow = baseNow + RECONCILE_MIN_AGE_MS + 5_000
  const bFresh2 = core.begin({ clientIp: '198.51.100.2', nullifiers: ['nf-young-2'], payloadHash: '2'.repeat(64) }, matureNow - 5_000)
  core.recordPendingBroadcast(
    {
      signature: 'sig-young-2',
      payerPubkey: signer.pubkeyB58,
      opKind: 'transfer',
      selfPaying: false,
      sponsoredLamports: 10_000,
      burnedFeeLamports: 5_000,
      lastValidBlockHeight: 1000,
      nullifiers: ['nf-young-2'],
      lockOwner: bFresh2.lockOwner,
      payloadHash: '2'.repeat(64),
    },
    matureNow - 5_000,
  )

  const callOrder = []
  const trackedRpc = {
    ...rpc,
    settlePendingBroadcast: async (req) => {
      callOrder.push(`settle:${req.signature}:${req.outcome}`)
      return rpc.settlePendingBroadcast(req)
    },
    pruneExpiredNullifiers: async (h) => {
      callOrder.push(`prune:${h}`)
      return rpc.pruneExpiredNullifiers(h)
    },
  }
  const matureMock = installMockRpc((method) => {
    if (method === 'getGenesisHash') return 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG'
    if (method === 'getEpochInfo') return { epoch: 800, absoluteSlot: 22_000, blockHeight: 2000 } // > 1000 + 8!
    if (method === 'getSignatureStatuses') {
      return { context: { slot: 22_000 }, value: [null] } // sig-young expired on-chain
    }
    return buildStandardRpcHandler({ slot: 500 })(method, [])
  })
  try {
    const summaryMature = await reconcilePendingBroadcasts(cfg, trackedRpc, matureNow)
    assert.equal(summaryMature.expired, 1)
    assert.equal(summaryMature.stillPending, 1)
    assert.deepEqual(callOrder, ['settle:sig-young:expired', 'prune:2000'])
    // sig-young's nullifier was evicted after settlement, while sig-young-2 (still in pending_broadcasts) is PROTECTED!
    assert.equal(
      db.prepare('SELECT COUNT(*) AS cnt FROM inflight_nullifiers WHERE nf_hex = ?').get('nf-young').cnt,
      0,
    )
    assert.equal(
      db.prepare('SELECT COUNT(*) AS cnt FROM inflight_nullifiers WHERE nf_hex = ?').get('nf-young-2').cnt,
      1,
    )
  } finally {
    matureMock.restore()
  }
})

test('router hardening — idempotent replay suppresses audit hooks, getClientIp/getGeo, malformed blockhash 503, invalid CU 400, fee-quote amount=0 400, VaultGuard windowSlots bounds, verifyStatsBearer, and hook corsAllowHeaders', async () => {
  clearGatewayRuntimeCaches()
  const { MAX_VAULT_GUARD_WINDOW_SLOTS } = await import('@audren-xyz/sdk')
  const {
    ASSET_MODE_PUBLIC,
    DEFAULT_AUDREN_PROGRAM_ID_STR,
    WITHDRAW_FLAG_UNWRAP_WSOL,
    deriveVaultGuardPda,
  } = await import('../src/solana/audren.ts')
  const { createX402MicropaymentHook } = await import('../src/hooks/examples/x402-micropayment.ts')

  const env = {
    CLUSTER: 'mainnet',
    RPC_URL,
    SEND_RPC_URL: RPC_URL,
    FEE_MODEL: 'free',
    CORS_ORIGINS: '*',
    STATS_TOKEN: 'stats-only-secret',
    ADMIN_TOKEN: 'admin-super-secret',
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
  }

  // 1. Hook corsAllowHeaders auto-registration (x402 + custom valid + rejects malformed non-RFC7230 token)
  const x402 = createX402MicropaymentHook({
    facilitatorVerifyUrl: 'https://facilitator.example/verify',
    facilitatorSettleUrl: 'https://facilitator.example/settle',
    network: 'solana:mainnet',
    assetMint: WSOL_MINT_STR,
    amountBaseUnits: '1000',
    payToAddress: signer.pubkeyB58,
  })
  const customCorsHook = {
    corsAllowHeaders: ['X-Custom-Partner', 'bad header\r\ninject', 'also,invalid'],
  }
  const optRes = await handleGatewayRequest(
    new Request('https://gw.test/v1/relay/submit', { method: 'OPTIONS' }),
    env,
    makeMockExecCtx(),
    { extraHooks: [x402, customCorsHook] },
  )
  assert.equal(optRes.status, 204)
  const allowHeaders = (optRes.headers.get('access-control-allow-headers') ?? '')
    .split(',')
    .map((s) => s.trim())
  assert.ok(allowHeaders.includes('payment-signature'))
  assert.ok(allowHeaders.includes('x-custom-partner'))
  assert.equal(allowHeaders.some((h) => h.includes('bad') || h.includes('also')), false)

  // 2. getClientIp & getGeo work on non-Cloudflare runtimes (e.g. GeoIP blocking via getGeo)
  const geoEnv = { ...env, BLOCKED_COUNTRIES: 'KP', GEO_BLOCK_INFO: 'true' }
  const blockedGeoRes = await handleGatewayRequest(
    new Request('https://gw.test/v1/info'),
    geoEnv,
    makeMockExecCtx(),
    {
      getClientIp: () => '203.0.113.42',
      getGeo: () => ({ country: 'KP', regionCode: null }),
    },
  )
  assert.equal(blockedGeoRes.status, 403)
  assert.equal((await blockedGeoRes.json()).code, 'GEO_BLOCKED')

  // 3. GET /v1/fee-quote rejects amount=0 for withdraw and exec_escrow (still ignored on transfer)
  const { rpc } = createSqliteGuard()
  const stdMock = installMockRpc(buildStandardRpcHandler({ slot: 500 }))
  try {
    const qWithdrawZero = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=withdraw&mint=${WSOL_MINT_STR}&amount=0`),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qWithdrawZero.status, 400)
    assert.equal((await qWithdrawZero.json()).code, 'INVALID_REQUEST')

    const qExecZero = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=exec_escrow&mint=${WSOL_MINT_STR}&amount=0`),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qExecZero.status, 400)
    assert.equal((await qExecZero.json()).code, 'INVALID_REQUEST')

    const qTransferZero = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=transfer&mint=${WSOL_MINT_STR}&amount=0`),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qTransferZero.status, 200)

    // 4. Invalid body.computeUnitLimit rejected 400 BEFORE guard.begin()
    let beginCalls = 0
    const spyGuard = {
      ...rpc,
      begin: async (req) => {
        beginCalls += 1
        return rpc.begin(req)
      },
    }
    const basePayload = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 230 })
    for (const badCu of [0, -100, 1.5, 1_400_001, '200000']) {
      const rBadCu = await handleGatewayRequest(
        new Request('https://gw.test/v1/relay/submit', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ ...basePayload, computeUnitLimit: badCu }),
        }),
        env,
        makeMockExecCtx(),
        { guardOverride: spyGuard },
      )
      assert.equal(rBadCu.status, 400)
      assert.equal((await rBadCu.json()).code, 'INVALID_REQUEST')
    }
    assert.equal(beginCalls, 0, 'Invalid computeUnitLimit MUST fail before guard.begin / payloadHash')

    // 5. Idempotent replay suppresses duplicate onAfterSubmit / audit webhook emissions!
    let afterSubmitCount = 0
    const auditHook = {
      onAfterSubmit() {
        afterSubmitCount += 1
      },
    }
    const replayPayload = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 231 })
    const exec1 = makeMockExecCtx()
    const firstSubmit = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(replayPayload),
      }),
      env,
      exec1,
      {
        guardOverride: rpc,
        extraHooks: [auditHook],
        getClientIp: () => '203.0.113.99',
      },
    )
    await exec1.flush()
    assert.equal(firstSubmit.status, 200)
    assert.equal(afterSubmitCount, 1)

    const exec2 = makeMockExecCtx()
    const replaySubmit = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(replayPayload),
      }),
      env,
      exec2,
      {
        guardOverride: rpc,
        extraHooks: [auditHook],
        getClientIp: () => '203.0.113.99',
      },
    )
    await exec2.flush()
    assert.equal(replaySubmit.status, 200)
    const replayBody = await replaySubmit.json()
    assert.equal(replayBody.idempotentReplay, true)
    assert.equal(afterSubmitCount, 1, 'Idempotent replay MUST NOT re-fire onAfterSubmit / audit webhooks')

    // 6. verifyStatsBearer accepts both statsToken and adminToken unconditionally and rejects invalid tokens
    const sStats = await handleGatewayRequest(
      new Request('https://gw.test/v1/stats', { headers: { authorization: 'Bearer stats-only-secret' } }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(sStats.status, 200)
    const sAdmin = await handleGatewayRequest(
      new Request('https://gw.test/v1/stats', { headers: { authorization: 'Bearer admin-super-secret' } }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(sAdmin.status, 200)
    const sWrong = await handleGatewayRequest(
      new Request('https://gw.test/v1/stats', { headers: { authorization: 'Bearer wrong-token' } }),
      env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(sWrong.status, 401)
  } finally {
    stdMock.restore()
  }

  // 7. Malformed getLatestBlockhash lastValidBlockHeight (0 / non-integer) fails closed 503 RPC_UNAVAILABLE
  const badBhMock = installMockRpc((method, params) => {
    if (method === 'getLatestBlockhash') {
      return { value: { blockhash: makePubkey(88).b58, lastValidBlockHeight: 0 } }
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })
  try {
    const { rpc: bhGuard } = createSqliteGuard()
    const rBadBh = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 232 })),
      }),
      env,
      makeMockExecCtx(),
      { guardOverride: bhGuard },
    )
    assert.equal(rBadBh.status, 503)
    assert.equal((await rBadBh.json()).code, 'RPC_UNAVAILABLE')
  } finally {
    badBhMock.restore()
  }

  // 8. Static VaultGuard pre-flight rejects windowSlots === 0n and windowSlots > MAX_VAULT_GUARD_WINDOW_SLOTS (no Retry-After, 0 simulations)
  const wsolVgB58 = base58Encode(deriveVaultGuardPda(0, WSOL_MINT_STR, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const makeVgAccount = (windowSlots) => {
    const buf = new Uint8Array(96)
    buf.set(new TextEncoder().encode('AUDQVG01'), 0)
    buf[8] = 2
    buf[9] = 255
    buf[10] = 1 // enabled
    const dv = new DataView(buf.buffer)
    dv.setUint32(12, 0, true) // poolId
    buf.set(base58Decode(WSOL_MINT_STR), 16)
    dv.setBigUint64(48, 1_000_000_000n, true) // maxOutflow
    dv.setBigUint64(56, windowSlots, true) // windowSlots
    dv.setBigUint64(64, 0n, true) // usedOutflow
    dv.setBigUint64(72, 500n, true) // lastSlot
    dv.setBigUint64(80, 0n, true) // maxSingleTx
    return {
      lamports: 2_000_000,
      owner: DEFAULT_AUDREN_PROGRAM_ID_STR,
      data: [Buffer.from(buf).toString('base64'), 'base64'],
    }
  }
  for (const [idx, badWindow] of [
    [233, 0n],
    [234, MAX_VAULT_GUARD_WINDOW_SLOTS + 1n],
  ]) {
    let simCalls = 0
    const vgMock = installMockRpc((method, params) => {
      if (method === 'simulateTransaction') simCalls += 1
      if (method === 'getMultipleAccounts') {
        const base = buildStandardRpcHandler({ slot: 500 })(method, params)
        const addrs = params[0]
        return {
          ...base,
          value: addrs.map((a, i) => (a === wsolVgB58 ? makeVgAccount(badWindow) : base.value[i])),
        }
      }
      return buildStandardRpcHandler({
        slot: 500,
        genesisHash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
      })(method, params)
    })
    try {
      const { rpc: vgGuard } = createSqliteGuard()
      const rVg = await handleGatewayRequest(
        new Request('https://gw.test/v1/relay/submit', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(
            makeValidTransactPayload({
              payerB58: signer.pubkeyB58,
              assetMode: ASSET_MODE_PUBLIC,
              outputMask: 0,
              flags: WITHDRAW_FLAG_UNWRAP_WSOL,
              publicAmountOut: 1_000_000n,
              nf0Byte: idx,
            }),
          ),
        }),
        env,
        makeMockExecCtx(),
        { guardOverride: vgGuard },
      )
      assert.equal(rVg.status, 429)
      assert.equal((await rVg.json()).code, 'OUTFLOW_CAP_EXCEEDED')
      assert.equal(rVg.headers.get('retry-after'), null, 'Static invalid windowSlots must omit Retry-After')
      assert.equal(simCalls, 0, 'Static VaultGuard rejection must happen pre-simulation')
    } finally {
      vgMock.restore()
    }
  }
})

test('Fresh-eyes security regressions: unsigned simulation tx, strict subsidy booleans, u64::MAX payloadHash, and x402 replay cleanup', async () => {
  clearGatewayRuntimeCaches()
  const baseEnv = {
    CLUSTER: 'devnet',
    FEE_MODEL: 'free',
    RPC_URL,
    SEND_RPC_URL: RPC_URL,
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
  }

  // 1. Strict boolean validation for ALLOW_PUBLIC_ONBOARDING_SUBSIDY & ALLOW_MICRO_SUBSIDY
  for (const [k, v] of [
    ['ALLOW_PUBLIC_ONBOARDING_SUBSIDY', 'tru'],
    ['ALLOW_MICRO_SUBSIDY', 'nope'],
  ]) {
    const rBadBool = await handleGatewayRequest(
      new Request('https://gw.test/v1/info'),
      { ...baseEnv, [k]: v },
      makeMockExecCtx(),
    )
    assert.equal(rBadBool.status, 503, `${k}="${v}" must fail closed 503`)
    assert.equal((await rBadBool.json()).code, 'POLICY_ERROR')
  }

  // 2. Simulation wire bytes MUST carry an all-zero 64-byte dummy signature (never a live fee-payer signature)
  const simSigs = []
  const sentSigs = []
  const stdHandler = buildStandardRpcHandler({
    slot: 700,
    genesisHash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
  })
  const rpcMock = installMockRpc(async (method, params) => {
    if (method === 'simulateTransaction') {
      const wire = Buffer.from(params[0], 'base64')
      // Solana Transaction v1 (0x81): [messageBytes..., sig0(64 bytes)]
      simSigs.push(wire.subarray(wire.length - 64))
    } else if (method === 'sendTransaction') {
      const wire = Buffer.from(params[0], 'base64')
      sentSigs.push(wire.subarray(wire.length - 64))
    }
    return stdHandler(method, params)
  })
  try {
    const { rpc } = createSqliteGuard()
    // 2a. Denied in onBeforeBroadcast -> simulate got 64 zero bytes; sendTransaction never called
    const deniedPayload = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 241 })
    const rDenied = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(deniedPayload),
      }),
      baseEnv,
      makeMockExecCtx(),
      {
        guardOverride: rpc,
        extraHooks: [{ onBeforeBroadcast: () => ({ allow: false, status: 403, code: 'POLICY_DENIED' }) }],
      },
    )
    assert.equal(rDenied.status, 403)
    assert.equal(simSigs.length, 1)
    assert.ok(simSigs[0].every((b) => b === 0), 'simulateTransaction MUST receive 64-byte all-zero placeholder signature')
    assert.equal(sentSigs.length, 0, 'Denied submit MUST NOT broadcast')

    // 2b. Approved -> simulate got 64 zero bytes; sendTransaction got non-zero real Ed25519 signature
    const okPayload = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 242 })
    const rOk = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(okPayload),
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(rOk.status, 200)
    assert.equal(simSigs.length, 2)
    assert.ok(simSigs[1].every((b) => b === 0), 'Approved submit simulation MUST still use all-zero signature')
    assert.equal(sentSigs.length, 1)
    assert.ok(sentSigs[0].some((b) => b !== 0), 'Broadcast tx MUST carry real non-zero Ed25519 signature')

    // 3. computeSubmitPayloadHash MUST NOT collide priorityFeeLamports: undefined vs u64::MAX
    const rCollision = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ ...okPayload, priorityFeeLamports: '18446744073709551615' }),
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(rCollision.status, 409, 'u64::MAX priorityFeeLamports MUST NOT collide with omitted priorityFeeLamports')
    assert.equal((await rCollision.json()).code, 'NULLIFIER_IN_FLIGHT')

    // 4. Idempotent replay invokes onIdempotentReplay (releasing stateful hook reservations) without firing onAfterSubmit
    let replayCleanups = 0
    let afterSubmits = 0
    const replayHook = {
      onIdempotentReplay() {
        replayCleanups += 1
      },
      onAfterSubmit() {
        afterSubmits += 1
      },
    }
    const rReplay = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(okPayload),
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc, extraHooks: [replayHook] },
    )
    assert.equal(rReplay.status, 200)
    assert.equal((await rReplay.json()).idempotentReplay, true)
    assert.equal(replayCleanups, 1, 'onIdempotentReplay MUST run on cached replay')
    assert.equal(afterSubmits, 0, 'onAfterSubmit MUST remain suppressed on cached replay')
  } finally {
    rpcMock.restore()
  }
})

test('fetchLiveRentSchedule surfaces vkId=null without caching synthetic 0 during PoolState RPC degradation', async () => {
  const { clearRentCache, fetchLiveRentSchedule } = await import('../src/solana/rpc.ts')
  clearRentCache()
  const rotatedPool = makePoolStateMockAccount(0, 0, 1)
  let poolAvailable = false
  const degradedMock = installMockRpc((method, params) => {
    if (method === 'getMultipleAccounts') {
      const addrs = params[0]
      return {
        context: { slot: 600 },
        value: addrs.map((a) => {
          if (a === POOL0_PDA_B58) return poolAvailable ? rotatedPool : null
          return null
        }),
      }
    }
    return buildStandardRpcHandler({ slot: 600 })(method, params)
  })
  try {
    const degraded = await fetchLiveRentSchedule(RPC_URL, DEFAULT_AUDREN_PROGRAM_ID_STR, 0)
    assert.equal(degraded.vkId, null, 'Degraded PoolState read MUST surface vkId=null, never synthetic 0')
    poolAvailable = true
    const recovered = await fetchLiveRentSchedule(RPC_URL, DEFAULT_AUDREN_PROGRAM_ID_STR, 0)
    assert.equal(recovered.vkId, 1, 'Once PoolState recovers, live vkId=1 MUST be fetched immediately without 5m stale cache')
  } finally {
    degradedMock.restore()
    clearRentCache()
  }
})

test('wrong-cluster genesis 503 RPC_CLUSTER_MISMATCH, idempotent replay survives LOW_BALANCE, accurate reverted/unconfirmed outcome fees, and partial-RPC reconcile', async () => {
  clearGatewayRuntimeCaches()
  const { reconcilePendingBroadcasts } = await import('../src/cron/reconcile.ts')
  const { loadGatewayConfig } = await import('../src/config.ts')
  const { DEVNET_GENESIS_HASH } = await import('../src/solana/rpc.ts')

  const baseEnv = {
    CLUSTER: 'mainnet',
    RPC_URL,
    SEND_RPC_URL: RPC_URL,
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
    FEE_MODEL: 'free',
    ALLOW_MICRO_SUBSIDY: 'true',
  }

  // 1. Wrong-cluster genesis hash MUST reject fail-closed with 503 RPC_CLUSTER_MISMATCH BEFORE signing/sendTransaction
  let sentOnWrongCluster = 0
  const wrongGenesisMock = installMockRpc((method, params) => {
    if (method === 'sendTransaction') {
      sentOnWrongCluster++
      return '5' + '9'.repeat(87)
    }
    return buildStandardRpcHandler({ slot: 700, genesisHash: DEVNET_GENESIS_HASH })(method, params)
  })
  try {
    const { rpc } = createSqliteGuard()
    const payload = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 201 })
    const r = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(r.status, 503)
    assert.equal((await r.json()).code, 'RPC_CLUSTER_MISMATCH')
    assert.equal(sentOnWrongCluster, 0, 'Wrong-cluster RPC MUST NEVER invoke sendTransaction')
  } finally {
    wrongGenesisMock.restore()
    clearGatewayRuntimeCaches()
  }

  // 2. Idempotent replay MUST succeed even if payer balance subsequently dropped below LOW_BALANCE_LAMPORTS
  let payerLamports = 2_000_000_000
  const replayLowBalMock = installMockRpc((method, params) => {
    if (method === 'getMultipleAccounts') {
      const base = buildStandardRpcHandler({ slot: 705 })(method, params)
      const addrs = params[0]
      return {
        context: base.context,
        value: base.value.map((acc, idx) =>
          addrs[idx] === signer.pubkeyB58 && acc ? { ...acc, lamports: payerLamports } : acc,
        ),
      }
    }
    return buildStandardRpcHandler({ slot: 705 })(method, params)
  })
  try {
    const { rpc } = createSqliteGuard()
    const payload = makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 202 })
    const r1 = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(r1.status, 200)
    const j1 = await r1.json()
    // Now drop payer balance below LOW_BALANCE_LAMPORTS and clear payer balance cache via clearGatewayRuntimeCaches
    payerLamports = 1_000_000
    clearGatewayRuntimeCaches()
    const r2 = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(payload),
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(r2.status, 200, 'Idempotent retry MUST return prior receipt even when payer is below LOW_BALANCE_LAMPORTS')
    const j2 = await r2.json()
    assert.equal(j2.idempotentReplay, true)
    assert.equal(j2.signature, j1.signature)
  } finally {
    replayLowBalMock.restore()
    clearGatewayRuntimeCaches()
  }

  // 3. Reverted tx emits feePaidUnits='0' & openedPagesCount=0; ambiguous send emits feePaidUnits=null
  const outcomes = []
  const captureHook = {
    name: 'capture-outcomes',
    onAfterSubmit(_ctx, outcome) {
      outcomes.push(outcome)
    },
  }
  const revertMock = installMockRpc((method, params) => {
    if (method === 'getSignatureStatuses') {
      return { value: [{ confirmationStatus: 'confirmed', err: { InstructionError: [0, { Custom: 6001 }] }, slot: 710 }] }
    }
    return buildStandardRpcHandler({ slot: 710 })(method, params)
  })
  try {
    const { rpc } = createSqliteGuard()
    const rRev = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 203 })),
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc, extraHooks: [captureHook] },
    )
    assert.equal(rRev.status, 422)
    assert.equal(outcomes[0]?.status, 'reverted')
    assert.equal(outcomes[0]?.feePaidUnits, '0')
    assert.equal(outcomes[0]?.openedPagesCount, 0)
  } finally {
    revertMock.restore()
    clearGatewayRuntimeCaches()
  }

  const ambigMock = installMockRpc((method, params) => {
    if (method === 'sendTransaction') {
      return { __rpcError: { code: -32005, message: 'Node is unhealthy' } }
    }
    return buildStandardRpcHandler({ slot: 711 })(method, params)
  })
  try {
    const { rpc } = createSqliteGuard()
    const rAmb = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 204 })),
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc, extraHooks: [captureHook] },
    )
    assert.equal(rAmb.status, 202)
    assert.equal(outcomes[1]?.status, 'sent_unconfirmed')
    assert.equal(outcomes[1]?.feePaidUnits, null)
  } finally {
    ambigMock.restore()
    clearGatewayRuntimeCaches()
  }

  // 4. reconcilePendingBroadcasts settles confirmed statuses even when getBlockHeight fails,
  //    and rejects truncated getSignatureStatuses arrays without false expiration.
  const { core, rpc: recGuard } = createSqliteGuard()
  const now = 1_760_000_000_000
  core.recordPendingBroadcast(
    {
      signature: 'sig-r5-confirmed',
      payerPubkey: signer.pubkeyB58,
      ipHash: 'ip',
      opKind: 'transfer',
      selfPaying: false,
      sponsoredLamports: 10_000,
      burnedFeeLamports: 5_000,
      lastValidBlockHeight: 5000,
      nullifiers: [],
    },
    now - 60_000,
  )
  core.recordPendingBroadcast(
    {
      signature: 'sig-r5-null',
      payerPubkey: signer.pubkeyB58,
      ipHash: 'ip',
      opKind: 'transfer',
      selfPaying: false,
      sponsoredLamports: 10_000,
      burnedFeeLamports: 5_000,
      lastValidBlockHeight: 5000,
      nullifiers: [],
    },
    now - 60_000,
  )
  const cfg = loadGatewayConfig({ CLUSTER: 'mainnet', RPC_URL, SEND_RPC_URL: RPC_URL })

  clearGatewayRuntimeCaches()
  const MAINNET_GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d'
  // 4a. Truncated status array (length 1 for 2 pending) MUST NOT expire missing entry
  const truncMock = installMockRpc((method) => {
    if (method === 'getGenesisHash') return MAINNET_GENESIS
    if (method === 'getEpochInfo') return { epoch: 800, absoluteSlot: 1_050_000, blockHeight: 999_999 }
    if (method === 'getSignatureStatuses') {
      return { context: { slot: 1_050_000 }, value: [{ confirmationStatus: 'confirmed', err: null }] }
    }
    return null
  })
  try {
    const sumTrunc = await reconcilePendingBroadcasts(cfg, recGuard, now)
    assert.equal(sumTrunc.confirmed, 0)
    assert.equal(sumTrunc.expired, 0)
    assert.equal(sumTrunc.stillPending, 2)
  } finally {
    truncMock.restore()
  }

  // 4a-bis (regression): lagging statusContextSlot (< epochInfo.absoluteSlot) OR missing context.slot
  // MUST suppress block-height expiry even when statusContextSlot >> blockHeight (slot vs height mismatch guard).
  for (const laggingStatusResp of [
    { context: { slot: 1_049_990 }, value: [null, null] }, // 10 slots behind epoch absoluteSlot 1_050_000 (> blockHeight 999_999!)
    { value: [null, null] }, // missing context.slot
  ]) {
    const lagMock = installMockRpc((method) => {
      if (method === 'getGenesisHash') return MAINNET_GENESIS
      if (method === 'getEpochInfo') return { epoch: 800, absoluteSlot: 1_050_000, blockHeight: 999_999 }
      if (method === 'getSignatureStatuses') return laggingStatusResp
      return null
    })
    try {
      const sumLag = await reconcilePendingBroadcasts(cfg, recGuard, now)
      assert.equal(
        sumLag.expired,
        0,
        'Lagging statusContextSlot (< absoluteSlot) or missing context.slot MUST suppress expiry',
      )
      assert.equal(sumLag.stillPending, 2)
    } finally {
      lagMock.restore()
    }
  }

  // 4b. Full-length statuses with failing getEpochInfo MUST still settle sig-r5-confirmed,
  //     AND MUST NOT expire sig-r5-null (positive lastValidBlockHeight) even past 10m wall-clock age!
  const partialMock = installMockRpc((method) => {
    if (method === 'getGenesisHash') return MAINNET_GENESIS
    if (method === 'getSignatureStatuses') {
      return {
        context: { slot: 1_050_000 },
        value: [{ confirmationStatus: 'confirmed', err: null, slot: 1_049_999 }, null],
      }
    }
    if (method === 'getEpochInfo') {
      return { __rpcError: { code: -32005, message: 'epoch info unavailable' } }
    }
    return null
  })
  try {
    const sumPartial = await reconcilePendingBroadcasts(cfg, recGuard, now)
    assert.equal(sumPartial.confirmed, 1, 'Confirmed status MUST settle even if getEpochInfo fails')
    assert.equal(sumPartial.expired, 0, 'Null status with positive lastValidBlockHeight MUST stay pending when getEpochInfo fails')
    assert.equal(sumPartial.stillPending, 1)

    // Even 20 minutes later with getEpochInfo still failing, positive lastValidBlockHeight MUST NOT expire on wall-clock age
    const oldPartialMock = installMockRpc((method) => {
      if (method === 'getGenesisHash') return MAINNET_GENESIS
      if (method === 'getSignatureStatuses') return { context: { slot: 1_050_000 }, value: [null] }
      if (method === 'getEpochInfo') return { __rpcError: { code: -32005, message: 'unavailable' } }
      return null
    })
    try {
      const sumOld = await reconcilePendingBroadcasts(cfg, recGuard, now + 20 * 60_000)
      assert.equal(sumOld.expired, 0, 'Positive lastValidBlockHeight row MUST NOT expire solely on 10m age when getBlockHeight fails')
      assert.equal(sumOld.stillPending, 1)
    } finally {
      oldPartialMock.restore()
    }
  } finally {
    partialMock.restore()
  }
})

test('Hardening regressions: /health 503 on configErrors, /v1/info lowBalance, quote payer rotation & exhausted 429, config gates, innocenceProof 400, and non-CF cf-connecting-ip isolation', async () => {
  clearGatewayRuntimeCaches()
  const signerLow = makeSigner(190)
  const signerOk = makeSigner(191)
  const baseEnv = {
    CLUSTER: 'devnet',
    RPC_URL,
    RELAYER_SECRETS_JSON: JSON.stringify([signerLow.secretB64, signerOk.secretB64]),
    FEE_MODEL: 'hybrid',
    ALLOW_PUBLIC_ONBOARDING_SUBSIDY: 'true',
  }

  // 1. Strict config validation gates
  const badJwtCfg = loadGatewayConfig({
    ...baseEnv,
    AUTH_MODE: 'jwt',
    JWT_JWKS_URL: 'https://idp.example.com/.well-known/jwks.json',
  })
  assert.ok(badJwtCfg.configErrors.some((e) => e.includes('JWT_ISSUER')))
  assert.ok(badJwtCfg.configErrors.some((e) => e.includes('JWT_AUDIENCE')))

  const badOffchainCfg = loadGatewayConfig({ ...baseEnv, FEE_MODEL: 'offchain', AUTH_MODE: 'none' })
  assert.ok(badOffchainCfg.configErrors.some((e) => e.includes('FEE_MODEL="offchain"')))

  const badApikeyCfg = loadGatewayConfig({ ...baseEnv, AUTH_MODE: 'apikey', API_KEYS_JSON: '[]' })
  assert.ok(badApikeyCfg.configErrors.some((e) => e.includes('API_KEYS_JSON')))

  const badAuditCfg = loadGatewayConfig({ ...baseEnv, AUDIT_WEBHOOK_URL: 'http://169.254.169.254/latest' })
  assert.ok(badAuditCfg.configErrors.some((e) => e.includes('AUDIT_WEBHOOK_URL')))

  // 2. /health returns 503 { ok: false, configured: false } when configErrors.length > 0
  const { rpc } = createSqliteGuard()
  const badHealthRes = await handleGatewayRequest(
    new Request('https://gw.test/health'),
    { ...baseEnv, FEE_MODEL: 'offchain', AUTH_MODE: 'none' },
    makeMockExecCtx(),
    { guardOverride: rpc },
  )
  assert.equal(badHealthRes.status, 503)
  const badHealthJson = await badHealthRes.json()
  assert.equal(badHealthJson.ok, false)
  assert.equal(badHealthJson.configured, false)

  // 3. /v1/info exposes lowBalance and /v1/fee-quote rotates to funded signer + rejects depleted explicit payer
  clearGatewayRuntimeCaches()
  const mock = installMockRpc(
    buildStandardRpcHandler({
      genesisHash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
      accounts: {
        [signerLow.pubkeyB58]: {
          lamports: 1_000_000,
          owner: '11111111111111111111111111111111',
          data: ['', 'base64'],
        },
        [signerOk.pubkeyB58]: {
          lamports: 500_000_000,
          owner: '11111111111111111111111111111111',
          data: ['', 'base64'],
        },
      },
    }),
  )
  try {
    const infoRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/info'),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(infoRes.status, 200)
    const infoJson = await infoRes.json()
    assert.equal(infoJson.lowBalance, false)
    assert.equal(infoJson.relayerPubkey, signerOk.pubkeyB58)

    // Default quote picks funded signerOk (not depleted signerLow)
    const qOk = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=transfer'),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qOk.status, 200)
    assert.equal((await qOk.json()).relayerPubkey, signerOk.pubkeyB58)

    // Explicitly requesting depleted signerLow fails fast with 503 LOW_BALANCE
    const qLow = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=transfer&relayerPubkey=${signerLow.pubkeyB58}`),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qLow.status, 503)
    assert.equal((await qLow.json()).code, 'LOW_BALANCE')

    // Starter hybrid (no FVK) with exhausted daily budget returns 429 RATE_LIMITED + Retry-After at quote time
    const qExhausted = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=transfer'),
      { ...baseEnv, MAX_DAILY_SPONSORED_SOL: '0' },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qExhausted.status, 429)
    assert.equal((await qExhausted.json()).code, 'RATE_LIMITED')
    assert.ok(Number(qExhausted.headers.get('retry-after')) > 0)

    // Malformed innocenceProof returns 400 INVALID_REQUEST instead of silently dropping
    const payload = makeValidTransactPayload({ payerB58: signerOk.pubkeyB58, nf0Byte: 192 })
    const badInn = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          cluster: 'devnet',
          ...payload,
          innocenceProof: { aspId: 'x', aspRootHex: 'not-64-hex', proofB64: 'AAAA' },
        }),
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(badInn.status, 400)
    assert.equal((await badInn.json()).code, 'INVALID_REQUEST')

    // Outside Cloudflare (no request.cf and no getClientIp), spoofed cf-connecting-ip headers collapse to shared 'unknown' bucket
    const { rpc: spoofRpc } = createSqliteGuard()
    const seenIps = []
    const spyHook = {
      onRequest: async (ctx) => {
        seenIps.push(ctx.clientIp)
        return { allow: true }
      },
    }
    await handleGatewayRequest(
      new Request('https://gw.test/v1/info', {
        headers: { 'cf-connecting-ip': '198.51.100.77' },
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: spoofRpc, extraHooks: [spyHook] },
    )
    assert.equal(seenIps[0], 'unknown', 'Non-Cloudflare runtime without getClientIp MUST ignore spoofed cf-connecting-ip')
  } finally {
    mock.restore()
  }
})

test('Round 2 Gateway regressions: M11 target/pause quote gates, M12 fail-closed guard, M13 x402 deferred quote settle, M15 draining signer, Claude MEDIUM hook-sponsored self-pay, L17/L18/M08 config & u64 bounds', async () => {
  const { createX402MicropaymentHook } = await import('../src/hooks/examples/x402-micropayment.ts')
  const { loadGatewayConfig } = await import('../src/config.ts')
  clearGatewayRuntimeCaches()

  // L17: AUTH_MODE=none with AUTH_REQUIRED=true or REQUIRE_AUTH_ON_INFO=true must produce configErrors
  assert.ok(
    loadGatewayConfig({ AUTH_MODE: 'none', AUTH_REQUIRED: 'true' }).configErrors.some((e) =>
      e.includes('AUTH_MODE="none"'),
    ),
    'L17: must reject AUTH_MODE=none + AUTH_REQUIRED=true',
  )
  assert.ok(
    loadGatewayConfig({ AUTH_MODE: 'none', REQUIRE_AUTH_ON_INFO: 'true' }).configErrors.some((e) =>
      e.includes('AUTH_MODE="none"'),
    ),
    'L17: must reject AUTH_MODE=none + REQUIRE_AUTH_ON_INFO=true',
  )

  // M08 contract test: Policy Builder boundary values pass loadGatewayConfig; out-of-range values fail
  const validBuilderCfg = loadGatewayConfig({
    CLUSTER: 'mainnet',
    FEE_MODEL: 'hybrid',
    RPC_URL: 'https://rpc.example.com',
    SPONSORED_COOLDOWN_SEC: '3600',
    SELF_PAY_PER_IP_PER_10M: '10000',
    JWT_RATE_LIMIT_PER_MIN: '10000',
    MAX_DAILY_SPONSORED_SOL: '0.000000001',
    AUTH_MODE: 'apikey',
    AUTH_REQUIRED: 'true',
    API_KEYS_JSON: JSON.stringify([{ keySha256Hex: 'a'.repeat(64), callerId: 'builder-client' }]),
  })
  assert.deepEqual(validBuilderCfg.configErrors, [], 'M08: Policy Builder max boundary values must pass loadGatewayConfig')
  assert.ok(loadGatewayConfig({ SPONSORED_COOLDOWN_SEC: '3601' }).configErrors.length > 0)
  assert.ok(loadGatewayConfig({ SELF_PAY_PER_IP_PER_10M: '10001' }).configErrors.length > 0)
  assert.ok(loadGatewayConfig({ JWT_RATE_LIMIT_PER_MIN: '10001' }).configErrors.length > 0)
  assert.ok(loadGatewayConfig({ MAX_DAILY_SPONSORED_SOL: '0.0000000001' }).configErrors.length > 0)

  const signerNew = makeSigner(211)
  const signerOld = makeSigner(212)
  const allowedTarget = base58Encode(new Uint8Array(32).fill(0x61))
  const blockedTarget = base58Encode(new Uint8Array(32).fill(0x62))
  let poolPausedLevel = 0
  let payerLamports = 2_000_000_000
  let x402Settles = 0

  const dynamicAccounts = {}
  const syncDynamicAccounts = () => {
    dynamicAccounts[signerNew.pubkeyB58] = {
      lamports: payerLamports,
      owner: '11111111111111111111111111111111',
      data: ['', 'base64'],
    }
    dynamicAccounts[signerOld.pubkeyB58] = {
      lamports: payerLamports,
      owner: '11111111111111111111111111111111',
      data: ['', 'base64'],
    }
    dynamicAccounts[POOL0_PDA_B58] = makePoolStateMockAccount(0, poolPausedLevel)
  }
  syncDynamicAccounts()

  const feeAtaNew = base58Encode(
    deriveAta(
      signerNew.pubkey,
      base58Decode('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA'),
      base58Decode(WSOL_MINT_STR),
    ),
  )
  const makeWsolAta = (amount) => {
    const buf = new Uint8Array(165)
    buf.set(base58Decode(WSOL_MINT_STR), 0)
    buf.set(signerNew.pubkey, 32)
    new DataView(buf.buffer).setBigUint64(64, amount, true)
    buf[108] = 1
    return {
      lamports: 2_039_280,
      owner: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
      data: [toBase64(buf), 'base64'],
    }
  }
  dynamicAccounts[feeAtaNew] = makeWsolAta(0n)
  // Codex M08: Classic SPL USDC mint with missing fee-recipient ATA (needsFeeAtaSetup = true)
  const usdcMintB58 = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
  const makeClassicMint = (decimals) => {
    const buf = new Uint8Array(82)
    buf[44] = decimals
    buf[45] = 1 // isInitialized
    return {
      lamports: 1_461_600,
      owner: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
      data: [toBase64(buf), 'base64'],
    }
  }
  const makeUsdcAta = (amount) => {
    const buf = new Uint8Array(165)
    buf.set(base58Decode(usdcMintB58), 0)
    buf.set(signerNew.pubkey, 32)
    new DataView(buf.buffer).setBigUint64(64, amount, true)
    buf[108] = 1
    return {
      lamports: 2_039_280,
      owner: 'TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA',
      data: [toBase64(buf), 'base64'],
    }
  }
  const feeUsdcAtaNew = base58Encode(
    deriveAta(
      signerNew.pubkey,
      base58Decode('TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA'),
      base58Decode(usdcMintB58),
    ),
  )
  const usdcVaultGuardPda = base58Encode(
    deriveVaultGuardPda(0, usdcMintB58, DEFAULT_AUDREN_PROGRAM_ID_STR).address,
  )
  dynamicAccounts[usdcMintB58] = makeClassicMint(6)
  dynamicAccounts[feeUsdcAtaNew] = null
  dynamicAccounts[usdcVaultGuardPda] = null

  const baseRpc = buildStandardRpcHandler({
    accounts: dynamicAccounts,
    postAccounts: {
      [signerOld.pubkeyB58]: {
        lamports: 1_998_000_000,
        owner: '11111111111111111111111111111111',
        data: ['', 'base64'],
      },
      [signerNew.pubkeyB58]: {
        lamports: 1_998_000_000,
        owner: '11111111111111111111111111111111',
        data: ['', 'base64'],
      },
      [feeAtaNew]: makeWsolAta(5_000_000n),
      [feeUsdcAtaNew]: makeUsdcAta(1_500_000n),
    },
  })
  const mock = installMockRpc((method, params) => {
    syncDynamicAccounts()
    return baseRpc(method, params)
  })
  const origFetchWrapped = globalThis.fetch
  const x402VerifyBodies = []
  const x402SettleBodies = []
  globalThis.fetch = async (url, init) => {
    const s = String(url)
    if (s.includes('facilitator.test/verify')) {
      const body = JSON.parse(String(init?.body ?? '{}'))
      x402VerifyBodies.push(body)
      return new Response(JSON.stringify({ isValid: true, payer: 'x402-payer-r2' }), { status: 200 })
    }
    if (s.includes('facilitator.test/settle')) {
      const body = JSON.parse(String(init?.body ?? '{}'))
      x402SettleBodies.push(body)
      x402Settles++
      return new Response(JSON.stringify({ success: true, transaction: '5x402tx' }), { status: 200 })
    }
    return origFetchWrapped(url, init)
  }

  try {
    const { rpc } = createSqliteGuard()
    const baseEnv = {
      CLUSTER: 'mainnet',
      FEE_MODEL: 'hybrid',
      ALLOW_PUBLIC_ONBOARDING_SUBSIDY: 'true',
      ALLOW_MICRO_SUBSIDY: 'true',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signerNew.secretB64, signerOld.secretB64]),
      DRAINING_RELAYER_PUBKEYS: signerOld.pubkeyB58,
      ALLOWED_TARGET_PROGRAMS: allowedTarget,
    }

    // M15: Draining signer excluded from /v1/info and /v1/fee-quote (even when explicitly requested), while /v1/relay/submit still accepts it!
    const infoRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/info'),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(infoRes.status, 200)
    const infoJson = await infoRes.json()
    assert.equal(infoJson.relayerPubkey, signerNew.pubkeyB58)
    assert.deepEqual(infoJson.relayerPubkeys, [signerNew.pubkeyB58])

    const qExplicitOld = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=transfer&relayerPubkey=${signerOld.pubkeyB58}`),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qExplicitOld.status, 200)
    assert.equal((await qExplicitOld.json()).relayerPubkey, signerNew.pubkeyB58, 'M15: draining signer must never receive new quotes')

    const oldSignerPayload = makeValidTransactPayload({ payerB58: signerOld.pubkeyB58, nf0Byte: 213 })
    const subOldRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(oldSignerPayload),
      }),
      { ...baseEnv, SPONSORED_COOLDOWN_SEC: '0' },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(subOldRes.status, 200, 'M15: draining signer MUST still be accepted on /v1/relay/submit for in-flight quotes')

    // M11: Disallowed targetProgramId -> 403 POLICY_DENIED on /v1/fee-quote
    const qBlockedTarget = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=exec_escrow&amount=100000000&targetProgramId=${blockedTarget}`),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qBlockedTarget.status, 403)
    assert.equal((await qBlockedTarget.json()).code, 'POLICY_DENIED')

    // Claude M2 & Codex M10: Hard-frozen pool -> 503 POOL_HARD_FROZEN IMMEDIATELY without clearing rent cache;
    // soft-paused pool rejects transfer with POOL_PAUSED but allows full-exit withdraw (outputCount=0)
    poolPausedLevel = 2
    const qFrozen = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=withdraw&amount=100000000&outputCount=0'),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qFrozen.status, 503)
    assert.equal((await qFrozen.json()).code, 'POOL_HARD_FROZEN')

    poolPausedLevel = 1
    const qSoftTransfer = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=transfer'),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qSoftTransfer.status, 503)
    assert.equal((await qSoftTransfer.json()).code, 'POOL_PAUSED')

    const qSoftFullExit = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=withdraw&amount=100000000&outputCount=0'),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qSoftFullExit.status, 200, 'M11: soft pause must preserve full-exit withdraw (outputCount=0)')

    poolPausedLevel = 0

    // M12: Throwing guardStub.checkSponsorEligibility must NEVER return sponsored (falls back to 503 GUARD_UNAVAILABLE when no self-pay fallback exists)
    const brokenGuard = {
      ...rpc,
      checkSponsorEligibility: async () => {
        throw new Error('DO unreachable')
      },
    }
    const qBrokenGuard = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=transfer'),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: brokenGuard },
    )
    assert.equal(qBrokenGuard.status, 503, 'M12: unavailable guard with no self-pay fallback must fail closed 503')
    assert.equal((await qBrokenGuard.json()).code, 'GUARD_UNAVAILABLE')

    // L18: u64::MAX floor + toll 1 must reject with 500 FEE_OVERFLOW instead of returning 18446744073709551616
    const qOverflow = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=withdraw&amount=1000000000000'),
      {
        ...baseEnv,
        FEE_MODEL: 'onchain',
        FEE_SCHEDULE_JSON: JSON.stringify({
          So11111111111111111111111111111111111111112: {
            minFeeBaseUnits: '18446744073709551615',
            flatTollBaseUnits: '1',
            bps: 0,
            maxFeeBps: 5000,
          },
        }),
      },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qOverflow.status, 500)
    assert.equal((await qOverflow.json()).code, 'FEE_OVERFLOW')

    // M13 & Codex L13: x402 protected /v1/fee-quote with real option names & verified facilitator request envelopes
    const x402UsdcMint = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'
    const x402Hook = createX402MicropaymentHook({
      facilitatorVerifyUrl: 'https://facilitator.test/verify',
      facilitatorSettleUrl: 'https://facilitator.test/settle',
      payToAddress: signerNew.pubkeyB58,
      assetMint: x402UsdcMint,
      amountBaseUnits: '1000',
      network: 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1',
      protectedRoutes: ['fee-quote'],
    })
    // Codex L09: a later GET onRequest denial MUST invoke onAfterResponse on earlier x402 hook so inFlightPaymentSigs releases immediately
    const denyLaterHook = {
      onRequest: async () => ({ allow: false, status: 403, code: 'POLICY_DENIED', error: 'Blocked by second hook' }),
    }
    const qDeniedAfterX402 = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=transfer', {
        headers: { 'payment-signature': 'x402-sig-l09-cleanup' },
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc, extraHooks: [x402Hook, denyLaterHook] },
    )
    assert.equal(qDeniedAfterX402.status, 403)
    // Codex L09: bad-op 400 error MUST pass status=400 (NOT 500) to onAfterResponse
    const observedAfterStatuses = []
    const afterStatusSpy = {
      onAfterResponse: (_ctx, status) => {
        observedAfterStatuses.push(status)
      },
    }
    const qBadOpSpy = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=invalid_op', {
        headers: { 'payment-signature': 'x402-sig-l09-cleanup' },
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc, extraHooks: [x402Hook, afterStatusSpy] },
    )
    assert.equal(qBadOpSpy.status, 400, 'L09: immediately retryable after earlier GET denial release')
    assert.deepEqual(observedAfterStatuses, [400], 'L09: onAfterResponse must receive exact HTTP 400 status, never 500')

    // Codex M07: two onSettleBeforeResponse hooks must fail closed BEFORE settling the first hook
    const secondSettleHook = {
      onSettleBeforeResponse: async () => ({ allow: false, status: 503, code: 'POLICY_ERROR', error: 'second failed' }),
    }
    const qTwoSettle = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=transfer', {
        headers: { 'payment-signature': 'x402-sig-m07-atomic' },
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc, extraHooks: [x402Hook, secondSettleHook] },
    )
    assert.equal(qTwoSettle.status, 503)
    assert.equal(x402Settles, 0, 'M07: first settlement hook MUST NOT run when a second GET settlement hook is present')

    payerLamports = 100_000 // below LOW_BALANCE_LAMPORTS -> 503 LOW_BALANCE
    clearGatewayRuntimeCaches()
    const qLowX402 = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=transfer', {
        headers: { 'payment-signature': 'x402-sig-m13-retry' },
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc, extraHooks: [x402Hook] },
    )
    assert.equal(qLowX402.status, 503)
    assert.equal(x402Settles, 0, 'M13: x402 MUST NOT settle when /v1/fee-quote fails with 503 LOW_BALANCE')

    payerLamports = 2_000_000_000
    clearGatewayRuntimeCaches()
    const qOkX402 = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=transfer', {
        headers: { 'payment-signature': 'x402-sig-m13-retry' },
      }),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc, extraHooks: [x402Hook] },
    )
    assert.equal(qOkX402.status, 200, 'M13: unsettled x402 payment MUST succeed on retry once gateway recovers')
    assert.equal(x402Settles, 1)
    assert.ok(qOkX402.headers.get('payment-response'), 'M13: settled 200 quote MUST return payment-response receipt')
    // Codex L13: verify both /verify and /settle envelopes carry exact payTo, asset, and amount (x402 v2)
    const lastVerifyReq = x402VerifyBodies[x402VerifyBodies.length - 1]?.paymentRequirements
    const lastSettleReq = x402SettleBodies[x402SettleBodies.length - 1]?.paymentRequirements
    assert.equal(lastVerifyReq?.payTo, signerNew.pubkeyB58)
    assert.equal(lastVerifyReq?.asset, x402UsdcMint)
    assert.equal(lastVerifyReq?.amount, '1000')
    assert.equal(lastSettleReq?.payTo, signerNew.pubkeyB58)
    assert.equal(lastSettleReq?.asset, x402UsdcMint)
    assert.equal(lastSettleReq?.amount, '1000')

    // Codex M08: non-WSOL perMissingAtaBaseUnits tariff must count missing fee-recipient ATA in /v1/fee-quote so paying exact quote succeeds on /v1/relay/submit
    const m08Env = {
      ...baseEnv,
      FEE_MODEL: 'onchain',
      FEE_SCHEDULE_JSON: JSON.stringify({
        [usdcMintB58]: {
          minFeeBaseUnits: '500000',
          perMissingAtaBaseUnits: '1000000',
          bps: 0,
          maxFeeBps: 5000,
        },
      }),
    }
    const qM08 = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=withdraw&mint=${usdcMintB58}&amount=10000000`),
      m08Env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qM08.status, 200)
    const qM08Body = await qM08.json()
    assert.equal(
      qM08Body.minFlatFeeUnits,
      '1500000',
      'M08: quote must include 1 missing fee-recipient ATA surcharge (500k + 1M = 1.5M)',
    )
    const m08SubmitPayload = makeValidTransactPayload({
      payerB58: signerNew.pubkeyB58,
      nf0Byte: 215,
      assetMode: ASSET_MODE_PUBLIC,
      flags: 0,
      mintB58: usdcMintB58,
      publicAmountOut: 10_000_000n,
      relayerFee: BigInt(qM08Body.minFlatFeeUnits),
      feeRecipientB58: feeUsdcAtaNew,
    })
    const subM08 = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          ...m08SubmitPayload,
          setupAtas: [{ owner: signerNew.pubkeyB58, mint: usdcMintB58, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID_STR }],
        }),
      }),
      m08Env,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(
      subM08.status,
      200,
      `M08: paying exact quoted minFlatFeeUnits with missing fee ATA must succeed (got ${subM08.status})`,
    )

    // Codex M09: 18-decimal mint with > Number.MAX_SAFE_INTEGER base units must convert accurately instead of PRICE_FEED_UNAVAILABLE
    const highDecUnits = lamportsToNetTokenUnits({
      costLamports: 1_000_000n,
      marginBps: 10_000,
      mint: makePubkey(199).b58,
      decimals: 18,
      solPriceUsd: 100,
      tokenPriceUsd: 1,
    })
    assert.equal(highDecUnits, 100_000_000_000_000_000n, 'M09: 0.1 USD at 18 decimals = 1e17 base units (> MAX_SAFE_INTEGER)')

    // Claude MEDIUM: Custom onQuoteFee hook overriding to sponsored still honors self-paying submit when caller attaches >= minFlatFeeUnits (even with 0 sponsored budget)
    const hookSponsored = {
      onQuoteFee: (_ctx, draft) => ({
        ...draft,
        billingMode: 'sponsored',
        requiredNetUnits: 0n,
        subsidyKind: 'none',
        reason: 'Hook VIP override',
      }),
    }
    const paidWithdraw = makeValidTransactPayload({
      payerB58: signerNew.pubkeyB58,
      nf0Byte: 214,
      assetMode: ASSET_MODE_PUBLIC,
      flags: 0,
      publicAmountOut: 100_000_000n,
      relayerFee: 5_000_000n,
      feeRecipientB58: feeAtaNew,
    })
    const subHookSelfPay = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(paidWithdraw),
      }),
      { ...baseEnv, MAX_DAILY_SPONSORED_SOL: '0', SPONSORED_COOLDOWN_SEC: '0' },
      makeMockExecCtx(),
      { guardOverride: rpc, extraHooks: [hookSponsored] },
    )
    assert.equal(
      subHookSelfPay.status,
      200,
      'Claude MEDIUM: hook-sponsored override must honor caller who paid >= minFlatFeeUnits as self_paying instead of 429',
    )

    // Codex R4 M1: Pause transition MUST price full-exit quote against fresh PoolState rent (NOT stale 5-min rent cache)
    poolPausedLevel = 0
    clearGatewayRuntimeCaches()
    const qOpenWarm = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=withdraw&amount=100000000&outputCount=0'),
      { ...baseEnv, FEE_MODEL: 'onchain' },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qOpenWarm.status, 200)
    const openCost = BigInt((await qOpenWarm.json()).estimatedRelayCostLamports)
    // Flip pool to PAUSE_SOFT WITHOUT clearing cache: fresh PoolState zeroes page rent immediately!
    poolPausedLevel = 1
    const qPausedWarm = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=withdraw&amount=100000000&outputCount=0'),
      { ...baseEnv, FEE_MODEL: 'onchain' },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qPausedWarm.status, 200)
    const pausedWarmCost = BigInt((await qPausedWarm.json()).estimatedRelayCostLamports)
    clearGatewayRuntimeCaches()
    const qPausedCold = await handleGatewayRequest(
      new Request('https://gw.test/v1/fee-quote?op=withdraw&amount=100000000&outputCount=0'),
      { ...baseEnv, FEE_MODEL: 'onchain' },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qPausedCold.status, 200)
    const pausedColdCost = BigInt((await qPausedCold.json()).estimatedRelayCostLamports)
    assert.equal(pausedWarmCost, pausedColdCost, 'R4 M1: warm-cache soft-paused quote MUST equal cold-cache fresh rent')
    assert.ok(pausedWarmCost < openCost, 'R4 M1: soft-paused full exit must immediately drop per-nf page rent')
    poolPausedLevel = 0

    // Codex R4 M2: Free-mode SPL withdrawal with missing recipient ATA MUST fail 402 FEE_REQUIRED on quote (matching submit!)
    const qFreeMissingAta = await handleGatewayRequest(
      new Request(
        `https://gw.test/v1/fee-quote?op=withdraw&mint=${usdcMintB58}&amount=10000000&missingAtaCount=1`,
      ),
      { ...baseEnv, FEE_MODEL: 'free' },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qFreeMissingAta.status, 402, 'R4 M2: free-mode withdraw with missing recipient ATA must reject 402 at quote time')
    assert.equal((await qFreeMissingAta.json()).code, 'FEE_REQUIRED')

    // Codex R4 M9: Two x402 hooks protecting disjoint routes (submit vs fee-quote) MUST NOT break /v1/info!
    const x402SubmitOnly = createX402MicropaymentHook({
      facilitatorVerifyUrl: 'https://facilitator.test/verify',
      facilitatorSettleUrl: 'https://facilitator.test/settle',
      payToAddress: signerNew.pubkeyB58,
      assetMint: x402UsdcMint,
      amountBaseUnits: '1000',
      network: 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1',
      protectedRoutes: ['submit'],
    })
    const infoWithDisjointX402 = await handleGatewayRequest(
      new Request('https://gw.test/v1/info'),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc, extraHooks: [x402SubmitOnly, x402Hook] },
    )
    assert.equal(infoWithDisjointX402.status, 200, 'R4 M9: disjoint x402 hooks on submit & fee-quote must leave /v1/info 200 OK')

    // Codex R4 L7: Exact decimal rational ceiling without toExponential(15) rounding
    const exactCeilUnits = lamportsToNetTokenUnits({
      costLamports: 1_000_000_000n,
      marginBps: 10_000,
      mint: usdcMintB58,
      decimals: 6,
      solPriceUsd: '1.0000000000000002',
      tokenPriceUsd: '1',
    })
    assert.equal(exactCeilUnits, 1_000_001n, 'R4 L7: 1.0000000000000002 * 1e6 must take exact ceiling 1_000_001n')

    // Codex R5 M05: `extraAtaMints=<withdrawalMint>` MUST trigger identical 402 FEE_REQUIRED as `missingAtaCount=1` on free withdraw
    const qFreeExtraAtaMint = await handleGatewayRequest(
      new Request(
        `https://gw.test/v1/fee-quote?op=withdraw&mint=${usdcMintB58}&amount=10000000&extraAtaMints=${usdcMintB58}`,
      ),
      { ...baseEnv, FEE_MODEL: 'free' },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qFreeExtraAtaMint.status, 402, 'R5 M05: extraAtaMints on free withdraw must match missingAtaCount=1 -> 402')
    assert.equal((await qFreeExtraAtaMint.json()).code, 'FEE_REQUIRED')

    // Codex R5 M06: A quote-only x402 hook with a low cost cap MUST NOT veto a paid submission handled by a submit-only x402 hook
    const x402QuoteLowCap = createX402MicropaymentHook({
      facilitatorVerifyUrl: 'https://facilitator.test/verify',
      facilitatorSettleUrl: 'https://facilitator.test/settle',
      payToAddress: signerNew.pubkeyB58,
      assetMint: x402UsdcMint,
      amountBaseUnits: '1000',
      network: 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1',
      protectedRoutes: ['fee-quote'],
      maxSimulatedCostLamports: 1_000_000n,
    })
    const x402SubmitHighCap = createX402MicropaymentHook({
      facilitatorVerifyUrl: 'https://facilitator.test/verify',
      facilitatorSettleUrl: 'https://facilitator.test/settle',
      payToAddress: signerNew.pubkeyB58,
      assetMint: x402UsdcMint,
      amountBaseUnits: '1000',
      network: 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1',
      protectedRoutes: ['submit'],
      maxSimulatedCostLamports: 15_000_000n,
    })
    const paidSubmitWithQuoteHook = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'cf-connecting-ip': '198.51.100.205',
          'payment-signature': 'sig-r5-m06-submit-only',
        },
        body: JSON.stringify(
          makeValidTransactPayload({
            payerB58: signerNew.pubkeyB58,
            assetMode: ASSET_MODE_PUBLIC,
            outputMask: 0,
            flags: 0,
            publicAmountOut: 5_000_000n,
            relayerFee: 0n,
            mintB58: WSOL_MINT_STR,
            nf0Byte: 247,
          }),
        ),
      }),
      { ...baseEnv, FEE_MODEL: 'onchain' },
      makeMockExecCtx(),
      { guardOverride: rpc, extraHooks: [x402SubmitHighCap, x402QuoteLowCap] },
    )
    assert.equal(paidSubmitWithQuoteHook.status, 200, 'R5 M06: quote-only x402 hook must NOT veto submit-only paid submission')

    // Codex R5 M07: Per-operation floor (withdraw only, mint-level omitted, no price feed) MUST be discovered & quotable on withdraw, rejected on exec_escrow
    const perOpEnv = {
      ...baseEnv,
      FEE_MODEL: 'onchain',
      FEE_SCHEDULE_JSON: JSON.stringify({
        [usdcMintB58]: { ops: { withdraw: { minFeeBaseUnits: '48000' } } },
      }),
    }
    const perOpInfoRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/info'),
      perOpEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(perOpInfoRes.status, 200)
    const perOpInfo = await perOpInfoRes.json()
    assert.ok(perOpInfo.acceptedFeeMints.includes(usdcMintB58), 'R5 M07: per-op floor mint must appear in acceptedFeeMints')
    const perOpWithdrawQ = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=withdraw&mint=${usdcMintB58}&amount=100000000`),
      perOpEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(perOpWithdrawQ.status, 200, 'R5 M07: configured withdraw per-op floor must quote 200 OK')
    assert.equal((await perOpWithdrawQ.json()).relayerFee, '48000')
    const perOpSwapQ = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=exec_escrow&mint=${usdcMintB58}&amount=100000000`),
      perOpEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(perOpSwapQ.status, 402, 'R5 M07: unconfigured exec_escrow op without price feed must reject 402')
  } finally {
    globalThis.fetch = origFetchWrapped
    mock.restore()
  }
})

test('Round 5 parity: Codex M04 T22 gross-up missingAtaCount, Claude M1 submit withdraw recipient ATA parity, and Codex L05 lossless JSON number price feed', async () => {
  clearGatewayRuntimeCaches()
  const { ASSET_MODE_PUBLIC, DEFAULT_AUDREN_PROGRAM_ID_STR, WSOL_MINT_STR, deriveVaultGuardPda } =
    await import('../src/solana/audren.ts')
  const { TOKEN_2022_PROGRAM_ID_STR, deriveAta } = await import('../src/solana/codec.ts')
  const { fetchOptInMintPricesUsd, lamportsToNetTokenUnits } = await import('../src/pricing.ts')
  const { loadGatewayConfig } = await import('../src/config.ts')

  const t22MintBytes = new Uint8Array(32).fill(0x5a)
  const t22Mint = base58Encode(t22MintBytes)
  // Build Token-2022 mint with 5% (500 bps) TransferFeeConfig
  const t22MintData = new Uint8Array(278)
  t22MintData[44] = 6
  t22MintData[45] = 1
  t22MintData[165] = 1
  const mdv = new DataView(t22MintData.buffer)
  mdv.setUint16(166, 1, true)
  mdv.setUint16(168, 108, true)
  mdv.setBigUint64(242, 0n, true)
  mdv.setBigUint64(250, 10_000_000n, true)
  mdv.setUint16(258, 500, true)
  mdv.setBigUint64(260, 0n, true)
  mdv.setBigUint64(268, 10_000_000n, true)
  mdv.setUint16(276, 500, true)

  const recipientOwnerBytes = new Uint8Array(32).fill(0x7c)
  const missingRecipAta = base58Encode(
    deriveAta(recipientOwnerBytes, base58Decode(TOKEN_2022_PROGRAM_ID_STR), t22MintBytes),
  )
  const relayerFeeAta = base58Encode(
    deriveAta(base58Decode(signer.pubkeyB58), base58Decode(TOKEN_2022_PROGRAM_ID_STR), t22MintBytes),
  )
  const t22VaultGuardB58 = base58Encode(
    deriveVaultGuardPda(0, t22MintBytes, DEFAULT_AUDREN_PROGRAM_ID_STR).address,
  )

  const mock = installMockRpc((method, params) => {
    if (method === 'getMultipleAccounts') {
      const base = buildStandardRpcHandler({ slot: 500 })(method, params)
      const addrs = params[0]
      return {
        ...base,
        value: addrs.map((a, idx) => {
          if (a === t22VaultGuardB58) return null
          if (a === t22Mint) {
            return {
              lamports: 2_000_000,
              owner: TOKEN_2022_PROGRAM_ID_STR,
              data: [Buffer.from(t22MintData).toString('base64'), 'base64'],
            }
          }
          if (a === missingRecipAta) return null
          if (a === relayerFeeAta) {
            const ta = new Uint8Array(165)
            ta.set(t22MintBytes, 0)
            ta.set(base58Decode(signer.pubkeyB58), 32)
            return {
              lamports: 2_039_280,
              owner: TOKEN_2022_PROGRAM_ID_STR,
              data: [Buffer.from(ta).toString('base64'), 'base64'],
            }
          }
          return base.value[idx]
        }),
      }
    }
    return buildStandardRpcHandler({ slot: 500 })(method, params)
  })
  const origFetch = globalThis.fetch
  globalThis.fetch = async (input, init) => {
    const u = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url
    if (u.startsWith('https://price.example/v3')) {
      return new Response(
        `{"${WSOL_MINT_STR}":{"usdPrice":100.000000000000001},"${t22Mint}":{"usdPrice":1}}`,
        { status: 200, headers: { 'content-type': 'application/json' } },
      )
    }
    return origFetch(input, init)
  }

  try {
    const { rpc } = createSqliteGuard()
    const hybridEnv = {
      CLUSTER: 'mainnet',
      RPC_URL,
      SEND_RPC_URL: RPC_URL,
      FEE_MODEL: 'hybrid',
      ALLOW_MICRO_SUBSIDY: 'true',
      SPONSORED_COOLDOWN_SEC: '0',
      CORS_ORIGINS: '*',
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_SCHEDULE_JSON: JSON.stringify({
        [t22Mint]: { minFeeBaseUnits: '48000', bps: 0, maxFeeBps: 500 },
      }),
    }

    // Codex R5 M04: Hybrid T22 gross-up + missingAtaCount=1 MUST reject 400 AMOUNT_TOO_SMALL (NEVER sponsored!)
    const qT22MissingAta = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=withdraw&mint=${t22Mint}&amount=1000000&missingAtaCount=1`),
      hybridEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(qT22MissingAta.status, 400, 'R5 M04: T22 gross-up + missingAtaCount=1 must reject 400 AMOUNT_TOO_SMALL')
    assert.equal((await qT22MissingAta.json()).code, 'AMOUNT_TOO_SMALL')

    // Claude R5 M1: Submit-side hybrid + ALLOW_MICRO_SUBSIDY + missing withdraw recipient ATA MUST match quote (400 AMOUNT_TOO_SMALL)
    const submitMissingRecipAta = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.206' },
        body: JSON.stringify({
          ...makeValidTransactPayload({
            payerB58: signer.pubkeyB58,
            assetMode: ASSET_MODE_PUBLIC,
            outputMask: 0,
            flags: 0,
            publicAmountOut: 1_000_000n,
            relayerFee: 60_000n,
            mintB58: t22Mint,
            tokenProgramB58: TOKEN_2022_PROGRAM_ID_STR,
            recipientAccountB58: missingRecipAta,
            feeRecipientB58: relayerFeeAta,
            nf0Byte: 248,
          }),
          setupAtas: [
            {
              owner: base58Encode(recipientOwnerBytes),
              mint: t22Mint,
              tokenProgram: TOKEN_2022_PROGRAM_ID_STR,
            },
          ],
        }),
      }),
      hybridEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    const submitMissingRecipAtaJson = await submitMissingRecipAta.json()
    assert.equal(
      submitMissingRecipAta.status,
      400,
      `Claude R5 M1: submit-side hybrid micro-subsidy with missing withdraw recipient ATA must reject 400 AMOUNT_TOO_SMALL matching quote, got ${submitMissingRecipAta.status}: ${JSON.stringify(submitMissingRecipAtaJson)}`,
    )
    assert.equal(submitMissingRecipAtaJson.code, 'AMOUNT_TOO_SMALL')

    // Codex R5 L05: JSON number `100.000000000000001` in price feed preserves exact decimal precision -> ceiling 306_374_801n
    const priceCfg = loadGatewayConfig({
      CLUSTER: 'mainnet',
      RPC_URL,
      PRICE_FEED_URL: 'https://price.example/v3',
      FEE_MODEL: 'onchain',
    })
    const prices = await fetchOptInMintPricesUsd(priceCfg, [WSOL_MINT_STR, t22Mint])
    assert.equal(prices[WSOL_MINT_STR], '100.000000000000001', 'R5 L05: numeric price token must be preserved verbatim')
    const units = lamportsToNetTokenUnits({
      costLamports: 3_063_748n,
      marginBps: 10_000,
      mint: t22Mint,
      decimals: 9,
      solPriceUsd: prices[WSOL_MINT_STR] ?? null,
      tokenPriceUsd: prices[t22Mint] ?? null,
    })
    assert.equal(units, 306_374_801n, 'R5 L05: numeric JSON price feed must yield exact rational ceiling 306_374_801n')
  } finally {
    globalThis.fetch = origFetch
    mock.restore()
  }
})

test('Round 6 parity: Codex M4 sponsored quote fee ATA rent, M5 per-op floor discovery & swap fallback, M6 lossless RPC lamports, M12 x402 UTF-8, L3 tiered-toll floor', async () => {
  clearGatewayRuntimeCaches()
  const { loadGatewayConfig } = await import('../src/config.ts')
  const { isMintSelfPayEligibleForOp } = await import('../src/pricing.ts')
  const { fetchMultipleAccounts, simulateV1Transaction } = await import('../src/solana/rpc.ts')
  const { createTieredTollHook } = await import('../src/hooks/examples/tiered-toll.ts')
  const { createX402MicropaymentHook } = await import('../src/hooks/examples/x402-micropayment.ts')

  // M5 (1): Non-WSOL mint with positive base floor overridden to 0 on all 3 ops must NOT be accepted or suppress WSOL default
  const zeroedMint = makePubkey(211).b58
  const cfgAllZero = loadGatewayConfig({
    CLUSTER: 'devnet',
    RPC_URL: 'https://rpc.r6.test',
    FEE_MODEL: 'onchain',
    FEE_SCHEDULE_JSON: JSON.stringify({
      [zeroedMint]: {
        minFeeBaseUnits: '100',
        ops: {
          transfer: { minFeeBaseUnits: '0' },
          withdraw: { minFeeBaseUnits: '0' },
          exec_escrow: { minFeeBaseUnits: '0' },
        },
      },
    }),
  })
  assert.equal(cfgAllZero.acceptedFeeMints.has(zeroedMint), false, 'M5: all-ops-zero mint must not be accepted')
  assert.equal(cfgAllZero.acceptedFeeMints.has(WSOL_MINT_STR), true, 'M5: WSOL fallback must remain active')

  // M5 (2): Withdraw-only mint is eligible for withdraw, NOT eligible for exec_escrow
  const withdrawOnlyMint = makePubkey(212).b58
  const cfgWithdrawOnly = loadGatewayConfig({
    CLUSTER: 'devnet',
    RPC_URL: 'https://rpc.r6.test',
    FEE_MODEL: 'hybrid',
    FEE_SCHEDULE_JSON: JSON.stringify({
      [withdrawOnlyMint]: {
        minFeeBaseUnits: '0',
        ops: { withdraw: { minFeeBaseUnits: '250000' } },
      },
      [WSOL_MINT_STR]: { minFeeBaseUnits: '2000000' },
    }),
  })
  assert.equal(isMintSelfPayEligibleForOp(cfgWithdrawOnly, withdrawOnlyMint, 'withdraw'), true)
  assert.equal(isMintSelfPayEligibleForOp(cfgWithdrawOnly, withdrawOnlyMint, 'exec_escrow'), false)
  assert.equal(isMintSelfPayEligibleForOp(cfgWithdrawOnly, WSOL_MINT_STR, 'exec_escrow'), true)

  // L3: Discounted tier hook uses floor bps division matching base pricing (149 * 100 / 10000 = 1, not 2)
  const tierHook = createTieredTollHook({
    partnerRouterProgramIds: [],
    tierBpsOverrides: { vip: 100 },
  })
  const baseDraft = {
    billingMode: 'self_paying',
    requiredNetUnits: 1n,
    minFlatFeeUnits: 1n,
    feeBps: 101,
    flatTollUnits: 0n,
    maxFeeBps: 101,
    subsidyKind: 'none',
    reason: 'base',
  }
  const vipDraft = await tierHook.onQuoteFee({
    op: 'withdraw',
    amount: 149n,
    callerId: 'vip-caller',
    metadata: { tier: 'vip' },
  }, baseDraft)
  assert.equal(vipDraft.requiredNetUnits, 1n, 'L3: discounted 100 bps tier must floor to 1 unit (<= 101 bps base)')

  // M6: Lossless JSON lamports > Number.MAX_SAFE_INTEGER (9007199254740993) across getMultipleAccounts & simulateV1Transaction
  const origFetch = globalThis.fetch
  try {
    globalThis.fetch = async (url, init) => {
      if (String(url) === 'https://rpc.r6.test') {
        const body = JSON.parse(String(init?.body ?? '{}'))
        if (body.method === 'getMultipleAccounts') {
          return new Response(
            `{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":1},"value":[{"data":["","base64"],"owner":"11111111111111111111111111111111","lamports":9007199254740992}]}}`,
            { status: 200, headers: { 'content-type': 'application/json' } },
          )
        }
        if (body.method === 'simulateTransaction') {
          return new Response(
            `{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":2},"value":{"err":null,"logs":[],"unitsConsumed":50000,"accounts":[{"data":["","base64"],"owner":"11111111111111111111111111111111","lamports":9007199254740993}]}}}`,
            { status: 200, headers: { 'content-type': 'application/json' } },
          )
        }
      }
      if (String(url) === 'https://x402.r6.test/verify') {
        const payload = JSON.parse(String(init?.body ?? '{}'))
        assert.equal(payload.paymentPayload?.memo, '東京', 'M12: UTF-8 PAYMENT-SIGNATURE payload decoded losslessly')
        return new Response(JSON.stringify({ isValid: true }), { status: 200 })
      }
      if (String(url) === 'https://x402.r6.test/settle') {
        return new Response(
          JSON.stringify({ success: true, extensions: { receipt: { memo: '東京' } } }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        )
      }
      return origFetch(url, init)
    }

    const pre = await fetchMultipleAccounts('https://rpc.r6.test', [makePubkey(213).b58])
    const sim = await simulateV1Transaction('https://rpc.r6.test', new Uint8Array([0x81]), [makePubkey(213).b58])
    assert.equal(pre[0].lamports, 9007199254740992n)
    assert.equal(sim.accounts[0].lamports, 9007199254740993n)
    assert.equal(sim.accounts[0].lamports - pre[0].lamports, 1n, 'M6: exact 1-lamport delta above 2^53 preserved')

    // M12: x402 hook handles non-ASCII UTF-8 PAYMENT-SIGNATURE & settlement receipts without throwing 503 POLICY_ERROR
    const x402Hook = createX402MicropaymentHook({
      payToAddress: makePubkey(214).b58,
      assetMint: makePubkey(217).b58,
      amountBaseUnits: '1000',
      network: 'solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1',
      facilitatorVerifyUrl: 'https://x402.r6.test/verify',
      facilitatorSettleUrl: 'https://x402.r6.test/settle',
      protectedRoutes: ['submit'],
    })
    const utf8Sig = Buffer.from(JSON.stringify({ memo: '東京', sig: 'ok' }), 'utf8').toString('base64')
    const reqCtx = {
      requestId: 'req-r6-x402',
      route: 'submit',
      request: new Request('https://gateway.r6.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'payment-signature': utf8Sig },
      }),
      metadata: { submitPayloadSha256: 'sha256-r6-x402' },
    }
    const d1 = await x402Hook.onRequest(reqCtx)
    assert.equal(d1.allow, true)
    Object.assign(reqCtx.metadata, d1.metadata ?? {})
    const d2 = await x402Hook.onSettleBeforeBroadcast(reqCtx)
    assert.equal(d2.allow, true, 'M12: UTF-8 settlement receipt must succeed instead of 503')
    const decodedResp = JSON.parse(Buffer.from(d2.headers['payment-response'], 'base64').toString('utf8'))
    assert.equal(decodedResp.extensions.receipt.memo, '東京')

    // M4: Sponsored withdrawal quote excludes missing operator fee ATA rent from sponsoredLamports & response
    clearGatewayRuntimeCaches()
    const { rpc: guardRpc } = createSqliteGuard()
    const m4MintBytes = makePubkey(215).bytes
    const m4Mint = makePubkey(215).b58
    const m4FeeOwner = makePubkey(216).b58
    const m4FeeAta = base58Encode(deriveAta(base58Decode(m4FeeOwner), base58Decode(CLASSIC_TOKEN_PROGRAM_ID_STR), m4MintBytes))
    const m4VaultGuardB58 = base58Encode(deriveVaultGuardPda(0, m4MintBytes, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
    const m4MintAccountBytes = new Uint8Array(82)
    m4MintAccountBytes[44] = 6
    m4MintAccountBytes[45] = 1
    const m4Mock = installMockRpc((method, params) => {
      if (method === 'getMultipleAccounts') {
        const base = buildStandardRpcHandler({ slot: 500 })(method, params)
        const addrs = params[0]
        return {
          ...base,
          value: addrs.map((a, idx) => {
            if (a === m4VaultGuardB58 || a === m4FeeAta) return null
            if (a === m4Mint) {
              return {
                lamports: 1_500_000,
                owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
                data: [Buffer.from(m4MintAccountBytes).toString('base64'), 'base64'],
              }
            }
            return base.value[idx]
          }),
        }
      }
      return buildStandardRpcHandler({
        slot: 500,
        genesisHash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG',
      })(method, params)
    })
    try {
      // Daily sponsored cap = 3_500_000 lamports: enough for sponsored withdraw (~3.03M) WITHOUT missing fee ATA (~5.07M)!
      const m4Env = {
        CLUSTER: 'devnet',
        RPC_URL,
        RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
        FEE_OWNER_PUBKEY: m4FeeOwner,
        FEE_MODEL: 'free',
        MAX_DAILY_SPONSORED_SOL: '0.0035',
      }
      const qRes = await handleGatewayRequest(
        new Request(`https://gw.test/v1/fee-quote?op=withdraw&mint=${m4Mint}&amount=1000000&outputCount=0`, {
          headers: { 'cf-connecting-ip': '198.51.100.94' },
        }),
        m4Env,
        makeMockExecCtx(),
        { guardOverride: guardRpc },
      )
      const qJson = await qRes.json()
      assert.equal(qRes.status, 200, `M4: sponsored withdraw must not reserve missing fee ATA rent, got ${qRes.status}: ${JSON.stringify(qJson)}`)
      assert.equal(qJson.billingMode, 'sponsored')
      assert.equal(qJson.needsFeeAtaSetup, false)
      assert.ok(BigInt(qJson.estimatedRelayCostLamports) <= 3_500_000n)
    } finally {
      m4Mock.restore()
    }
  } finally {
    globalThis.fetch = origFetch
  }
})

test('Round 7 regressions: #2 output-side sponsored swap submit, #3 pre-hook discount waiver, #8 truncated RPC batch, #21 duplicate CORS + holdings hook, #22 alarm retry, #23 lossless scalar rent', async () => {
  clearGatewayRuntimeCaches()
  const { fetchMultipleAccounts, fetchLiveRentSchedule } = await import('../src/solana/rpc.ts')
  const { RelayGuardCore } = await import('../src/guard-core.ts')
  const { DatabaseSync } = await import('node:sqlite')

  // #21: Duplicate CORS_EXTRA_ALLOW_HEADERS entries must never suppress hook corsAllowHeaders
  const { rpc: corsGuard } = createSqliteGuard()
  const corsRes = await handleGatewayRequest(
    new Request('https://gw.test/v1/relay/submit', {
      method: 'OPTIONS',
      headers: { origin: 'https://app.example' },
    }),
    {
      CLUSTER: 'devnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      CORS_ORIGINS: 'https://app.example',
      CORS_EXTRA_ALLOW_HEADERS: 'x-tenant,X-Tenant',
    },
    makeMockExecCtx(),
    {
      guardOverride: corsGuard,
      extraHooks: [{ corsAllowHeaders: ['x-audren-holdings-proof'] }],
    },
  )
  assert.equal(corsRes.status, 204)
  const allowHdrs = (corsRes.headers.get('access-control-allow-headers') ?? '').toLowerCase()
  assert.ok(allowHdrs.includes('x-audren-holdings-proof'), `#21: holdings header must be preserved: ${allowHdrs}`)
  assert.ok(allowHdrs.includes('x-tenant'))

  // #22: Transient setAlarm rejection clears marker and retries on next hashClientIp while keeping daily salt
  const db = new DatabaseSync(':memory:')
  const sqlLike = {
    exec(q, ...b) {
      const stmt = db.prepare(q)
      if (/^\s*SELECT/i.test(q)) return { toArray: () => stmt.all(...b) }
      stmt.run(...b)
      return { toArray: () => [] }
    },
    transaction(fn) {
      return fn()
    },
  }
  let alarmAttempts = 0
  const guardCore = new RelayGuardCore(sqlLike, async () => {
    alarmAttempts++
    if (alarmAttempts === 1) throw new Error('transient alarm failure')
  })
  const h1 = guardCore.hashClientIp('203.0.113.1', 1_700_000_000_000)
  await new Promise((r) => setTimeout(r, 10))
  const h2 = guardCore.hashClientIp('203.0.113.1', 1_700_000_005_000)
  assert.equal(h1, h2, '#22: daily salt reused')
  assert.equal(alarmAttempts, 2, '#22: alarm retried after transient failure')

  // #8 & #23: Truncated getMultipleAccounts throws & scalar getMinimumBalanceForRentExemption preserves u64 > 2^53
  const origFetch = globalThis.fetch
  try {
    globalThis.fetch = async (url, init) => {
      if (String(url) === 'https://rpc.r7.test') {
        const body = JSON.parse(String(init?.body ?? '{}'))
        if (body.method === 'getMultipleAccounts') {
          return new Response(
            `{"jsonrpc":"2.0","id":1,"result":{"context":{"slot":1},"value":[]}}`,
            { status: 200, headers: { 'content-type': 'application/json' } },
          )
        }
        if (body.method === 'getMinimumBalanceForRentExemption') {
          return new Response(
            `{"jsonrpc":"2.0","id":1,"result":9007199254740993}`,
            { status: 200, headers: { 'content-type': 'application/json' } },
          )
        }
      }
      return origFetch(url, init)
    }
    await assert.rejects(
      () => fetchMultipleAccounts('https://rpc.r7.test', [makePubkey(231).b58]),
      /mismatched account count/,
      '#8: truncated getMultipleAccounts array must throw',
    )
    const rent = await fetchLiveRentSchedule('https://rpc.r7.test', DEFAULT_AUDREN_PROGRAM_ID_STR, 99)
    assert.equal(rent.nullifierRentLamports, 9007199254740993n, '#23: scalar rent preserved > 2^53')
  } finally {
    globalThis.fetch = origFetch
  }

  // #3: Custom onQuoteFee toll waiver runs BEFORE AMOUNT_TOO_SMALL rejects on /v1/fee-quote
  const r7MintBytes = makePubkey(232).bytes
  const r7Mint = makePubkey(232).b58
  const r7VaultGuardB58 = base58Encode(deriveVaultGuardPda(0, r7MintBytes, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const r7MintData = new Uint8Array(82)
  r7MintData[44] = 6
  r7MintData[45] = 1
  const r7FeeAta = base58Encode(deriveAta(base58Decode(coldFeeOwner.b58), base58Decode(CLASSIC_TOKEN_PROGRAM_ID_STR), r7MintBytes))
  const r7Mock = installMockRpc((method, params) => {
    if (method === 'getMultipleAccounts') {
      const base = buildStandardRpcHandler({ slot: 510 })(method, params)
      return {
        ...base,
        value: params[0].map((a, idx) => {
          if (a === r7VaultGuardB58) return null
          if (a === r7Mint) {
            return { lamports: 1_500_000, owner: CLASSIC_TOKEN_PROGRAM_ID_STR, data: [Buffer.from(r7MintData).toString('base64'), 'base64'] }
          }
          if (a === r7FeeAta) {
            return {
              lamports: 2_039_280,
              owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
              data: [
                Buffer.from(
                  makeSplTokenAccountBytes({ mintB58: r7Mint, ownerB58: coldFeeOwner.b58, amount: 0n }),
                ).toString('base64'),
                'base64',
              ],
            }
          }
          return base.value[idx]
        }),
      }
    }
    return buildStandardRpcHandler({ slot: 510 })(method, params)
  })
  try {
    const { rpc: r7Guard } = createSqliteGuard()
    const waiveHook = createTieredTollHook({
      partnerRouterProgramIds: [],
      tierFlatTollOverrides: { vip: 0n },
    })
    const vipAuthHook = {
      onRequest() {
        return { allow: true, callerId: 'vip-1', metadata: { tier: 'vip' } }
      },
    }
    const r7Env = {
      CLUSTER: 'mainnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_OWNER_PUBKEY: coldFeeOwner.b58,
      FEE_MODEL: 'onchain',
      SELF_PAY_FEE_MINTS: r7Mint,
      FEE_SCHEDULE_JSON: JSON.stringify({
        [r7Mint]: { minFeeBaseUnits: '25000', flatTollBaseUnits: '1000000', bps: 0, maxFeeBps: 1000 },
      }),
    }
    const qWaived = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=withdraw&mint=${r7Mint}&amount=500000&outputCount=0`, {
        headers: { 'cf-connecting-ip': '198.51.100.99' },
      }),
      r7Env,
      makeMockExecCtx(),
      { guardOverride: r7Guard, extraHooks: [vipAuthHook, waiveHook] },
    )
    const qWaivedJson = await qWaived.json()
    assert.equal(qWaived.status, 200, `#3: VIP toll waiver must succeed instead of pre-hook 400: ${JSON.stringify(qWaivedJson)}`)
    assert.equal(qWaivedJson.relayerFee, '25000')
    assert.equal(qWaivedJson.feeMintTransferFee, null)

    // #2: Hybrid zero-fee ExecViaEscrow where BOTH mintIn (WSOL) and mintOut (r7Mint) are eligible,
    // input side requires self-pay, output side qualifies for micro-subsidy -> submit MUST succeed (200) instead of 402!
    const r7FeeOwner = makePubkey(188).b58
    const bothEligibleEnv = {
      CLUSTER: 'mainnet',
      RPC_URL,
      SEND_RPC_URL: RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_OWNER_PUBKEY: r7FeeOwner,
      FEE_MODEL: 'hybrid',
      ALLOW_MICRO_SUBSIDY: 'true',
      SPONSORED_COOLDOWN_SEC: '0',
      SELF_PAY_FEE_MINTS: `${WSOL_MINT_STR},${r7Mint}`,
      FEE_SCHEDULE_JSON: JSON.stringify({
        [WSOL_MINT_STR]: { minFeeBaseUnits: '1000000', bps: 25, maxFeeBps: 450 },
        [r7Mint]: { minFeeBaseUnits: '1000000', bps: 25, maxFeeBps: 450 },
      }),
    }
    const qOutSponsor = await handleGatewayRequest(
      new Request(
        `https://gw.test/v1/fee-quote?op=exec_escrow&mint=${r7Mint}&amount=5000000&feeOnOutput=true`,
        { headers: { 'cf-connecting-ip': '198.51.100.100' } },
      ),
      bothEligibleEnv,
      makeMockExecCtx(),
      { guardOverride: r7Guard },
    )
    const qOutSponsorJson = await qOutSponsor.json()
    assert.equal(qOutSponsor.status, 200)
    assert.equal(qOutSponsorJson.billingMode, 'sponsored', '#2: output-side micro-subsidy quote is sponsored')

    const execPayload = makeValidExecEscrowPayload({
      payerB58: signer.pubkeyB58,
      mintInB58: WSOL_MINT_STR,
      mintOutB58: r7Mint,
      amountIn: 500_000_000n, // input side easily fits self-pay (1M <= 4.5% of 500M)
      minAmountOut: 5_000_000n, // output side qualifies for micro-subsidy (1M > 4.5% of 5M = 225k)
      relayerFee: 0n,
      feeOnOutput: false, // on-chain forbids feeOnOutput=true when relayerFee=0
      nf0Byte: 251,
    })
    const subOutSponsor = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.100' },
        body: JSON.stringify({ cluster: 'mainnet', ...execPayload }),
      }),
      bothEligibleEnv,
      makeMockExecCtx(),
      { guardOverride: r7Guard },
    )
    const subOutSponsorJson = await subOutSponsor.json()
    assert.equal(
      subOutSponsor.status,
      200,
      `#2: zero-fee ExecViaEscrow matching sponsored output quote must succeed (not 402), got ${subOutSponsor.status}: ${JSON.stringify(subOutSponsorJson)}`,
    )
  } finally {
    r7Mock.restore()
  }
})

test('Round 8 Gateway regressions: #2 output-vault watched on both-eligible zero-fee swap, #3 strict RPC outcomes & reconcile non-null, #11 base58 tuple rejected, #17 draining signer discovery', async () => {
  clearGatewayRuntimeCaches()
  const { fetchMultipleAccountsWithContext, simulateV1Transaction, confirmSignature } = await import('../src/solana/rpc.ts')
  const { reconcilePendingBroadcasts } = await import('../src/cron/reconcile.ts')
  const { loadGatewayConfig } = await import('../src/config.ts')
  const signer = makeSigner(91)
  const r8Mint = makePubkey(221).b58
  const r8FeeOwner = makePubkey(222).b58

  // R8 #17: Single draining signer must report configured=false and omit relayerPubkey on / and /health
  const drainEnv = {
    CLUSTER: 'mainnet',
    RPC_URL,
    RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
    DRAINING_RELAYER_PUBKEYS: signer.pubkeyB58,
  }
  const rootRes = await handleGatewayRequest(new Request('https://gw.test/'), drainEnv, makeMockExecCtx())
  const rootJson = await rootRes.json()
  assert.equal(rootRes.status, 200)
  assert.equal(rootJson.configured, false, 'R8 #17: / must report configured=false when only signer is draining')
  assert.equal('relayerPubkey' in rootJson, false, 'R8 #17: / must not advertise draining signer as relayerPubkey')
  const healthRes = await handleGatewayRequest(new Request('https://gw.test/health'), drainEnv, makeMockExecCtx())
  const healthJson = await healthRes.json()
  assert.equal(healthRes.status, 200)
  assert.equal(healthJson.ok, true)
  assert.equal(healthJson.configured, false, 'R8 #17: /health must report configured=false when no quotable signers exist')

  // R8 #11 & #3: non-base64 tuple, missing sim err, and missing confirm slot / malformed reconcile status
  const rpcBadMock = installMockRpc((method) => {
    if (method === 'getMultipleAccounts') {
      return { context: { slot: 10 }, value: [{ lamports: 100, owner: WSOL_MINT_STR, data: ['1111', 'base58'] }] }
    }
    if (method === 'simulateTransaction') {
      return { context: { slot: 10 }, value: { logs: [], unitsConsumed: 1000, accounts: [] } }
    }
    if (method === 'getSignatureStatuses') {
      return { context: { slot: 10 }, value: [{ confirmationStatus: 'confirmed' }] }
    }
    return null
  })
  try {
    await assert.rejects(
      () => fetchMultipleAccountsWithContext(RPC_URL, [WSOL_MINT_STR]),
      /malformed account row/i,
      'R8 #11: base58 tuple must be rejected',
    )
    await assert.rejects(
      () => simulateV1Transaction(RPC_URL, new Uint8Array([1, 2, 3]), []),
      /missing err/i,
      'R8 #3: simulateTransaction missing err field must throw',
    )
    const conf = await confirmSignature(RPC_URL, '1'.repeat(64), 30, 5)
    assert.equal(conf.status, 'timeout', 'R8 #3: confirmed status missing slot/err must never confirm')
  } finally {
    rpcBadMock.restore()
  }

  // R8 #3 (reconcile): non-null malformed `false` status row MUST NOT expire pending broadcast
  const { core: recCore, rpc: recGuard } = createSqliteGuard()
  const now = 1_760_000_000_000
  recCore.recordPendingBroadcast(
    {
      signature: 'sig-r8-malformed-status',
      payerPubkey: signer.pubkeyB58,
      ipHash: 'ip',
      opKind: 'transfer',
      selfPaying: false,
      sponsoredLamports: 5000,
      burnedFeeLamports: 5000,
      lastValidBlockHeight: 100,
      nullifiers: [],
    },
    now - 120_000,
  )
  const recCfg = loadGatewayConfig({ CLUSTER: 'mainnet', RPC_URL, FEE_MODEL: 'free' })
  const recMock = installMockRpc((method) => {
    if (method === 'getEpochInfo') return { blockHeight: 500, absoluteSlot: 900 }
    if (method === 'getSignatureStatuses') return { context: { slot: 900 }, value: [false] }
    return null
  })
  try {
    const recSum = await reconcilePendingBroadcasts(recCfg, recGuard, now)
    assert.equal(recSum.expired, 0, 'R8 #3: false status row must NEVER enter absence-based expiry')
    assert.equal(recSum.stillPending, 1)
  } finally {
    recMock.restore()
  }

  // R8 #2: Both mintIn and mintOut eligible, minAmountOut=22.00 qualifies for sponsorship (1.00 > 4.5% of 22 = 0.99),
  // but simulated vaultOut delta is 22.40 (1.00 <= 4.5% of 22.40 = 1.008) -> submit MUST reject 402 FEE_REQUIRED!
  clearGatewayRuntimeCaches()
  const r8MintBytes = makePubkey(221).bytes
  const r8VaultGuardB58 = base58Encode(deriveVaultGuardPda(0, r8MintBytes, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const execPayload2 = makeValidExecEscrowPayload({
    payerB58: signer.pubkeyB58,
    mintInB58: WSOL_MINT_STR,
    mintOutB58: r8Mint,
    amountIn: 500_000_000n,
    minAmountOut: 22_000_000n,
    relayerFee: 0n,
    feeOnOutput: false,
    nf0Byte: 252,
  })
  const vaultOutB58 = execPayload2.accounts[23].pubkey
  const r8MintData = new Uint8Array(82)
  r8MintData[44] = 6
  r8MintData[45] = 1
  const r8Mock = installMockRpc((method, params) => {
    if (method === 'getGenesisHash') return '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d'
    if (method === 'getMultipleAccounts') {
      const addrs = params[0]
      const base = buildStandardRpcHandler({ slot: 520 })(method, params)
      return {
        context: base.context,
        value: addrs.map((a, idx) => {
          if (a === signer.pubkeyB58) {
            return { lamports: 5_000_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
          }
          if (a === r8VaultGuardB58) return null
          if (a === r8Mint) {
            return { lamports: 1_500_000, owner: CLASSIC_TOKEN_PROGRAM_ID_STR, data: [Buffer.from(r8MintData).toString('base64'), 'base64'] }
          }
          if (a === vaultOutB58) {
            return {
              lamports: 2_039_280,
              owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
              data: [
                Buffer.from(makeSplTokenAccountBytes({ mintB58: r8Mint, ownerB58: signer.pubkeyB58, amount: 0n })).toString('base64'),
                'base64',
              ],
            }
          }
          return base.value[idx]
        }),
      }
    }
    if (method === 'simulateTransaction') {
      const watchAddrs = params?.[1]?.accounts?.addresses ?? []
      const base = buildStandardRpcHandler({ slot: 520 })(method, params)
      return {
        context: base.context,
        value: {
          ...base.value,
          accounts: watchAddrs.map((a, idx) => {
            if (a === signer.pubkeyB58) {
              return { lamports: 4_999_995_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
            }
            if (a === vaultOutB58) {
              return {
                lamports: 2_039_280,
                owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
                data: [
                  Buffer.from(
                    makeSplTokenAccountBytes({ mintB58: r8Mint, ownerB58: signer.pubkeyB58, amount: 22_400_000n }),
                  ).toString('base64'),
                  'base64',
                ],
              }
            }
            return base.value.accounts[idx]
          }),
        },
      }
    }
    return buildStandardRpcHandler({ slot: 520 })(method, params)
  })
  try {
    const { rpc: r8Guard } = createSqliteGuard()
    const env2 = {
      CLUSTER: 'mainnet',
      RPC_URL,
      SEND_RPC_URL: RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_OWNER_PUBKEY: r8FeeOwner,
      FEE_MODEL: 'hybrid',
      ALLOW_MICRO_SUBSIDY: 'true',
      SPONSORED_COOLDOWN_SEC: '0',
      SELF_PAY_FEE_MINTS: `${WSOL_MINT_STR},${r8Mint}`,
      FEE_SCHEDULE_JSON: JSON.stringify({
        [WSOL_MINT_STR]: { minFeeBaseUnits: '1000000', bps: 25, maxFeeBps: 450 },
        [r8Mint]: { minFeeBaseUnits: '1000000', bps: 25, maxFeeBps: 450 },
      }),
    }
    const res = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.101' },
        body: JSON.stringify({ cluster: 'mainnet', ...execPayload2 }),
      }),
      env2,
      makeMockExecCtx(),
      { guardOverride: r8Guard },
    )
    const j = await res.json()
    assert.equal(
      res.status,
      402,
      `R8 #2: simulated output 22.40 exceeds micro-subsidy cap -> MUST reject 402 FEE_REQUIRED instead of sponsoring on minAmountOut=22.00, got ${res.status}: ${JSON.stringify(j)}`,
    )
    assert.equal(j.code, 'FEE_REQUIRED')
  } finally {
    r8Mock.restore()
  }
})

test('Round 9 Gateway regressions: #2 >64 pending pagination, #3 quote genesis mismatch, #4 -32005 unhealthy RPC 503 no-strike, #22 confirmSignature deadline, #23 empty tierLabel', async () => {
  const { createHoldingsThresholdGateHook } = await import('../src/hooks/examples/holdings-threshold-gate.ts')
  const { confirmSignature } = await import('../src/solana/rpc.ts')
  const { reconcilePendingBroadcasts } = await import('../src/cron/reconcile.ts')
  const { loadGatewayConfig } = await import('../src/config.ts')
  const DEVNET_GENESIS = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG'
  const MAINNET_GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d'

  // R9 #23: Empty or whitespace-only tierLabel throws at factory construction
  for (const badLabel of ['', '   ']) {
    assert.throws(
      () =>
        createHoldingsThresholdGateHook({
          mint: WSOL_MINT_STR,
          minThreshold: 1_000n,
          verifierDomain: 'gw.test',
          tierLabel: badLabel,
        }),
      RangeError,
      `R9 #23: tierLabel=${JSON.stringify(badLabel)} must be rejected`,
    )
  }

  // R9 #2: Reconciliation paginates past 64 unresolved records and settles the 65th confirmed record on pass 1
  clearGatewayRuntimeCaches()
  const { core: recCore, rpc: recRpc } = createSqliteGuard()
  const baseNow = 1_750_000_000_000
  const sigs = []
  for (let i = 0; i < 65; i++) {
    const s = base58Encode(new Uint8Array(64).fill((i + 1) & 0xff).map((v, idx) => (idx === 0 ? i + 1 : v)))
    sigs.push(s)
    recCore.recordPendingBroadcast(
      {
        signature: s,
        payerPubkey: makeSigner(1).pubkeyB58,
        opKind: 'transfer',
        selfPaying: false,
        feeExempt: false,
        sponsoredLamports: 1000,
        exemptLamports: 0,
        burnedFeeLamports: 5000,
        lastValidBlockHeight: 50_000,
        nullifiers: [],
      },
      baseNow - 120_000 + i,
    )
  }
  const confirmedSig = sigs[64]
  const recMock = installMockRpc((method, params) => {
    if (method === 'getGenesisHash') return MAINNET_GENESIS
    if (method === 'getEpochInfo') return { blockHeight: 10_000, absoluteSlot: 12_000 }
    if (method === 'getSignatureStatuses') {
      const requested = params[0]
      return {
        context: { slot: 12_000 },
        value: requested.map((s) =>
          s === confirmedSig ? { confirmationStatus: 'confirmed', err: null, slot: 12_000 } : null,
        ),
      }
    }
    return null
  })
  try {
    const recCfg = loadGatewayConfig({ CLUSTER: 'mainnet', RPC_URL, FEE_MODEL: 'free' })
    const summary = await reconcilePendingBroadcasts(recCfg, recRpc, baseNow)
    assert.equal(summary.checked, 65, 'R9 #2: must inspect all 65 pending records across pages')
    assert.equal(summary.confirmed, 1, 'R9 #2: 65th confirmed record must settle on first pass')
    assert.equal(summary.stillPending, 64)
  } finally {
    recMock.restore()
  }

  // R9 #3: /v1/fee-quote fails closed with 503 RPC_CLUSTER_MISMATCH before running quote hooks when RPC serves wrong cluster
  clearGatewayRuntimeCaches()
  const signer = makeSigner(71)
  let hookCalls = 0
  const wrongClusterMock = installMockRpc((method, params) => {
    if (method === 'getGenesisHash') return DEVNET_GENESIS
    return buildStandardRpcHandler()(method, params)
  })
  try {
    const { rpc: qGuard } = createSqliteGuard()
    const envMainnet = {
      CLUSTER: 'mainnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_MODEL: 'hybrid',
    }
    const qRes = await handleGatewayRequest(
      new Request(`https://gw.test/v1/fee-quote?op=withdraw&mint=${WSOL_MINT_STR}&amount=1000000000`),
      envMainnet,
      makeMockExecCtx(),
      {
        guardOverride: qGuard,
        hooks: [
          {
            onQuoteFee: async () => {
              hookCalls++
              return { action: 'allow' }
            },
          },
        ],
      },
    )
    assert.equal(qRes.status, 503)
    assert.equal((await qRes.json()).code, 'RPC_CLUSTER_MISMATCH')
    assert.equal(hookCalls, 0, 'R9 #3: quote hook must NEVER run on wrong-cluster RPC')
  } finally {
    wrongClusterMock.restore()
  }

  // R9 #4: Parallel account read returning Solana RPC -32005 (Node is unhealthy) yields 503 RPC_UNAVAILABLE with ZERO caller strike
  clearGatewayRuntimeCaches()
  const signer4 = makeSigner(72)
  const payload4 = makeValidTransactPayload({ payerB58: signer4.pubkeyB58, nf0Byte: 244 })
  let simSeen = false
  let multiCalls = 0
  const std4 = buildStandardRpcHandler({
    genesisHash: DEVNET_GENESIS,
    accounts: {
      [signer4.pubkeyB58]: {
        lamports: 5_000_000_000,
        owner: '11111111111111111111111111111111',
        data: ['', 'base64'],
      },
    },
  })
  const unhealthyMock = installMockRpc((method, params) => {
    if (method === 'getMultipleAccounts') {
      multiCalls++
      // The pre-sim parallel account read (`dataSlice.length === 165`) returns -32005 Node is unhealthy
      const addrs = params[0]
      if (Array.isArray(addrs) && addrs.includes(signer4.pubkeyB58) && params?.[1]?.dataSlice?.length === 165) {
        return { __rpcError: { code: -32005, message: 'Node is unhealthy' } }
      }
    }
    if (method === 'simulateTransaction') {
      simSeen = true
    }
    return std4(method, params)
  })
  try {
    const { rpc: guardRpc4 } = createSqliteGuard()
    let observedReleaseFailure = null
    const trackedGuard4 = {
      ...guardRpc4,
      release: async (req) => {
        observedReleaseFailure = Boolean(req.recordFailure)
        return guardRpc4.release(req)
      },
    }
    const env4 = {
      CLUSTER: 'devnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer4.secretB64]),
      FEE_MODEL: 'free',
    }
    const res4 = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.144' },
        body: JSON.stringify({ cluster: 'devnet', ...payload4 }),
      }),
      env4,
      makeMockExecCtx(),
      { guardOverride: trackedGuard4 },
    )
    const j4 = await res4.json()
    assert.equal(simSeen, true, 'expected parallel simulation to run')
    assert.ok(multiCalls >= 1)
    assert.equal(res4.status, 503, `R9 #4: expected 503 RPC_UNAVAILABLE on -32005, got ${res4.status}: ${JSON.stringify(j4)}`)
    assert.equal(j4.code, 'RPC_UNAVAILABLE')
    assert.equal(observedReleaseFailure, false, 'R9 #4: unhealthy RPC -32005 must NOT record caller failure strike')
  } finally {
    unhealthyMock.restore()
  }

  // R9 #22: confirmSignature strictly obeys deadline budget when RPC status call is slower than remaining time
  const origFetch22 = globalThis.fetch
  let sawAbortSignal = false
  globalThis.fetch = async (_url, init) => {
    sawAbortSignal = Boolean(init?.signal)
    await new Promise((resolve) => setTimeout(resolve, 180))
    return new Response(
      JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        result: { value: [{ confirmationStatus: 'confirmed', err: null, slot: 999 }] },
      }),
      { status: 200, headers: { 'content-type': 'application/json' } },
    )
  }
  try {
    const outcome = await confirmSignature('https://rpc.test', '5'.repeat(88), 120, 40)
    assert.equal(sawAbortSignal, true)
    assert.equal(outcome.status, 'timeout', 'R9 #22: confirmSignature must time out when RPC exceeds deadline')
  } finally {
    globalThis.fetch = origFetch22
  }
})

test('Round 10 Gateway regressions: #19 >1024 cross-tick reconcile cursor, #20 /v1/info genesis mismatch 503, #21 BlockhashNotFound 503 no-strike, #22 PRICE_FEED_UNAVAILABLE 503 no-strike', async () => {
  const DEVNET_GENESIS = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG'
  const MAINNET_GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d'
  // R10 #19: 1,025 pending broadcasts (1..1024 unresolved, #1025 confirmed) — tick 1 checks 1..1024
  // and persists cursor; tick 2 resumes at #1025 and settles it cleanly!
  clearGatewayRuntimeCaches()
  const { core: recCore10, rpc: recRpc10 } = createSqliteGuard()
  const baseNow10 = 1_760_000_200_000
  const sigs10 = []
  for (let i = 0; i < 1_025; i++) {
    const s = `r10sig${String(i).padStart(4, '0')}`.padEnd(88, 'A')
    sigs10.push(s)
    recCore10.recordPendingBroadcast(
      {
        signature: s,
        payerPubkey: makeSigner(1).pubkeyB58,
        opKind: 'transfer',
        selfPaying: false,
        feeExempt: false,
        sponsoredLamports: 1000,
        exemptLamports: 0,
        burnedFeeLamports: 5000,
        lastValidBlockHeight: 50_000,
        nullifiers: [],
      },
      baseNow10 - 120_000 + i,
    )
  }
  const confirmedSig1025 = sigs10[1_024]
  const recMock10 = installMockRpc((method, params) => {
    if (method === 'getGenesisHash') return MAINNET_GENESIS
    if (method === 'getEpochInfo') return { blockHeight: 10_000, absoluteSlot: 12_000 }
    if (method === 'getSignatureStatuses') {
      return {
        context: { slot: 12_000 },
        value: params[0].map((s) =>
          s === confirmedSig1025 ? { confirmationStatus: 'confirmed', err: null, slot: 12_000 } : null,
        ),
      }
    }
    return null
  })
  try {
    const recCfg10 = loadGatewayConfig({ CLUSTER: 'mainnet', RPC_URL, FEE_MODEL: 'free' })
    const tick1 = await reconcilePendingBroadcasts(recCfg10, recRpc10, baseNow10)
    assert.equal(tick1.checked, 1_024)
    assert.equal(tick1.confirmed, 0)
    assert.ok((await recRpc10.getReconcileCursor()) !== null, 'R10 #19: tick 1 must persist cursor at page cap')
    const tick2 = await reconcilePendingBroadcasts(recCfg10, recRpc10, baseNow10 + 1000)
    assert.equal(tick2.checked, 1, 'R10 #19: tick 2 must resume at row 1,025')
    assert.equal(tick2.confirmed, 1, 'R10 #19: tick 2 must settle confirmed row 1,025')
    assert.equal(await recRpc10.getReconcileCursor(), null, 'R10 #19: cursor resets after reaching tail')
  } finally {
    recMock10.restore()
  }

  // R10 #20: /v1/info fails closed with 503 RPC_CLUSTER_MISMATCH when Mainnet gateway talks to Devnet RPC
  clearGatewayRuntimeCaches()
  const infoSigner = makeSigner(73)
  const infoWrongMock = installMockRpc((method, params) => {
    if (method === 'getGenesisHash') return DEVNET_GENESIS
    return buildStandardRpcHandler()(method, params)
  })
  try {
    const { rpc: infoGuard } = createSqliteGuard()
    const infoRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/info'),
      {
        CLUSTER: 'mainnet',
        RPC_URL,
        RELAYER_SECRETS_JSON: JSON.stringify([infoSigner.secretB64]),
        FEE_MODEL: 'free',
      },
      makeMockExecCtx(),
      { guardOverride: infoGuard },
    )
    assert.equal(infoRes.status, 503, 'R10 #20: /v1/info must return 503 on RPC cluster mismatch')
    assert.equal((await infoRes.json()).code, 'RPC_CLUSTER_MISMATCH')
  } finally {
    infoWrongMock.restore()
  }

  // R10 #21: BlockhashNotFound during pre-flight simulation yields 503 RPC_UNAVAILABLE with ZERO caller strike
  clearGatewayRuntimeCaches()
  const bhSigner = makeSigner(74)
  const bhPayload = makeValidTransactPayload({ payerB58: bhSigner.pubkeyB58, nf0Byte: 245 })
  const stdBh = buildStandardRpcHandler({
    genesisHash: DEVNET_GENESIS,
    accounts: {
      [bhSigner.pubkeyB58]: {
        lamports: 5_000_000_000,
        owner: '11111111111111111111111111111111',
        data: ['', 'base64'],
      },
    },
  })
  const bhMock = installMockRpc((method, params) => {
    if (method === 'simulateTransaction') {
      return { context: { slot: 500 }, value: { err: 'BlockhashNotFound', logs: [], accounts: [] } }
    }
    return stdBh(method, params)
  })
  try {
    const { rpc: bhGuard } = createSqliteGuard()
    let bhStrike = null
    const trackedBhGuard = {
      ...bhGuard,
      release: async (req) => {
        bhStrike = Boolean(req.recordFailure)
        return bhGuard.release(req)
      },
    }
    const bhRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.174' },
        body: JSON.stringify({ cluster: 'devnet', ...bhPayload }),
      }),
      {
        CLUSTER: 'devnet',
        RPC_URL,
        RELAYER_SECRETS_JSON: JSON.stringify([bhSigner.secretB64]),
        FEE_MODEL: 'free',
      },
      makeMockExecCtx(),
      { guardOverride: trackedBhGuard },
    )
    const bhJson = await bhRes.json()
    assert.equal(bhRes.status, 503, `R10 #21: expected 503 on BlockhashNotFound, got ${bhRes.status}: ${JSON.stringify(bhJson)}`)
    assert.equal(bhJson.code, 'RPC_UNAVAILABLE')
    assert.equal(bhStrike, false, 'R10 #21: BlockhashNotFound must NOT record caller failure strike')
  } finally {
    bhMock.restore()
  }

  // R10 #22: Upstream 503 PRICE_FEED_UNAVAILABLE during submit pricing yields 503 with ZERO caller strike
  clearGatewayRuntimeCaches()
  const pfSigner = makeSigner(75)
  const pfMint = makePubkey(235).b58
  const pfMintBytes = makePubkey(235).bytes
  const pfMintData = new Uint8Array(82)
  pfMintData[44] = 6
  pfMintData[45] = 1
  const pfFeeOwner = makePubkey(175).b58
  const pfFeeAta = base58Encode(deriveAta(base58Decode(pfFeeOwner), base58Decode(CLASSIC_TOKEN_PROGRAM_ID_STR), pfMintBytes))
  const pfVaultGuardB58 = base58Encode(deriveVaultGuardPda(0, pfMintBytes, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const pfVaultAuthBytes = deriveVaultAuthPda(0, DEFAULT_AUDREN_PROGRAM_ID_STR).address
  const pfVaultAta = base58Encode(deriveAta(pfVaultAuthBytes, base58Decode(CLASSIC_TOKEN_PROGRAM_ID_STR), pfMintBytes))
  const pfRecipient = makePubkey(176).b58
  const pfRecipientAta = base58Encode(deriveAta(base58Decode(pfRecipient), base58Decode(CLASSIC_TOKEN_PROGRAM_ID_STR), pfMintBytes))
  const pfPayload = makeValidTransactPayload({
    payerB58: pfSigner.pubkeyB58,
    assetMode: ASSET_MODE_PUBLIC,
    outputMask: 0x00,
    mintB58: pfMint,
    recipientAccountB58: pfRecipientAta,
    feeRecipientB58: pfFeeAta,
    publicAmountOut: 100_000_000n,
    relayerFee: 1_000_000n,
    nf0Byte: 246,
  })
  const stdPfBase = buildStandardRpcHandler({ genesisHash: MAINNET_GENESIS })
  const stdPf = (method, params) => {
    if (method === 'getMultipleAccounts') {
      const base = stdPfBase(method, params)
      return {
        ...base,
        value: params[0].map((a, idx) => {
          if (a === pfVaultGuardB58) return null
          if (a === pfSigner.pubkeyB58) {
            return { lamports: 5_000_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
          }
          if (a === pfMint) {
            return { lamports: 1_500_000, owner: CLASSIC_TOKEN_PROGRAM_ID_STR, data: [Buffer.from(pfMintData).toString('base64'), 'base64'] }
          }
          if (a === pfVaultAta) {
            return {
              lamports: 2_039_280,
              owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
              data: [
                Buffer.from(makeSplTokenAccountBytes({ mintB58: pfMint, ownerB58: base58Encode(pfVaultAuthBytes), amount: 500_000_000n })).toString('base64'),
                'base64',
              ],
            }
          }
          if (a === pfRecipientAta) {
            return {
              lamports: 2_039_280,
              owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
              data: [
                Buffer.from(makeSplTokenAccountBytes({ mintB58: pfMint, ownerB58: pfRecipient, amount: 0n })).toString('base64'),
                'base64',
              ],
            }
          }
          if (a === pfFeeAta) {
            return {
              lamports: 2_039_280,
              owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
              data: [
                Buffer.from(makeSplTokenAccountBytes({ mintB58: pfMint, ownerB58: pfFeeOwner, amount: 0n })).toString('base64'),
                'base64',
              ],
            }
          }
          return base.value[idx]
        }),
      }
    }
    if (method === 'simulateTransaction') {
      const base = stdPfBase(method, params)
      const watch = params[1]?.accounts?.addresses ?? []
      return {
        ...base,
        value: {
          ...base.value,
          accounts: watch.map((a, idx) => {
            if (a === pfFeeAta) {
              return {
                lamports: 2_039_280,
                owner: CLASSIC_TOKEN_PROGRAM_ID_STR,
                data: [
                  Buffer.from(makeSplTokenAccountBytes({ mintB58: pfMint, ownerB58: pfFeeOwner, amount: 1_000_000n })).toString('base64'),
                  'base64',
                ],
              }
            }
            return base.value.accounts[idx]
          }),
        },
      }
    }
    return stdPfBase(method, params)
  }
  const origFetchPf = globalThis.fetch
  const pfMock = installMockRpc(stdPf)
  const rpcFetch = globalThis.fetch
  globalThis.fetch = async (url, init) => {
    if (String(url).startsWith(RPC_URL)) return rpcFetch(url, init)
    // Simulate upstream price feed outage
    return new Response('price feed unavailable', { status: 503 })
  }
  try {
    const { rpc: pfGuard } = createSqliteGuard()
    let pfStrike = null
    const trackedPfGuard = {
      ...pfGuard,
      release: async (req) => {
        pfStrike = Boolean(req.recordFailure)
        return pfGuard.release(req)
      },
    }
    const pfRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.175' },
        body: JSON.stringify({ cluster: 'mainnet', ...pfPayload }),
      }),
      {
        CLUSTER: 'mainnet',
        RPC_URL,
        RELAYER_SECRETS_JSON: JSON.stringify([pfSigner.secretB64]),
        FEE_OWNER_PUBKEY: pfFeeOwner,
        FEE_MODEL: 'onchain',
        SELF_PAY_FEE_MINTS: pfMint,
        PRICE_FEED_URL: 'https://prices.test/v3',
        FEE_SCHEDULE_JSON: JSON.stringify({
          [pfMint]: { minFeeBaseUnits: '0', bps: 25, maxFeeBps: 450 },
        }),
      },
      makeMockExecCtx(),
      { guardOverride: trackedPfGuard },
    )
    const pfJson = await pfRes.json()
    assert.equal(pfRes.status, 503, `R10 #22: expected 503 PRICE_FEED_UNAVAILABLE, got ${pfRes.status}: ${JSON.stringify(pfJson)}`)
    assert.equal(pfJson.code, 'PRICE_FEED_UNAVAILABLE')
    assert.equal(pfStrike, false, 'R10 #22: 503 PRICE_FEED_UNAVAILABLE must NOT record caller failure strike')
  } finally {
    globalThis.fetch = origFetchPf
    pfMock.restore()
  }

  // R10-fix (Claude #1 + Codex #11): /v1/info transient genesis error applies cached low balances
  // AND never publishes unverified vkId; open-page-lookahead verifies genesis BEFORE populating RENT_CACHE.
  clearGatewayRuntimeCaches()
  const infoLowSigner = makeSigner(76)
  let infoPhase = 'prime'
  const stdLow = buildStandardRpcHandler({
    genesisHash: DEVNET_GENESIS,
    accounts: {
      [infoLowSigner.pubkeyB58]: {
        lamports: 1_000, // strictly below LOW_BALANCE_LAMPORTS
        owner: '11111111111111111111111111111111',
        data: ['', 'base64'],
      },
    },
  })
  const infoLowMock = installMockRpc((method, params) => {
    if (method === 'getGenesisHash') {
      if (infoPhase === 'transient_err') {
        throw new Error('temporary network timeout')
      }
      return DEVNET_GENESIS
    }
    return stdLow(method, params)
  })
  try {
    const { rpc: lowGuard } = createSqliteGuard()
    const envLow = {
      CLUSTER: 'devnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([infoLowSigner.secretB64]),
      FEE_MODEL: 'free',
    }
    // 1. Prime cached low balance on verified devnet genesis
    const rPrime = await handleGatewayRequest(
      new Request('https://gw.test/v1/info'),
      envLow,
      makeMockExecCtx(),
      { guardOverride: lowGuard },
    )
    assert.equal(rPrime.status, 200)
    assert.equal((await rPrime.json()).lowBalance, true, 'primed /v1/info must mark lowBalance=true')
    // 2. Expire genesis cache while keeping balance cache intact, then fail genesis transiently
    clearGenesisHashCacheForTests()
    infoPhase = 'transient_err'
    const rTransient = await handleGatewayRequest(
      new Request('https://gw.test/v1/info'),
      envLow,
      makeMockExecCtx(),
      { guardOverride: lowGuard },
    )
    assert.equal(rTransient.status, 200)
    const jTransient = await rTransient.json()
    assert.equal(
      jTransient.lowBalance,
      true,
      'Claude #1: /v1/info must NOT fail open to lowBalance=false on transient genesis error when cached balance is low',
    )
    assert.equal(
      jTransient.rootHistory.vkId,
      null,
      'Codex #11: /v1/info must NOT serve cached vkId when genesis has not been verified',
    )
  } finally {
    infoLowMock.restore()
  }

  // R10-fix (Codex #10): sendTransaction preflight `-32002 BlockhashNotFound` returns 503 with ZERO caller strike
  clearGatewayRuntimeCaches()
  const sendBhSigner = makeSigner(77)
  const sendBhPayload = makeValidTransactPayload({ payerB58: sendBhSigner.pubkeyB58, nf0Byte: 246 })
  const stdSendBh = buildStandardRpcHandler({
    genesisHash: DEVNET_GENESIS,
    accounts: {
      [sendBhSigner.pubkeyB58]: {
        lamports: 5_000_000_000,
        owner: '11111111111111111111111111111111',
        data: ['', 'base64'],
      },
    },
  })
  const sendBhMock = installMockRpc((method, params) => {
    if (method === 'sendTransaction') {
      throw new SolanaRpcJsonError(
        'Transaction simulation failed: Blockhash not found',
        -32002,
        { err: 'BlockhashNotFound' },
      )
    }
    return stdSendBh(method, params)
  })
  try {
    const { rpc: sendBhGuard } = createSqliteGuard()
    let sendBhCancelFailure = null
    const trackedSendBhGuard = {
      ...sendBhGuard,
      cancelPendingBroadcast: async (req) => {
        sendBhCancelFailure = Boolean(req.recordFailure)
        return sendBhGuard.cancelPendingBroadcast(req)
      },
    }
    const sRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.177' },
        body: JSON.stringify({ cluster: 'devnet', ...sendBhPayload }),
      }),
      {
        CLUSTER: 'devnet',
        RPC_URL,
        RELAYER_SECRETS_JSON: JSON.stringify([sendBhSigner.secretB64]),
        FEE_MODEL: 'free',
      },
      makeMockExecCtx(),
      { guardOverride: trackedSendBhGuard },
    )
    const sJson = await sRes.json()
    assert.equal(sRes.status, 503, `Codex #10: sendTransaction BlockhashNotFound must return 503, got ${sRes.status}: ${JSON.stringify(sJson)}`)
    assert.equal(sJson.code, 'RPC_UNAVAILABLE')
    assert.equal(sendBhCancelFailure, false, 'Codex #10: sendTransaction BlockhashNotFound must NOT record caller failure strike')
  } finally {
    sendBhMock.restore()
  }

  // R10-fix (Codex #12): Bounded-sweep reconciliation revisits oldest unresolved row even under >= 1,024 new rows/tick
  clearGatewayRuntimeCaches()
  const { core: starvCore, rpc: starvRpc } = createSqliteGuard()
  const baseT = 1_700_000_000_000
  // Row 0 (oldest unresolved) + 1,024 more rows in sweep 1 (total 1,025 at baseT..baseT+1024)
  for (let i = 0; i < 1025; i++) {
    starvCore.recordPendingBroadcast(
      {
        signature: `starv_s1_${String(i).padStart(4, '0')}`,
        payerPubkey: makePubkey(21).b58,
        opKind: 'transfer',
        selfPaying: false,
        feeExempt: false,
        sponsoredLamports: 1000,
        exemptLamports: 0,
        burnedFeeLamports: 5000,
        lastValidBlockHeight: 9_999_999,
      },
      baseT + i,
    )
  }
  let row0Checks = 0
  let row0Confirmed = false
  const starvMock = installMockRpc((method, params) => {
    if (method === 'getGenesisHash') return DEVNET_GENESIS
    if (method === 'getEpochInfo') return { absoluteSlot: 900, blockHeight: 800 }
    if (method === 'getSignatureStatuses') {
      const sigs = params[0]
      return {
        context: { slot: 900 },
        value: sigs.map((s) => {
          if (s === 'starv_s1_0000') {
            row0Checks++
            if (row0Confirmed) return { confirmationStatus: 'confirmed', err: null, slot: 900 }
          }
          return null
        }),
      }
    }
    return null
  })
  try {
    const cfgStarv = loadGatewayConfig({
      CLUSTER: 'devnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([makeSigner(78).secretB64]),
      FEE_MODEL: 'free',
    })
    // Tick 1: checks rows 0..1023, pins sweepMax = baseT + 50_000
    await reconcilePendingBroadcasts(cfgStarv, starvRpc, baseT + 80_000)
    assert.equal(row0Checks, 1, 'Tick 1 must check row 0')
    // Inject 1,200 NEW eligible rows AFTER sweep 1's sweepMax!
    for (let j = 0; j < 1200; j++) {
      starvCore.recordPendingBroadcast(
        {
          signature: `starv_s2_${String(j).padStart(4, '0')}`,
          payerPubkey: makePubkey(21).b58,
          opKind: 'transfer',
          selfPaying: false,
          feeExempt: false,
          sponsoredLamports: 1000,
          exemptLamports: 0,
          burnedFeeLamports: 5000,
          lastValidBlockHeight: 9_999_999,
        },
        baseT + 90_000 + j,
      )
    }
    row0Confirmed = true
    // Tick 2: finishes row 1,024 of sweep 1 (<= sweepMax1) and resets cursor to null
    await reconcilePendingBroadcasts(cfgStarv, starvRpc, baseT + 200_000)
    assert.equal(await starvRpc.getReconcileCursor(), null, 'Tick 2 finishes bounded sweep 1 and resets cursor')
    // Tick 3: wraps back to row 0 and confirms it (never starved by the 1,200 newer rows!)
    const t3 = await reconcilePendingBroadcasts(cfgStarv, starvRpc, baseT + 210_000)
    assert.equal(row0Checks, 2, 'Codex #12: bounded sweep MUST revisit oldest pending row despite >= 1,024 newer rows')
    assert.equal(t3.confirmed, 1, 'Codex #12: oldest pending row must settle on revisit')
  } finally {
    starvMock.restore()
  }
})

test('Round 11 Gateway regressions: #10 submit genesis before cache, #11 custom-guard cursor & bounded prune, #12 idempotent cancel strike, #15 prefunded page deficit', async () => {
  const DEVNET_GENESIS = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG'
  const MAINNET_GENESIS = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d'

  // R11 #10: Submit with wrong-cluster read RPC MUST fail 503 RPC_CLUSTER_MISMATCH BEFORE reading/caching low payer balance
  clearGatewayRuntimeCaches()
  const wrongGenSigner = makeSigner(79)
  const wrongGenPayload = makeValidTransactPayload({ payerB58: wrongGenSigner.pubkeyB58, nf0Byte: 241 })
  let sawMultipleAccounts = false
  let wrongGenPhase = 'wrong'
  const wrongGenMock = installMockRpc((method) => {
    if (method === 'getGenesisHash') {
      if (wrongGenPhase === 'transient') throw new Error('temporary network glitch')
      return MAINNET_GENESIS // wrong cluster for devnet gateway
    }
    if (method === 'getMultipleAccounts') {
      sawMultipleAccounts = true
      return {
        context: { slot: 100 },
        value: [{ lamports: 1_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }],
      }
    }
    return null
  })
  try {
    const { rpc: wgGuard } = createSqliteGuard()
    const wgEnv = {
      CLUSTER: 'devnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([wrongGenSigner.secretB64]),
      FEE_MODEL: 'free',
    }
    const subRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'cf-connecting-ip': '198.51.100.179' },
        body: JSON.stringify({ cluster: 'devnet', ...wrongGenPayload }),
      }),
      wgEnv,
      makeMockExecCtx(),
      { guardOverride: wgGuard },
    )
    const subJson = await subRes.json()
    assert.equal(subRes.status, 503)
    assert.equal(subJson.code, 'RPC_CLUSTER_MISMATCH', 'R11 #10: submit must reject wrong-cluster RPC before LOW_BALANCE')
    assert.equal(sawMultipleAccounts, false, 'R11 #10: submit must NOT query/cache balances on wrong-cluster RPC')
    wrongGenPhase = 'transient'
    const infoRes = await handleGatewayRequest(
      new Request('https://gw.test/v1/info'),
      wgEnv,
      makeMockExecCtx(),
      { guardOverride: wgGuard },
    )
    assert.equal(infoRes.status, 200)
    assert.equal((await infoRes.json()).lowBalance, false, 'R11 #10: wrong-cluster submit must not pollute /v1/info balance cache')
  } finally {
    wrongGenMock.restore()
  }

  // R11 #11a: Custom RelayGuardRpc omitting optional getReconcileCursor/setReconcileCursor still sweeps > 1,024 rows
  clearGatewayRuntimeCaches()
  const { core: cgCore, rpc: cgBase } = createSqliteGuard()
  const cgBaseT = 1_710_000_000_000
  for (let i = 0; i < 1030; i++) {
    cgCore.recordPendingBroadcast(
      {
        signature: `cg_sig_${String(i).padStart(4, '0')}`,
        payerPubkey: makePubkey(22).b58,
        opKind: 'transfer',
        selfPaying: false,
        feeExempt: false,
        sponsoredLamports: 1000,
        exemptLamports: 0,
        burnedFeeLamports: 5000,
        lastValidBlockHeight: 9_999_999,
      },
      cgBaseT + i,
    )
  }
  // Strip optional cursor methods to simulate a custom third-party RelayGuardRpc
  const customGuard = { ...cgBase }
  delete customGuard.getReconcileCursor
  delete customGuard.setReconcileCursor
  let checked1029 = false
  const cgMock = installMockRpc((method, params) => {
    if (method === 'getGenesisHash') return DEVNET_GENESIS
    if (method === 'getEpochInfo') return { absoluteSlot: 900, blockHeight: 800 }
    if (method === 'getSignatureStatuses') {
      const sigs = params[0]
      return {
        context: { slot: 900 },
        value: sigs.map((s) => {
          if (s === 'cg_sig_1029') {
            checked1029 = true
            return { confirmationStatus: 'confirmed', err: null, slot: 900 }
          }
          return null
        }),
      }
    }
    return null
  })
  try {
    const cfgCg = loadGatewayConfig({
      CLUSTER: 'devnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([makeSigner(80).secretB64]),
      FEE_MODEL: 'free',
    })
    await reconcilePendingBroadcasts(cfgCg, customGuard, cgBaseT + 60_000)
    assert.equal(checked1029, false, 'Tick 1 covers first 1,024 rows')
    const tick2 = await reconcilePendingBroadcasts(cfgCg, customGuard, cgBaseT + 65_000)
    assert.equal(checked1029, true, 'R11 #11: custom guard without cursor methods MUST advance past row 1,024')
    assert.equal(tick2.confirmed, 1)
  } finally {
    cgMock.restore()
  }

  // R11 #12: Retried cancelPendingBroadcast after lost ack records ONLY ONE caller strike
  const { core: cancelCore, db: cancelDb } = createSqliteGuard()
  const tCancel = 1_720_000_000_000
  const cancelLimits = {
    maxDailySponsoredLamports: 1_000_000_000,
    maxDailyRevertBurnLamports: 1_000_000_000,
    ipMaxSponsoredPerHour: 100,
    ipMaxSponsoredPerDay: 500,
    ipCooldownSec: 0,
    selfPayPerIpPer10m: 100,
  }
  const bCancel = cancelCore.begin({ clientIp: '198.51.100.181', nullifiers: ['nf-cancel-retry'], limits: cancelLimits }, tCancel)
  assert.equal(bCancel.allowed, true)
  const aCancel = cancelCore.authorizeSpend(
    {
      ipHash: bCancel.ipHash,
      opKind: 'transfer',
      nullifiers: ['nf-cancel-retry'],
      lockOwner: bCancel.lockOwner,
      selfPaying: false,
      sponsoredLamports: 10_000,
      maxRevertBurnLamports: 5_000,
      limits: cancelLimits,
    },
    tCancel + 1,
  )
  assert.equal(aCancel.allowed, true)
  cancelCore.recordPendingBroadcast(
    {
      signature: 'sig-cancel-idempotent',
      payerPubkey: makePubkey(23).b58,
      opKind: 'transfer',
      ipHash: bCancel.ipHash,
      reservationId: aCancel.reservationId,
      selfPaying: false,
      sponsoredLamports: 10_000,
      burnedFeeLamports: 5_000,
      lastValidBlockHeight: 1000,
      nullifiers: ['nf-cancel-retry'],
      lockOwner: bCancel.lockOwner,
      initialStatus: 'prepared',
    },
    tCancel + 2,
  )
  const cancelReq = {
    signature: 'sig-cancel-idempotent',
    reservationId: aCancel.reservationId,
    lockOwner: bCancel.lockOwner,
    ipHash: bCancel.ipHash,
    nullifiers: ['nf-cancel-retry'],
    recordFailure: true,
  }
  cancelCore.cancelPendingBroadcast(cancelReq, tCancel + 3)
  cancelCore.cancelPendingBroadcast(cancelReq, tCancel + 4) // simulated retry after lost ack
  const failRow = cancelDb
    .prepare('SELECT count FROM rate_buckets WHERE bucket_key = ?')
    .get(`ip:${bCancel.ipHash}:fail_1h`)
  assert.equal(Number(failRow?.count ?? 0), 1, 'R11 #12: retried cancelPendingBroadcast must record exactly 1 strike')

  // R11 #15a: runOpenPageLookahead opens prefunded page PDA when RentVault covers remaining deficit (< full rent)
  clearGatewayRuntimeCaches()
  const { runOpenPageLookahead } = await import('../src/cron/open-page-lookahead.ts')
  const laSigner = makeSigner(81)
  const {
    derivePoolPda,
    deriveTreePda,
    deriveRentVaultPda,
    deriveKemPda,
  } = await import('../src/solana/audren.ts')
  const {
    TREE_STATE_LEN,
    POOL_STATE_LEN,
    KEM_PAGE_LEN,
  } = await import('@audren-xyz/sdk')
  const laPoolPda = base58Encode(derivePoolPda(0, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const laTreePda = base58Encode(deriveTreePda(0, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const laRvPda = base58Encode(deriveRentVaultPda(0, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const laKem1Pda = base58Encode(deriveKemPda(0, 1n, DEFAULT_AUDREN_PROGRAM_ID_STR).address)
  const enc = new TextEncoder()
  const laPoolAccount = makePoolStateMockAccount(0, 0)
  const laTreeBuf = new Uint8Array(TREE_STATE_LEN)
  laTreeBuf.set(enc.encode('AUDQTR01'), 0)
  laTreeBuf[8] = 2 // PROTOCOL_VERSION = 2
  laTreeBuf[9] = 255
  laTreeBuf[10] = 254
  new DataView(laTreeBuf.buffer).setUint32(12, 0, true) // pool_id at offset 12
  new DataView(laTreeBuf.buffer).setBigUint64(40, 6n, true) // next_kem at offset 40 (triggers seq 1 lookahead)
  const kemFullRent = (KEM_PAGE_LEN + 128) * 2575 // 26,450,400
  const prefundAmt = kemFullRent - 1_000_000 // only 1,000,000 deficit remains!
  const rvReserve = (16 + 128) * 2575 // 370,800
  let sentLookaheadTx = false
  const laMock = installMockRpc((method, params) => {
    if (method === 'getGenesisHash') return DEVNET_GENESIS
    if (method === 'getMinimumBalanceForRentExemption') return (Number(params[0]) + 128) * 2575
    if (method === 'getLatestBlockhash') return { context: { slot: 100 }, value: { blockhash: '11111111111111111111111111111111', lastValidBlockHeight: 200 } }
    if (method === 'simulateTransaction') return { context: { slot: 100 }, value: { err: null, logs: [], unitsConsumed: 12_000, accounts: [] } }
    if (method === 'sendTransaction') {
      sentLookaheadTx = true
      const raw = Buffer.from(params[0], 'base64')
      const sigStart = raw.length - raw[1] * 64
      return base58Encode(raw.subarray(sigStart, sigStart + 64))
    }
    if (method === 'getMultipleAccounts') {
      const addrs = params[0]
      return {
        context: { slot: 100 },
        value: addrs.map((a) => {
          if (a === laSigner.pubkeyB58) return { lamports: 5_000_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
          if (a === laPoolPda) return laPoolAccount
          if (a === laTreePda) return { lamports: 20_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: [Buffer.from(laTreeBuf).toString('base64'), 'base64'] }
          if (a === laRvPda) return { lamports: rvReserve + 2_000_000, owner: DEFAULT_AUDREN_PROGRAM_ID_STR, data: ['', 'base64'] } // < full rent, >= deficit!
          if (a === laKem1Pda) return { lamports: prefundAmt, owner: '11111111111111111111111111111111', data: ['', 'base64'] }
          return null
        }),
      }
    }
    return null
  })
  try {
    const { rpc: laGuard } = createSqliteGuard()
    const cfgLa = loadGatewayConfig({
      CLUSTER: 'devnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([laSigner.secretB64]),
      FEE_MODEL: 'free',
    })
    const resLa = await runOpenPageLookahead({ cfg: cfgLa, signers: [laSigner], guard: laGuard })
    assert.equal(sentLookaheadTx, true, 'R11 #15a: lookahead must open prefunded page when RentVault covers remaining deficit')
    assert.equal(resLa.pagesSubmitted, 1)
  } finally {
    laMock.restore()
  }

  // R12 #18: computeOpenPageDeficits must subtract prefunded lamports on PROACTIVE pages too
  const { computeOpenPageDeficits } = await import('../src/solana/open-page.ts')
  const { buildOpenPageInstruction, OPEN_PAGE_KIND_KEM } = await import('@audren-xyz/sdk')
  const proactiveKemIx = buildOpenPageInstruction({
    programId: DEFAULT_AUDREN_PROGRAM_ID_STR,
    payer: laSigner.pubkeyB58,
    poolId: 0,
    pageKind: OPEN_PAGE_KIND_KEM,
    pageSeq: 1n,
    maxPayerDeficit: 0n,
  })
  const proactiveWireIx = {
    programId: base58Decode(proactiveKemIx.programId),
    accounts: proactiveKemIx.accounts.map((a) => ({
      pubkey: base58Decode(a.pubkey),
      isSigner: a.isSigner,
      isWritable: a.isWritable,
    })),
    data: proactiveKemIx.data,
  }
  const preMap = new Map([
    [laRvPda, { bytes: new Uint8Array(16), lamports: BigInt(rvReserve + 2_000_000), owner: DEFAULT_AUDREN_PROGRAM_ID_STR }],
    [laKem1Pda, { bytes: new Uint8Array(0), lamports: BigInt(prefundAmt), owner: '11111111111111111111111111111111' }],
  ])
  const detDef = computeOpenPageDeficits({
    exactIxs: [],
    proactiveIxs: [proactiveWireIx],
    preAccountInfoMap: preMap,
    floors: {
      rentVaultReserveFloor: BigInt(rvReserve),
      bundleRentFloor: BigInt((10_240 + 128) * 2575),
      siblingRentFloor: BigInt((10_240 + 128) * 2575),
      subrootRentFloor: BigInt((10_240 + 128) * 2575),
      memoRentFloor: BigInt((9_824 + 128) * 2575),
      kemRentFloor: BigInt(kemFullRent),
      nfPageRentFloor: BigInt((9_664 + 128) * 2575),
    },
    programId: DEFAULT_AUDREN_PROGRAM_ID_STR,
  })
  assert.equal(detDef.proactiveDeficitFloor, 0n, 'R12 #18: prefunded proactive page covered by RentVault must have 0 deficit')

  // R12 #19: Stale retried cancelPendingBroadcast from owner 1 MUST NOT delete a newer reservation's WAL for the same signature
  const { core: ownCore, db: ownDb } = createSqliteGuard()
  const tOwn = 1_730_000_000_000
  const b1 = ownCore.begin({ clientIp: '198.51.100.182', nullifiers: ['nf-own-race'], limits: cancelLimits }, tOwn)
  const a1 = ownCore.authorizeSpend(
    { ipHash: b1.ipHash, opKind: 'transfer', nullifiers: ['nf-own-race'], lockOwner: b1.lockOwner, selfPaying: false, sponsoredLamports: 10_000, maxRevertBurnLamports: 5_000, limits: cancelLimits },
    tOwn + 1,
  )
  ownCore.recordPendingBroadcast(
    { signature: 'sig-reused-owner-race', payerPubkey: makePubkey(24).b58, opKind: 'transfer', ipHash: b1.ipHash, reservationId: a1.reservationId, selfPaying: false, sponsoredLamports: 10_000, burnedFeeLamports: 5_000, lastValidBlockHeight: 1000, nullifiers: ['nf-own-race'], lockOwner: b1.lockOwner, initialStatus: 'prepared' },
    tOwn + 2,
  )
  ownCore.cancelPendingBroadcast(
    { signature: 'sig-reused-owner-race', reservationId: a1.reservationId, lockOwner: b1.lockOwner, ipHash: b1.ipHash, nullifiers: ['nf-own-race'], recordFailure: true },
    tOwn + 3,
  )
  // A newer request acquires the same nullifier & produces the identical deterministic signature
  const b2 = ownCore.begin({ clientIp: '198.51.100.183', nullifiers: ['nf-own-race'], limits: cancelLimits }, tOwn + 10)
  const a2 = ownCore.authorizeSpend(
    { ipHash: b2.ipHash, opKind: 'transfer', nullifiers: ['nf-own-race'], lockOwner: b2.lockOwner, selfPaying: false, sponsoredLamports: 10_000, maxRevertBurnLamports: 5_000, limits: cancelLimits },
    tOwn + 11,
  )
  ownCore.recordPendingBroadcast(
    { signature: 'sig-reused-owner-race', payerPubkey: makePubkey(24).b58, opKind: 'transfer', ipHash: b2.ipHash, reservationId: a2.reservationId, selfPaying: false, sponsoredLamports: 10_000, burnedFeeLamports: 5_000, lastValidBlockHeight: 1000, nullifiers: ['nf-own-race'], lockOwner: b2.lockOwner, initialStatus: 'prepared' },
    tOwn + 12,
  )
  // Owner 1 retries its earlier cancel after a lost ack -> MUST be a strict no-op against owner 2!
  ownCore.cancelPendingBroadcast(
    { signature: 'sig-reused-owner-race', reservationId: a1.reservationId, lockOwner: b1.lockOwner, ipHash: b1.ipHash, nullifiers: ['nf-own-race'], recordFailure: true },
    tOwn + 13,
  )
  const survivingWal = ownDb.prepare('SELECT signature FROM pending_broadcasts WHERE signature = ?').get('sig-reused-owner-race')
  assert.ok(survivingWal, 'R12 #19: stale owner-1 cancel retry MUST NOT delete owner-2 WAL row')

  // R12 #20: prune() runs O(1) (at most 1 SQL query on pending_broadcasts) even with 1,030 ephemeralPendingMeta entries
  const { core: pruneCore, db: pruneDb } = createSqliteGuard()
  const tPrune = 1_740_000_000_000
  for (let i = 0; i < 1030; i++) {
    pruneCore.recordPendingBroadcast(
      { signature: `pr_sig_${String(i).padStart(4, '0')}`, payerPubkey: makePubkey(25).b58, opKind: 'transfer', ipHash: `iph_${i}`, selfPaying: false, sponsoredLamports: 1000, burnedFeeLamports: 5000, lastValidBlockHeight: 9_999_999 },
      tPrune + i,
    )
  }
  let pendingSelectCount = 0
  const origPrepare = pruneDb.prepare.bind(pruneDb)
  pruneDb.prepare = (sql) => {
    if (typeof sql === 'string' && sql.includes('SELECT signature FROM pending_broadcasts WHERE signature IN')) pendingSelectCount++
    return origPrepare(sql)
  }
  pruneCore.runUtcRolloverMaintenance(tPrune + 2000)
  assert.equal(pendingSelectCount, 1, `R12 #20: prune() must execute at most 1 bounded SQL batch per call (saw ${pendingSelectCount})`)

  // R12 #21: Half-implemented custom guard (only getReconcileCursor, no setReconcileCursor) still sweeps > 1,024 rows
  const { core: halfCore, rpc: halfBase } = createSqliteGuard()
  for (let i = 0; i < 1030; i++) {
    halfCore.recordPendingBroadcast(
      { signature: `hf_sig_${String(i).padStart(4, '0')}`, payerPubkey: makePubkey(26).b58, opKind: 'transfer', selfPaying: false, feeExempt: false, sponsoredLamports: 1000, exemptLamports: 0, burnedFeeLamports: 5000, lastValidBlockHeight: 9_999_999 },
      cgBaseT + i,
    )
  }
  const halfGuard = { ...halfBase }
  delete halfGuard.setReconcileCursor
  let halfChecked1029 = false
  const halfMock = installMockRpc((method, params) => {
    if (method === 'getGenesisHash') return DEVNET_GENESIS
    if (method === 'getEpochInfo') return { absoluteSlot: 900, blockHeight: 800 }
    if (method === 'getSignatureStatuses') {
      return {
        context: { slot: 900 },
        value: params[0].map((s) => {
          if (s === 'hf_sig_1029') {
            halfChecked1029 = true
            return { confirmationStatus: 'confirmed', err: null, slot: 900 }
          }
          return null
        }),
      }
    }
    return null
  })
  try {
    const cfgHf = loadGatewayConfig({
      CLUSTER: 'devnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([makeSigner(82).secretB64]),
      FEE_MODEL: 'free',
    })
    await reconcilePendingBroadcasts(cfgHf, halfGuard, cgBaseT + 60_000)
    assert.equal(halfChecked1029, false)
    const hfTick2 = await reconcilePendingBroadcasts(cfgHf, halfGuard, cgBaseT + 65_000)
    assert.equal(halfChecked1029, true, 'R12 #21: half-implemented custom guard must still sweep past row 1,024')
    assert.equal(hfTick2.confirmed, 1)
  } finally {
    halfMock.restore()
  }
})

test('Round 19 gateway hardening: HoldingsThresholdGate safe-integer bounds (#32/#12) & onQuoteFee feeBps fail-closed (#13)', async () => {
  clearGatewayRuntimeCaches()
  const { createHoldingsThresholdGateHook } = await import('../src/hooks/examples/holdings-threshold-gate.ts')
  const baseHoldingsCfg = {
    mint: WSOL_MINT_STR,
    minThreshold: 1_000_000n,
    verifierDomain: 'gateway.audren.xyz',
    mode: 'require_proof',
  }

  // 1) Codex R19 #32 / Claude R19 #12: reject unsafe integer (> MAX_SAFE_INTEGER) on holdings gate numeric options
  assert.throws(
    () => createHoldingsThresholdGateHook({ ...baseHoldingsCfg, challengeBucketSec: 2 ** 53 }),
    /challengeBucketSec/i,
  )
  assert.throws(
    () => createHoldingsThresholdGateHook({ ...baseHoldingsCfg, maxProofAgeSec: 2 ** 53 }),
    /maxProofAgeSec/i,
  )
  assert.throws(
    () => createHoldingsThresholdGateHook({ ...baseHoldingsCfg, maxVerifyAttemptsPerIpPerMin: 2 ** 53 }),
    /maxVerifyAttemptsPerIpPerMin/i,
  )
  const validGate = createHoldingsThresholdGateHook({
    ...baseHoldingsCfg,
    challengeBucketSec: 60,
    maxProofAgeSec: 300,
    maxVerifyAttemptsPerIpPerMin: 30,
  })
  assert.equal(validGate.holdingsGateInfo?.challengeBucketSec, 60)

  // 2) Claude R19 #13: onQuoteFee returning out-of-range feeBps (> 10_000) or maxFeeBps (> 10_000) fails closed 500 POLICY_ERROR
  const rpcMock = installMockRpc(buildStandardRpcHandler({ slot: 500 }))
  try {
    const env = {
      CLUSTER: 'mainnet',
      RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_MODEL: 'onchain',
      FEE_OWNER_PUBKEY: coldFeeOwner.b58,
      FEE_SCHEDULE_JSON: JSON.stringify({
        [WSOL_MINT_STR]: { minFeeBaseUnits: '500000', bps: 25, maxFeeBps: 500 },
      }),
    }
    const { rpc: okRpc } = createSqliteGuard()
    const okRes = await handleGatewayRequest(
      new Request(
        `https://gw.test/v1/fee-quote?cluster=mainnet&op=withdraw&mint=${WSOL_MINT_STR}&amount=1000000000`,
        { method: 'GET' },
      ),
      env,
      makeMockExecCtx(),
      {
        guardOverride: okRpc,
        extraHooks: [{ onQuoteFee: (_ctx, draft) => ({ ...draft, feeBps: 50, maxFeeBps: 500 }) }],
      },
    )
    const okBodyText = await okRes.text()
    assert.equal(okRes.status, 200, `Claude R19 #13 positive control: expected 200, got ${okRes.status}: ${okBodyText}`)
    for (const badOverride of [
      { feeBps: 15_000 },
      { feeBps: -1 },
      { maxFeeBps: 10_001 },
      { maxFeeBps: -5 },
    ]) {
      const { rpc } = createSqliteGuard()
      const res = await handleGatewayRequest(
        new Request(
          `https://gw.test/v1/fee-quote?cluster=mainnet&op=withdraw&mint=${WSOL_MINT_STR}&amount=1000000000`,
          { method: 'GET' },
        ),
        env,
        makeMockExecCtx(),
        {
          guardOverride: rpc,
          extraHooks: [
            {
              onQuoteFee: (_ctx, draft) => ({
                ...draft,
                ...badOverride,
              }),
            },
          ],
        },
      )
      assert.equal(res.status, 500, `Claude R19 #13: ${JSON.stringify(badOverride)} must fail closed with 500`)
      const body = await res.json()
      assert.equal(body.code, 'POLICY_ERROR')
    }
  } finally {
    rpcMock.restore()
  }
})

test('Round 20 gateway hardening: /v1/relay/submit onQuoteFee out-of-range feeBps/maxFeeBps fails closed 500 POLICY_ERROR without strike', async () => {
  clearGatewayRuntimeCaches()
  const rpcMock = installMockRpc(
    buildStandardRpcHandler({
      slot: 500,
      accounts: {
        [coldFeeOwner.b58]: { lamports: 1_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] },
      },
      postAccounts: {
        [coldFeeOwner.b58]: { lamports: 21_000_000, owner: '11111111111111111111111111111111', data: ['', 'base64'] },
      },
    }),
  )
  try {
    const env = {
      CLUSTER: 'mainnet',
      RPC_URL,
      SEND_RPC_URL: RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_MODEL: 'onchain',
      FEE_OWNER_PUBKEY: coldFeeOwner.b58,
      FEE_SCHEDULE_JSON: JSON.stringify({
        [WSOL_MINT_STR]: { minFeeBaseUnits: '500000', bps: 25, maxFeeBps: 500 },
      }),
    }
    for (const [idx, badOverride] of [
      { feeBps: 15_000 },
      { feeBps: -1 },
      { maxFeeBps: 10_001 },
      { maxFeeBps: -5 },
    ].entries()) {
      const { rpc } = createSqliteGuard()
      const res = await handleGatewayRequest(
        new Request('https://gw.test/v1/relay/submit', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            cluster: 'mainnet',
            ...makeValidTransactPayload({
              payerB58: signer.pubkeyB58,
              assetMode: ASSET_MODE_PUBLIC,
              outputMask: 0,
              flags: WITHDRAW_FLAG_UNWRAP_WSOL,
              publicAmountOut: 1_000_000_000n,
              relayerFee: 5_000_000n,
              feeRecipientB58: coldFeeOwner.b58,
              nf0Byte: 230 + idx,
            }),
          }),
        }),
        env,
        makeMockExecCtx(),
        {
          guardOverride: rpc,
          extraHooks: [{ onQuoteFee: (_ctx, draft) => ({ ...draft, ...badOverride }) }],
        },
      )
      assert.equal(res.status, 500, `Claude R20 #2 submit ${JSON.stringify(badOverride)} must fail closed with 500`)
      const body = await res.json()
      assert.equal(body.code, 'POLICY_ERROR')
    }
    // Positive control: valid onQuoteFee override on /v1/relay/submit succeeds 200
    {
      const { rpc } = createSqliteGuard()
      const okRes = await handleGatewayRequest(
        new Request('https://gw.test/v1/relay/submit', {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            cluster: 'mainnet',
            ...makeValidTransactPayload({
              payerB58: signer.pubkeyB58,
              assetMode: ASSET_MODE_PUBLIC,
              outputMask: 0,
              flags: WITHDRAW_FLAG_UNWRAP_WSOL,
              publicAmountOut: 1_000_000_000n,
              relayerFee: 20_000_000n,
              feeRecipientB58: coldFeeOwner.b58,
              nf0Byte: 235,
            }),
          }),
        }),
        env,
        makeMockExecCtx(),
        {
          guardOverride: rpc,
          extraHooks: [{ onQuoteFee: (_ctx, draft) => ({ ...draft, feeBps: 25, maxFeeBps: 500 }) }],
        },
      )
      assert.equal(okRes.status, 200, 'Claude R20 #2 positive control must confirm 200')
    }
  } finally {
    rpcMock.restore()
  }
})

test('GET /v1/info advertises policy.allowedPreIxRules for pre-prove client compatibility checks', async () => {
  clearGatewayRuntimeCaches()
  const customProg = base58Encode(new Uint8Array(32).fill(0x6c))
  const rpcMock = installMockRpc(
    buildStandardRpcHandler({ genesisHash: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG' }),
  )
  try {
    const { rpc } = createSqliteGuard()
    const baseEnv = {
      CLUSTER: 'devnet',
      RPC_URL: RPC_URL,
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
      FEE_OWNER_PUBKEY: coldFeeOwner.b58,
    }
    // 1. Default stock gateway advertises empty allowedPreIxRules: []
    const resEmpty = await handleGatewayRequest(
      new Request('https://gw.test/v1/info'),
      baseEnv,
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(resEmpty.status, 200)
    const infoEmpty = await resEmpty.json()
    assert.deepEqual(infoEmpty.policy.allowedPreIxRules, [])

    // 2. Custom gateway with ALLOWED_PRE_IX_RULES_JSON advertises exact rules
    const resRules = await handleGatewayRequest(
      new Request('https://gw.test/v1/info'),
      {
        ...baseEnv,
        ALLOWED_PRE_IX_RULES_JSON: JSON.stringify([
          { programId: customProg, discriminatorPrefixHex: 'aabbccdd', maxDataLen: 64 },
        ]),
      },
      makeMockExecCtx(),
      { guardOverride: rpc },
    )
    assert.equal(resRules.status, 200)
    const infoRules = await resRules.json()
    assert.deepEqual(infoRules.policy.allowedPreIxRules, [
      { programId: customProg, discriminatorPrefixHex: 'aabbccdd', maxDataLen: 64 },
    ])
  } finally {
    rpcMock.restore()
  }
})

test('computeExecSimGrossOutBasisFromBalances handles same-mint rebasing and input-vs-output fee legs accurately', () => {
  const vaultA = 'VaultA1111111111111111111111111111111111111'
  const vaultB = 'VaultB1111111111111111111111111111111111111'

  // 1. Same-mint (vaultOut === vaultIn), feeOnOutput=true:
  // preVault=1000, amountIn=400 leaves vault -> effectivePre=600; router yields 390 gross (10 fee -> relayer, 380 -> vault => postVault=980).
  // Without rebasing, postVault < preVault would clamp vaultOutDelta to 0 (missing 380!). With rebasing, grossOut = 380 + 10 = 390.
  assert.equal(
    computeExecSimGrossOutBasisFromBalances({
      preVaultOut: 1000n,
      postVaultOut: 980n,
      vaultIn: vaultA,
      vaultOut: vaultA,
      amountIn: 400n,
      relayerFeeAmount: 10n,
      feeOnOutput: true,
      minAmountOut: 1n,
      simFeeDelta: 10n,
    }),
    390n,
  )

  // 2. Same-mint (vaultOut === vaultIn), feeOnOutput=false:
  // preVault=1000, totalInOutflow = 400 + 10 = 410 leaves vault -> effectivePre=590; router returns 395 -> postVault=985.
  // simFeeDelta=10 came from the input leg, NOT output, so grossOut = 985 - 590 = 395.
  assert.equal(
    computeExecSimGrossOutBasisFromBalances({
      preVaultOut: 1000n,
      postVaultOut: 985n,
      vaultIn: vaultA,
      vaultOut: vaultA,
      amountIn: 400n,
      relayerFeeAmount: 10n,
      feeOnOutput: false,
      minAmountOut: 1n,
      simFeeDelta: 10n,
    }),
    395n,
  )

  // 3. Cross-mint (vaultOut !== vaultIn), feeOnOutput=true:
  // preVaultOut=500, router yields 250 gross (15 fee -> relayer, 235 -> vaultOut => postVaultOut=735). grossOut = 235 + 15 = 250.
  assert.equal(
    computeExecSimGrossOutBasisFromBalances({
      preVaultOut: 500n,
      postVaultOut: 735n,
      vaultIn: vaultA,
      vaultOut: vaultB,
      amountIn: 400n,
      relayerFeeAmount: 15n,
      feeOnOutput: true,
      minAmountOut: 1n,
      simFeeDelta: 15n,
    }),
    250n,
  )

  // 4. Cross-mint (vaultOut !== vaultIn), feeOnOutput=false:
  // simFeeDelta=99 is in input-mint units (vaultA), MUST NOT be added to output-mint (vaultB) grossOut!
  assert.equal(
    computeExecSimGrossOutBasisFromBalances({
      preVaultOut: 500n,
      postVaultOut: 750n,
      vaultIn: vaultA,
      vaultOut: vaultB,
      amountIn: 400n,
      relayerFeeAmount: 99n,
      feeOnOutput: false,
      minAmountOut: 1n,
      simFeeDelta: 99n,
    }),
    250n,
  )

  // 5. Same-mint mixed-mode WSOL partial fill with REFUND_LEFTOVER (vaultOut === vaultIn), feeOnOutput=true:
  // preVault=1000, amountIn=100 leaves vault -> effectivePre=900; 20 principal refunded + 70 gross proceeds
  // (5 fee -> relayer, 65 net -> vault) => postVault = 900 + 20 + 65 = 985.
  // Deducting exact SiblingRecord netRefund (20) yields (985 - 900 - 20) + 5 = 70 (NOT 90!).
  assert.equal(
    computeExecSimGrossOutBasisFromBalances({
      preVaultOut: 1000n,
      postVaultOut: 985n,
      vaultIn: vaultA,
      vaultOut: vaultA,
      amountIn: 100n,
      relayerFeeAmount: 5n,
      feeOnOutput: true,
      minAmountOut: 1n,
      simFeeDelta: 5n,
      simNetRefund: 20n,
    }),
    70n,
  )
})
