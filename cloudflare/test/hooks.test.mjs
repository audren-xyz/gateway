import assert from 'node:assert/strict'
import test from 'node:test'
import {
  EPOCH_ENTRY_LEN,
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
  SLOT_ENTRY_LEN,
} from '@audren-xyz/sdk'
import { ed25519 } from '@noble/curves/ed25519.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { loadGatewayConfig } from '../src/config.ts'
import { buildZeroPiiAuditRecord } from '../src/hooks/audit.ts'
import { createAuthHook } from '../src/hooks/auth.ts'
import {
  createHoldingsThresholdGateHook,
  deriveGatewayHoldingsChallenge,
} from '../src/hooks/examples/holdings-threshold-gate.ts'
import { createKycAttestationHook } from '../src/hooks/examples/kyc-attestation.ts'
import { createPoiVerifierHook } from '../src/hooks/examples/poi-verifier.ts'
import { createRealtimeRiskApiHook } from '../src/hooks/examples/realtime-risk-api.ts'
import { createX402MicropaymentHook } from '../src/hooks/examples/x402-micropayment.ts'
import { createGeoHook } from '../src/hooks/geo.ts'
import {
  SCREENING_SCHEMA,
  canonicalScreeningSigningBytes,
  clearScreeningCache,
  createScreeningHook,
  verifySignedScreeningSnapshot,
} from '../src/hooks/screen.ts'
import { toHex, utf8 } from '../src/solana/codec.ts'
import { makePubkey } from './helpers.mjs'

function makeCtx(overrides = {}) {
  return {
    requestId: 'req-1',
    route: 'submit',
    cluster: 'mainnet',
    request: new Request('https://gateway.example/v1/relay/submit', { method: 'POST' }),
    env: {},
    country: 'US',
    regionCode: 'CA',
    clientIp: '203.0.113.10',
    callerId: null,
    feeExempt: false,
    rateLimitPerMin: null,
    feeOverride: null,
    metadata: Object.freeze({}),
    ...overrides,
  }
}

test('GeoIP hook is disabled by default and enforces countries, US states, Tor, and fail-closed', () => {
  const defaultCfg = loadGatewayConfig({ CLUSTER: 'devnet' })
  assert.equal(createGeoHook(defaultCfg)(makeCtx({ country: 'KP' })).allow, true)

  const strictCfg = loadGatewayConfig({
    CLUSTER: 'mainnet',
    BLOCKED_COUNTRIES: 'KP,IR',
    BLOCKED_US_STATES: 'NY',
    BLOCK_TOR_EXIT: 'true',
    GEO_FAIL_CLOSED: 'true',
  })
  const hook = createGeoHook(strictCfg)
  assert.equal(hook(makeCtx({ country: 'US', regionCode: 'CA' })).allow, true)
  const blockedCountry = hook(makeCtx({ country: 'KP' }))
  assert.equal(blockedCountry.allow, false)
  assert.equal(blockedCountry.status, 403)
  assert.equal(blockedCountry.code, 'GEO_BLOCKED')

  const blockedState = hook(makeCtx({ country: 'US', regionCode: 'NY' }))
  assert.equal(blockedState.allow, false)
  assert.equal(blockedState.code, 'GEO_BLOCKED')

  const blockedTor = hook(makeCtx({ country: 'T1' }))
  assert.equal(blockedTor.allow, false)
  assert.equal(blockedTor.code, 'GEO_BLOCKED')

  const missingCountry = hook(makeCtx({ country: null }))
  assert.equal(missingCountry.allow, false)
  assert.equal(missingCountry.status, 503)

  // /v1/info exempt by default unless GEO_BLOCK_INFO=true
  assert.equal(hook(makeCtx({ route: 'info', country: 'KP' })).allow, true)
})

test('Auth hook verifies SHA-256 API keys and real WebCrypto Ed25519 JWTs via JWKS', async () => {
  const secretKey = 'audren-test-api-key-99'
  const keyHash = toHex(sha256(utf8(secretKey)))
  const env = {
    AUTH_MODE: 'either',
    AUTH_REQUIRED: 'true',
    API_KEYS_JSON: JSON.stringify([
      {
        keySha256Hex: keyHash,
        callerId: 'partner-alpha',
        feeExempt: true,
        rateLimitPerMin: 120,
      },
    ]),
    JWT_JWKS_URL: 'https://jwks.example.com/.well-known/jwks.json',
    JWT_ISSUER: 'https://auth.example.com',
    JWT_AUDIENCE: 'audren-gateway',
    JWT_REQUIRED_CLAIMS_JSON: JSON.stringify({ kyc: true }),
  }
  const cfg = loadGatewayConfig(env)
  const hook = createAuthHook(cfg)

  // Missing creds -> 401
  const noCreds = await hook(makeCtx({ env }))
  assert.equal(noCreds.allow, false)
  assert.equal(noCreds.status, 401)
  assert.ok(noCreds.headers?.['www-authenticate'])

  // Valid API key -> callerId + feeExempt
  const okKey = await hook(
    makeCtx({
      env,
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-api-key': secretKey },
      }),
    }),
  )
  assert.equal(okKey.allow, true)
  assert.equal(okKey.callerId, 'partner-alpha')
  assert.equal(okKey.feeExempt, true)
  assert.equal(okKey.rateLimitPerMin, 120)

  // Real WebCrypto Ed25519 + RS256 JWT verification & JWT_ALLOWED_ALGS pinning
  const kp = await crypto.subtle.generateKey('Ed25519', true, ['sign', 'verify'])
  const pubJwk = await crypto.subtle.exportKey('jwk', kp.publicKey)
  pubJwk.kid = 'k1'
  const rsaKp = await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify'],
  )
  const rsaPubJwk = await crypto.subtle.exportKey('jwk', rsaKp.publicKey)
  rsaPubJwk.kid = 'r1'
  const b64u = (s) => Buffer.from(s).toString('base64url')
  const head = b64u(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: 'k1' }))
  const payload = b64u(
    JSON.stringify({
      sub: 'user-kyc-42',
      iss: 'https://auth.example.com',
      aud: 'audren-gateway',
      kyc: true,
      tier: 'kyc_l2',
      exp: Math.floor(Date.now() / 1000) + 3600,
    }),
  )
  const sig = new Uint8Array(
    await crypto.subtle.sign('Ed25519', kp.privateKey, utf8(`${head}.${payload}`)),
  )
  const jwt = `${head}.${payload}.${Buffer.from(sig).toString('base64url')}`

  const rsaHead = b64u(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'r1' }))
  const rsaSig = new Uint8Array(
    await crypto.subtle.sign('RSASSA-PKCS1-v1_5', rsaKp.privateKey, utf8(`${rsaHead}.${payload}`)),
  )
  const rsaJwt = `${rsaHead}.${payload}.${Buffer.from(rsaSig).toString('base64url')}`

  const origFetch = globalThis.fetch
  globalThis.fetch = async (url) => {
    if (String(url).includes('jwks.json')) {
      return new Response(JSON.stringify({ keys: [pubJwk, rsaPubJwk] }), { status: 200 })
    }
    throw new Error(`unexpected fetch ${url}`)
  }
  try {
    const okJwt = await hook(
      makeCtx({
        env,
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { authorization: `Bearer ${jwt}` },
        }),
      }),
    )
    assert.equal(okJwt.allow, true)
    assert.equal(okJwt.callerId, 'user-kyc-42')
    assert.equal(okJwt.metadata?.tier, 'kyc_l2')

    // Default config includes RS256 alongside EdDSA and ES256
    const okRsaDefault = await hook(
      makeCtx({
        env,
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { authorization: `Bearer ${rsaJwt}` },
        }),
      }),
    )
    assert.equal(okRsaDefault.allow, true)

    // Pinning JWT_ALLOWED_ALGS="EdDSA,ES256" accepts EdDSA and rejects valid RS256 tokens (401)
    const noRsaEnv = { ...env, JWT_ALLOWED_ALGS: 'EdDSA,ES256' }
    const noRsaCfg = loadGatewayConfig(noRsaEnv)
    assert.equal(noRsaCfg.configErrors.length, 0)
    const noRsaHook = createAuthHook(noRsaCfg)
    const okEdNoRsa = await noRsaHook(
      makeCtx({
        env: noRsaEnv,
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { authorization: `Bearer ${jwt}` },
        }),
      }),
    )
    assert.equal(okEdNoRsa.allow, true)
    const rejRsa = await noRsaHook(
      makeCtx({
        env: noRsaEnv,
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { authorization: `Bearer ${rsaJwt}` },
        }),
      }),
    )
    assert.equal(rejRsa.allow, false)
    assert.equal(rejRsa.status, 401)

    // Unsupported algorithms (e.g. PS256 / RS384 / RS512 / HS256 / none / wrong case / empty comma) fail closed via configErrors
    for (const badAlgs of ['PS256', 'RS384', 'RS512', 'EdDSA,HS256', 'none', 'eddsa', ',']) {
      const badAlgCfg = loadGatewayConfig({ ...env, JWT_ALLOWED_ALGS: badAlgs })
      assert.ok(
        badAlgCfg.configErrors.some((e) => e.includes('JWT_ALLOWED_ALGS')),
        `Expected configErrors for JWT_ALLOWED_ALGS="${badAlgs}"`,
      )
    }

    // Real WebCrypto ES256 verification + RFC 7515 `crit` header rejection + non-strict base64url + JWK alg confusion
    const ecKp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify'])
    const ecPubJwk = await crypto.subtle.exportKey('jwk', ecKp.publicKey)
    ecPubJwk.kid = 'ec1'
    const encJwk = { ...ecPubJwk, kid: 'enc1', use: 'enc' }
    const noVerifyJwk = { ...ecPubJwk, kid: 'nv1', key_ops: ['encrypt'] }
    const esHead = b64u(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid: 'ec1' }))
    const esSig = new Uint8Array(
      await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, ecKp.privateKey, utf8(`${esHead}.${payload}`)),
    )
    const esJwt = `${esHead}.${payload}.${Buffer.from(esSig).toString('base64url')}`

    const critHead = b64u(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: 'k1', crit: ['b64'], b64: false }))
    const critSig = new Uint8Array(
      await crypto.subtle.sign('Ed25519', kp.privateKey, utf8(`${critHead}.${payload}`)),
    )
    const critJwt = `${critHead}.${payload}.${Buffer.from(critSig).toString('base64url')}`

    const ecEnv = {
      ...noRsaEnv,
      JWT_JWKS_URL: 'https://jwks-hardened.example.com/.well-known/jwks.json',
    }
    let jwksFetches = 0
    globalThis.fetch = async (url) => {
      if (String(url).includes('jwks-hardened.example.com')) {
        jwksFetches += 1
        return new Response(
          JSON.stringify({ keys: [{ ...pubJwk, alg: 'EdDSA' }, ecPubJwk, encJwk, noVerifyJwk] }),
          { status: 200 },
        )
      }
      if (String(url).includes('jwks-oversize.example.com')) {
        return new Response('x'.repeat(300 * 1024), { status: 200 })
      }
      throw new Error(`unexpected fetch ${url}`)
    }
    const ecHook = createAuthHook(loadGatewayConfig(ecEnv))
    const okEs = await ecHook(
      makeCtx({
        env: ecEnv,
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { authorization: `Bearer ${esJwt}` },
        }),
      }),
    )
    assert.equal(okEs.allow, true)

    // crit header rejected fail-closed
    const rejCrit = await ecHook(
      makeCtx({
        env: ecEnv,
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { authorization: `Bearer ${critJwt}` },
        }),
      }),
    )
    assert.equal(rejCrit.allow, false)

    // Non-strict base64url (contains '+' / whitespace) rejected
    const rejNonStrict = await ecHook(
      makeCtx({
        env: ecEnv,
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { authorization: `Bearer ${head}.${payload}.${Buffer.from(sig).toString('base64')}=` },
        }),
      }),
    )
    assert.equal(rejNonStrict.allow, false)

    // JWK use="enc", key_ops=["encrypt"], and alg/kty mismatch rejected
    for (const badKid of ['enc1', 'nv1']) {
      const h = b64u(JSON.stringify({ alg: 'ES256', typ: 'JWT', kid: badKid }))
      const s = new Uint8Array(
        await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, ecKp.privateKey, utf8(`${h}.${payload}`)),
      )
      const r = await ecHook(
        makeCtx({
          env: ecEnv,
          request: new Request('https://gateway.example/v1/relay/submit', {
            method: 'POST',
            headers: { authorization: `Bearer ${h}.${payload}.${Buffer.from(s).toString('base64url')}` },
          }),
        }),
      )
      assert.equal(r.allow, false)
    }

    // Unknown kid on cold/warm cache obeys 30s cooldown (zero duplicate upstream fetch!)
    const unknownKidHead = b64u(JSON.stringify({ alg: 'EdDSA', typ: 'JWT', kid: 'unknown-kid-999' }))
    const unknownJwt = `${unknownKidHead}.${payload}.${Buffer.from(sig).toString('base64url')}`
    const beforeUnknown = jwksFetches
    const rejUnknown = await ecHook(
      makeCtx({
        env: ecEnv,
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { authorization: `Bearer ${unknownJwt}` },
        }),
      }),
    )
    assert.equal(rejUnknown.allow, false)
    assert.equal(jwksFetches, beforeUnknown, 'Unknown kid within 30s of fetch MUST NOT trigger redundant JWKS fetch')

    // >256 KiB JWKS body fails closed
    const bigJwksEnv = { ...noRsaEnv, JWT_JWKS_URL: 'https://jwks-oversize.example.com/.well-known/jwks.json' }
    const bigHook = createAuthHook(loadGatewayConfig(bigJwksEnv))
    const rejBig = await bigHook(
      makeCtx({
        env: bigJwksEnv,
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { authorization: `Bearer ${esJwt}` },
        }),
      }),
    )
    assert.equal(rejBig.allow, false)
  } finally {
    globalThis.fetch = origFetch
  }
})

test('Screening hook verifies Ed25519 signed snapshots, rejects stale/tampered fail-closed, and returns opaque 403', async () => {
  clearScreeningCache()
  const seed = new Uint8Array(32).fill(5)
  const pubHex = toHex(ed25519.getPublicKey(seed))
  const sanctioned = makePubkey(200).b58
  const nowSec = Math.floor(Date.now() / 1000)

  const payload = {
    schema: SCREENING_SCHEMA,
    version: 1,
    updatedAt: nowSec - 10,
    verifiedAt: nowSec - 5,
    sources: ['ofac-sdn'],
    addresses: [sanctioned],
  }
  const sigHex = toHex(ed25519.sign(canonicalScreeningSigningBytes(payload), seed))
  const signedJson = JSON.stringify({ ...payload, signatureHex: sigHex })

  const verified = verifySignedScreeningSnapshot(signedJson, pubHex, 3600, nowSec)
  assert.equal(verified.ok, true)
  assert.equal(verified.blockedSet.has(sanctioned), true)

  // Tampered address fails signature verification
  const tampered = JSON.stringify({ ...payload, addresses: [makePubkey(201).b58], signatureHex: sigHex })
  assert.equal(verifySignedScreeningSnapshot(tampered, pubHex, 3600, nowSec).ok, false)

  // Stale snapshot fails closed
  assert.equal(verifySignedScreeningSnapshot(signedJson, pubHex, 3600, nowSec + 5000).ok, false)

  // Hook reads from R2 binding and blocks match with opaque 403 POLICY_DENIED
  const cfg = loadGatewayConfig({
    SCREENING_ENABLED: 'true',
    SCREENING_LIST_URL: 'r2://screening/ofac-solana.json',
    SCREENING_SIGNING_PUBKEY_HEX: pubHex,
  })
  const env = {
    SCREENING_BUCKET: {
      async get(key) {
        return key === 'screening/ofac-solana.json' ? { text: async () => signedJson } : null
      },
      async put() {},
    },
  }
  const hook = createScreeningHook(cfg)
  const denied = await hook(makeCtx({ env }), {
    op: 'withdraw',
    tag: 'transact_public',
    poolId: 0,
    instructionCount: 1,
    isSelfPaying: true,
    simulatedCostLamports: 1000n,
    feeMint: null,
    feePaidUnits: 0n,
    recipientAccount: sanctioned,
    targetProgramId: null,
    mintIn: null,
    mintOut: null,
    publicAmountOut: 1000n,
    involvedAddresses: [sanctioned],
    innocenceProof: null,
  })
  assert.equal(denied.allow, false)
  assert.equal(denied.status, 403)
  assert.equal(denied.code, 'POLICY_DENIED')
  assert.equal(denied.error.includes(sanctioned), false)
})

test('Audit record strictly excludes clientIp, ipHash, and nullifiers; example recipes behave as specified', async () => {
  const rec = buildZeroPiiAuditRecord(makeCtx({ callerId: 'c1' }), {
    op: 'transfer',
    status: 'confirmed',
    httpStatus: 200,
    signature: 'sig1',
    relayerPubkey: 'payer1',
    feeMode: 'sponsored',
    feeMint: null,
    feePaidUnits: '0',
    simulatedCostLamports: '10000',
    openedPagesCount: 0,
    errorCode: null,
  })
  const json = JSON.stringify(rec)
  assert.equal(json.includes('203.0.113.10'), false)
  assert.equal('clientIp' in rec, false)
  assert.equal('ipHash' in rec, false)
  assert.equal('nullifiers' in rec, false)

  // x402 returns 402 + PAYMENT-REQUIRED when header absent
  const x402 = createX402MicropaymentHook({
    facilitatorVerifyUrl: 'https://x402.example.com/verify',
    facilitatorSettleUrl: 'https://x402.example.com/settle',
    assetMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
    payToAddress: makePubkey(3).b58,
    amountBaseUnits: '10000',
    network: 'solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp',
  })
  const x402Res = await x402.onRequest(makeCtx())
  assert.equal(x402Res.allow, false)
  assert.equal(x402Res.status, 402)
  assert.equal(x402Res.code, 'PAYMENT_REQUIRED')
  assert.ok(x402Res.headers?.['payment-required'])
  const x402Challenge = JSON.parse(atob(x402Res.headers['payment-required']))
  assert.equal(x402Challenge.x402Version, 2)
  assert.ok(Array.isArray(x402Challenge.accepts) && x402Challenge.accepts.length === 1)
  assert.equal(x402Challenge.accepts[0].amount, '10000')
  assert.equal(x402Challenge.accepts[0].scheme, 'exact')

  // KYC hook enforces tier and amount cap
  const kyc = createKycAttestationHook({
    allowedTiers: ['kyc_l1', 'kyc_l2'],
    maxPublicAmountByTier: { kyc_l1: 1_000n, kyc_l2: null },
  })
  const baseTx = {
    op: 'withdraw',
    tag: 'transact_public',
    poolId: 0,
    instructionCount: 1,
    isSelfPaying: true,
    simulatedCostLamports: 1000n,
    feeMint: null,
    feePaidUnits: 0n,
    recipientAccount: makePubkey(4).b58,
    targetProgramId: null,
    mintIn: null,
    mintOut: null,
    publicAmountOut: 5_000n,
    involvedAddresses: [makePubkey(4).b58],
    innocenceProof: null,
  }
  assert.equal(kyc.onBeforeBroadcast(makeCtx({ metadata: { tier: 'kyc_l1' } }), baseTx).allow, false)
  assert.equal(kyc.onBeforeBroadcast(makeCtx({ metadata: { tier: 'kyc_l2' } }), baseTx).allow, true)

  // PoI hook verifies innocenceProof
  const poi = createPoiVerifierHook({
    acceptedAspIds: ['audren-asp-1'],
    isAcceptedAspRoot: (_id, root) => root === 'aa'.repeat(32),
    verifyProof: (p) => p.proofB64 === 'dmFsaWQ=',
  })
  assert.equal((await poi.onBeforeBroadcast(makeCtx(), baseTx)).allow, false)
  assert.equal(
    (
      await poi.onBeforeBroadcast(makeCtx(), {
        ...baseTx,
        innocenceProof: { aspId: 'audren-asp-1', aspRootHex: 'aa'.repeat(32), proofB64: 'dmFsaWQ=' },
      })
    ).allow,
    true,
  )

  // Real-time risk API fails closed on unreachable URL and on malformed/empty 200 payload
  const risk = createRealtimeRiskApiHook({ endpointUrl: 'http://127.0.0.1:9999/risk' })
  const riskRes = await risk.onBeforeBroadcast(makeCtx(), baseTx)
  assert.equal(riskRes.allow, false)
  assert.equal(riskRes.status, 503)
  assert.equal(riskRes.code, 'SCREENING_UNAVAILABLE')

  const origFetch = globalThis.fetch
  globalThis.fetch = async (url) => {
    if (String(url).includes('risk.example.com')) {
      return new Response(JSON.stringify({ error: 'upstream degraded' }), { status: 200 })
    }
    if (String(url).includes('x402.example.com')) {
      return new Response(JSON.stringify({ valid: 'false' }), { status: 200 })
    }
    throw new Error(`unexpected ${url}`)
  }
  try {
    const riskHttps = createRealtimeRiskApiHook({ endpointUrl: 'https://risk.example.com/score' })
    const badRisk = await riskHttps.onBeforeBroadcast(makeCtx(), baseTx)
    assert.equal(badRisk.allow, false)
    assert.equal(badRisk.status, 503)
    assert.equal(badRisk.code, 'SCREENING_UNAVAILABLE')

    // x402 rejects non-boolean truthy `{ valid: "false" }`
    const badX402 = await x402.onRequest(
      makeCtx({
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { 'payment-signature': 'fake-sig' },
        }),
      }),
    )
    assert.equal(badX402.allow, false)
    assert.equal(badX402.status, 402)
  } finally {
    globalThis.fetch = origFetch
  }
})

test('Config validation rejects incomplete screening config, non-alpha2 countries, typoed security booleans, and applies cluster-aware defaults', () => {
  const missingScreen = loadGatewayConfig({ SCREENING_ENABLED: 'true' })
  assert.ok(missingScreen.configErrors.some((e) => e.includes('SCREENING_LIST_URL')))
  assert.ok(missingScreen.configErrors.some((e) => e.includes('SCREENING_SIGNING_PUBKEY_HEX')))

  const badCountry = loadGatewayConfig({ BLOCKED_COUNTRIES: 'USA,KP' })
  assert.ok(badCountry.configErrors.some((e) => e.includes('BLOCKED_COUNTRIES')))

  const badUsState = loadGatewayConfig({ BLOCKED_US_STATES: 'New York,NY' })
  assert.ok(badUsState.configErrors.some((e) => e.includes('BLOCKED_US_STATES')))

  for (const key of [
    'SCREENING_ENABLED',
    'AUTH_REQUIRED',
    'REQUIRE_AUTH_ON_INFO',
    'GEO_FAIL_CLOSED',
    'GEO_BLOCK_INFO',
    'BLOCK_TOR_EXIT',
  ]) {
    const badBool = loadGatewayConfig({ [key]: 'tru' })
    assert.ok(
      badBool.configErrors.some((e) => e.includes(key)),
      `Expected configErrors for typoed boolean ${key}="tru"`,
    )
  }

  const mainnetBlank = loadGatewayConfig({
    CLUSTER: 'mainnet',
    MAX_DAILY_SPONSORED_SOL: '',
    SPONSORED_PER_IP_PER_HOUR: '',
    SPONSORED_PER_IP_PER_DAY: '',
    SPONSORED_COOLDOWN_SEC: '',
  })
  assert.equal(mainnetBlank.configErrors.length, 0)
  assert.equal(mainnetBlank.maxDailySponsoredLamports, 50_000_000n)
  assert.equal(mainnetBlank.sponsoredPerIpPerHour, 6)
  assert.equal(mainnetBlank.sponsoredPerIpPerDay, 12)
  assert.equal(mainnetBlank.sponsoredCooldownSec, 15)
})

function buildMockGlobalRootHistory(
  poolId,
  ringKind,
  ringIdx,
  aGlobalHex,
  sha256RootHex,
  latestSlot = 1_000n,
) {
  const buf = new Uint8Array(ROOT_HISTORY_LEN)
  const dv = new DataView(buf.buffer)
  buf.set(new TextEncoder().encode(ROOTS_MAGIC), 0)
  buf[RT_OFF_VERSION] = PROTOCOL_VERSION
  buf[RT_OFF_BUMP] = 254
  buf[RT_OFF_VK_ID] = 0
  dv.setUint32(RT_OFF_POOL_ID, poolId, true)
  dv.setUint16(RT_OFF_SLOT_CURSOR, ringKind === 0 ? ringIdx : 0, true)
  dv.setUint16(RT_OFF_EPOCH_CURSOR, ringKind === 1 ? ringIdx : 0, true)
  dv.setUint16(RT_OFF_SLOT_COUNT, 1, true)
  dv.setUint16(RT_OFF_EPOCH_COUNT, 1, true)
  dv.setBigUint64(RT_OFF_LATEST_SLOT, latestSlot, true)
  dv.setBigUint64(RT_OFF_EPOCH_INTERVAL, 32n, true)
  for (let i = 0; i < 32; i++) {
    buf[RT_OFF_LATEST_SHA256_ROOT + i] = parseInt(sha256RootHex.slice(i * 2, i * 2 + 2), 16)
  }
  // Always set valid compressed G1 infinity marker on both cursor slots before populating target ring
  buf[RT_OFF_SLOT_RING] = 0xc0
  buf[RT_OFF_EPOCH_RING] = 0xc0
  if (ringKind === 0) {
    // Slot entry (56 B): [aGlobal(48), slot(8)]
    const off = RT_OFF_SLOT_RING + ringIdx * SLOT_ENTRY_LEN
    for (let i = 0; i < 48; i++) {
      buf[off + i] = parseInt(aGlobalHex.slice(i * 2, i * 2 + 2), 16)
    }
    dv.setBigUint64(off + 48, latestSlot, true)
  } else {
    // Epoch entry (96 B): [aGlobal(48), sha256Root(32), slot(8), pad(8)]
    const off = RT_OFF_EPOCH_RING + ringIdx * EPOCH_ENTRY_LEN
    for (let i = 0; i < 48; i++) {
      buf[off + i] = parseInt(aGlobalHex.slice(i * 2, i * 2 + 2), 16)
    }
    for (let i = 0; i < 32; i++) {
      buf[off + 48 + i] = parseInt(sha256RootHex.slice(i * 2, i * 2 + 2), 16)
    }
    dv.setBigUint64(off + 80, latestSlot, true)
  }
  return buf
}

test('HoldingsThresholdGate hook verifies live Mode 3 BLS12-381 Groth16 proofs (zero WASM), resists dust griefing, rejects spent/expired/tampered fail-closed', async () => {
  // Canonical Mode 3 BLS12-381 Groth16 proof vector from audren spec/test-vectors.json (real frozen vk_id=0 proof).
  const HEADER_B64URL =
    'eyJzY2hlbWEiOiJhdWRyZW4tYmFsYW5jZS1wcm9vZi92MiIsInByb2dyYW1JZCI6IkFVRFJCSzZrVmtRb0VHbTNFQjdzd2QzNFNVUHFySFplTkVrQjV2WldWU3YzIiwicG9vbElkIjowLCJ2a0lkIjowLCJtaW50IjoiU28xMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMTExMiIsIm1pblRocmVzaG9sZCI6IjEwMDAwMDAwIiwidmVyaWZpZXJEb21haW4iOiJnYXRld2F5LmF1ZHJlbi54eXoiLCJjaGFsbGVuZ2VIZXgiOiI2NWVjZmJlMzM2MzE1ZjZhYjMxOGM2OWQ2NzEzM2RiYjFlZTAyOGMwZjlkMmZjODBkZjJlMjExOTA4NDI2MDFlIiwiZXhwaXJlc0F0VW5peCI6MTkwMDAwMDAwMCwicHJvb2ZzIjpbeyJzdWJUaHJlc2hvbGQiOiIxMDAwMDAwMCIsImFHbG9iYWxIZXgiOiI5NGU1YjIyNTQzYWQzY2M4NDM2M2U1ODlmYThkOTQ0OTM1MGNhNWU2ZTVlNzBlMTM0YTFhNTk4MTEwOTJjZWJlNWY2N2FlMjhhNzE0ODU0OTI1YmVhMmIwOTllNmNlNGIiLCJzaGEyNTZSb290SGV4IjoiY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjY2NjYyIsInJvb3RSaW5nS2luZCI6MCwicm9vdFJpbmdJZHgiOjAsIm51bGxpZmllcnNIZXgiOlsiMzY4YTBjNDAzODNhYWRlMzg0MGFhOWE5NmJkZGY4ZTVkMjRmYjM5MDgwNjQ4M2UzNGU5YjFiMTViN2RlYWJkYSIsIjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAiXSwib3V0Q29tbWl0bWVudHNIZXgiOlsiMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMCIsIjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAiLCIwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwIl0sImJJbm5lckhleCI6IjAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAiLCJwcm9vZkhleCI6ImE3YTlhY2MwNzYwOTI3YjFlYmQyY2E5MGIyY2JmOTk5ZjA1NTlmNDk5MDgyOTc4YmEyMWU3MjZhZDMwOTI3NDA3ODRjOWRjYmY2YTFlZThiN2VmM2RmYTgwZmFhNzJkZDgwMTNjYjMzMWI4ZjQ5MmEwNTI0OTcyZWFlYTRmNmQxYzE0YmQ5NzAzZDI3YTU3ZmRmYWE1NjZiMjg5YWRhMDkzMTJlNTRmNDVlYTU2ODRmZmQ3NzhjM2NkMGE1NzFmZDE0NGI4MGEzODU0OTNhNmUzNWYwZjlmZjNiY2RjYWNmZjMwYjNjYjkzOGQ2YzIzOTQ4YzFhMDcyNzNhMmY3MWQyNmQwODYxN2IyZjQwN2Y1MmU3MTYxYjVlYjEwMzI5NTk5ZTE3MjM4MjVkNzhlODQ1YjhkMmViYmUyMDViNzVjMWRjZGVhODU1ZGU0MzU1MGRiZTU4MWE3MjBkZjVjZjU4NzY3NDc4MmZmZDIyNjY2MDAzMTU2ODNhNThjMTEzYSJ9XX0'
  const WSOL_MINT = 'So11111111111111111111111111111111111111112'
  const VERIFIER_DOMAIN = 'gateway.audren.xyz'
  const CHALLENGE_HEX = '65ecfbe336315f6ab318c69d67133dbb1ee028c0f9d2fc80df2e21190842601e'
  const A_GLOBAL_HEX = '94e5b22543ad3cc84363e589fa8d9449350ca5e6e5e70e134a1a59811092cebe5f67ae28a714854925bea2b099e6ce4b'
  const SHA256_ROOT_HEX = 'cc'.repeat(32)
  const rootHistoryBytes = buildMockGlobalRootHistory(0, 0, 0, A_GLOBAL_HEX, SHA256_ROOT_HEX, 1_000n)
  const emptyRootHistoryBytes = buildMockGlobalRootHistory(0, 0, 0, 'c0' + '00'.repeat(47), '00'.repeat(32), 1_000n)

  // Stateless challenge helper is domain-, mint-, and bucket-separated
  const c1 = toHex(deriveGatewayHoldingsChallenge('relay.a.example', WSOL_MINT, 100n))
  const c2 = toHex(deriveGatewayHoldingsChallenge('relay.b.example', WSOL_MINT, 100n))
  const c3 = toHex(deriveGatewayHoldingsChallenge('relay.a.example', WSOL_MINT, 101n))
  assert.equal(c1.length, 64)
  assert.notEqual(c1, c2)
  assert.notEqual(c1, c3)

  let rpcCalls = 0
  let nullifierState = [null]
  const hook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 10_000_000n,
    verifierDomain: VERIFIER_DOMAIN,
    mode: 'sponsor_if_proven',
    tierLabel: 'vip_sol',
    maxSimulatedCostLamports: 10_000_000n,
    expectedChallenge: () => CHALLENGE_HEX,
    nowUnix: () => 1_750_000_000,
    fetchMultipleAccounts: async (addrs, commit) => {
      rpcCalls += 1
      assert.equal(commit, 'finalized', 'default commitment must be finalized')
      assert.equal(addrs.length, 3) // [GlobalRootHistory, RootCheckpoint PDA, nf0 PDA]
      return [rootHistoryBytes, null, ...nullifierState]
    },
  })

  // 1. Missing header in sponsor_if_proven falls through without fee exemption
  const noHeader = await hook.onRequest(makeCtx())
  assert.equal(noHeader.allow, true)
  assert.equal(noHeader.feeExempt, undefined)
  assert.equal(rpcCalls, 0)

  // 2. Valid live proof grants feeExempt + cross-isolate proof-bound rateLimitKey (NO IP-derived callerId!) + metadata tier
  const ok = await hook.onRequest(
    makeCtx({
      clientIp: '198.51.100.1',
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': HEADER_B64URL },
      }),
    }),
  )
  assert.equal(ok.allow, true)
  assert.equal(ok.feeExempt, true)
  assert.equal(ok.anonymousIdentity, true)
  assert.equal(ok.callerId, undefined, 'anonymous ZK holder MUST NOT populate audit callerId')
  assert.match(ok.rateLimitKey ?? '', /^holdings:vip_sol:[0-9a-f]{24}$/)
  assert.equal(ok.rateLimitPerMin, 30)
  assert.equal(ok.metadata?.holdingsVerified, 'true')
  assert.equal(ok.metadata?.holdingsTier, 'vip_sol')
  assert.equal(hook.holdingsGateInfo?.mint, WSOL_MINT)
  assert.equal(hook.holdingsGateInfo?.minThreshold, '10000000')
  assert.equal(rpcCalls, 1)

  // Zero-PII audit record MUST emit callerId=null & country=null for anonymous Mode 3 holder
  const auditRec = buildZeroPiiAuditRecord(
    makeCtx({
      clientIp: '198.51.100.1',
      country: 'DE',
      callerId: ok.callerId ?? null,
      rateLimitKey: ok.rateLimitKey ?? null,
      anonymousIdentity: ok.anonymousIdentity === true,
      feeExempt: true,
    }),
    {
      op: 'transfer',
      status: 'confirmed',
      httpStatus: 200,
      signature: '5FakeSig11111111111111111111111111111111111111111111111111111111111111111111111111111111',
      relayerPubkey: '11111111111111111111111111111111',
      feeMode: 'exempt',
      feeMint: null,
      feePaidUnits: '0',
      simulatedCostLamports: '1000000',
      openedPagesCount: 0,
      errorCode: null,
    },
  )
  assert.equal(auditRec.callerId, null)
  assert.equal(auditRec.country, null)

  // Cross-isolate proof-bound rateLimitKey maps the SAME proof across different IPs into ONE bucket
  // (defeating multi-IP botnet sharing of a single proof to bypass per-minute limits), with zero IP PII.
  const okOtherIp = await hook.onRequest(
    makeCtx({
      clientIp: '198.51.100.2',
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': HEADER_B64URL },
      }),
    }),
  )
  assert.equal(okOtherIp.allow, true)
  assert.equal(okOtherIp.callerId, undefined)
  assert.match(okOtherIp.rateLimitKey ?? '', /^holdings:vip_sol:[0-9a-f]{24}$/)
  assert.equal(ok.rateLimitKey, okOtherIp.rateLimitKey)

  // Pre-pairing IP throttle blocks pure-JS BLS12-381 pairing CPU DoS with 429 RATE_LIMITED
  const tightThrottleHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 10_000_000n,
    verifierDomain: VERIFIER_DOMAIN,
    mode: 'require_proof',
    maxVerifyAttemptsPerIpPerMin: 1,
    expectedChallenge: () => CHALLENGE_HEX,
    nowUnix: () => 1_750_000_000,
    fetchMultipleAccounts: async () => [rootHistoryBytes, null, null],
  })
  const firstAttempt = await tightThrottleHook.onRequest(
    makeCtx({
      clientIp: '203.0.113.99',
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': HEADER_B64URL },
      }),
    }),
  )
  assert.equal(firstAttempt.allow, true)
  const secondAttempt = await tightThrottleHook.onRequest(
    makeCtx({
      clientIp: '203.0.113.99',
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': HEADER_B64URL },
      }),
    }),
  )
  assert.equal(secondAttempt.allow, false)
  assert.equal(secondAttempt.status, 429)
  assert.equal(secondAttempt.code, 'RATE_LIMITED')

  // Optional maxProofAgeSec rejects far-future proof expiry before pairings/RPC
  const boundedAgeHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 10_000_000n,
    verifierDomain: VERIFIER_DOMAIN,
    mode: 'require_proof',
    maxProofAgeSec: 3600,
    expectedChallenge: () => CHALLENGE_HEX,
    nowUnix: () => 1_750_000_000,
    fetchMultipleAccounts: async () => {
      throw new Error('RPC must not be called when maxProofAgeSec fails')
    },
  })
  const tooFarFuture = await boundedAgeHook.onRequest(
    makeCtx({
      clientIp: '203.0.113.100',
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': HEADER_B64URL },
      }),
    }),
  )
  assert.equal(tooFarFuture.allow, false)
  assert.equal(tooFarFuture.status, 403)
  assert.equal(tooFarFuture.code, 'INVALID_HOLDINGS_PROOF')

  // 3. onBeforeBroadcast enforces maxSimulatedCostLamports on holdings-exempt calls
  const txBase = {
    op: 'transfer',
    tag: 'transact_private',
    poolId: 0,
    instructionCount: 1,
    isSelfPaying: false,
    simulatedCostLamports: 5_000_000n,
    feeMint: null,
    feePaidUnits: 0n,
    recipientAccount: null,
    targetProgramId: null,
    mintIn: null,
    mintOut: null,
    publicAmountOut: null,
    involvedAddresses: [],
    innocenceProof: null,
  }
  assert.equal(
    hook.onBeforeBroadcast(
      makeCtx({ metadata: { holdingsVerified: 'true', holdingsGrantedFeeExempt: 'true' } }),
      txBase,
    ).allow,
    true,
  )
  assert.equal(
    hook.onBeforeBroadcast(
      makeCtx({ metadata: { holdingsVerified: 'true', holdingsGrantedFeeExempt: 'true' } }),
      { ...txBase, simulatedCostLamports: 25_000_000n },
    ).allow,
    false,
  )
  // Pre-existing feeExempt caller (e.g., API key / JWT) is NOT downgraded by holdings-gate cap!
  assert.equal(
    hook.onBeforeBroadcast(
      makeCtx({ feeExempt: true, metadata: { holdingsVerified: 'true' } }),
      { ...txBase, simulatedCostLamports: 25_000_000n },
    ).allow,
    true,
  )

  // 4. Real Solana JSON-RPC owner filtering: 1-lamport SystemProgram dust passes while
  //    real 0-byte AUDREN_PROGRAM_ID-owned spent NullifierPDA rejects 403 INVALID_HOLDINGS_PROOF!
  const rhB64 = Buffer.from(rootHistoryBytes).toString('base64')
  const origFetch = globalThis.fetch
  try {
    globalThis.fetch = async (_url, init) => {
      const body = JSON.parse(String(init?.body ?? '{}'))
      assert.equal(body.params?.[1]?.commitment, 'finalized', 'default JSON-RPC commitment must be finalized')
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            context: { slot: 779 },
            value: [
              { lamports: 5_000_000, owner: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3', data: [rhB64, 'base64'] },
              null,
              { lamports: 1, owner: '11111111111111111111111111111111', data: ['', 'base64'] },
            ],
          },
        }),
        { status: 200 },
      )
    }
    const rpcHook = createHoldingsThresholdGateHook({
      mint: WSOL_MINT,
      minThreshold: 10_000_000n,
      verifierDomain: VERIFIER_DOMAIN,
      mode: 'sponsor_if_proven',
      // Also verify 0x-prefixed custom challenge normalizes cleanly
      expectedChallenge: () => `0x${CHALLENGE_HEX}`,
      nowUnix: () => 1_750_000_000,
      rpcUrl: 'https://rpc.example.com',
    })
    const dustRpcOk = await rpcHook.onRequest(
      makeCtx({
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { 'x-audren-holdings-proof': HEADER_B64URL },
        }),
      }),
    )
    assert.equal(dustRpcOk.allow, true)

    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            context: { slot: 779 },
            value: [
              { lamports: 5_000_000, owner: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3', data: [rhB64, 'base64'] },
              null,
              { lamports: 890_880, owner: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3', data: ['', 'base64'] },
            ],
          },
        }),
        { status: 200 },
      )
    const spentRpcRej = await rpcHook.onRequest(
      makeCtx({
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { 'x-audren-holdings-proof': HEADER_B64URL },
        }),
      }),
    )
    assert.equal(spentRpcRej.allow, false)
    assert.equal(spentRpcRej.status, 403)
    assert.equal(spentRpcRej.code, 'INVALID_HOLDINGS_PROOF')
  } finally {
    globalThis.fetch = origFetch
  }

  // 5. Custom fetcher returning 0-byte program-owned spent NullifierPDA rejects 403 INVALID_HOLDINGS_PROOF
  nullifierState = [new Uint8Array(0)]
  const spent = await hook.onRequest(
    makeCtx({
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': HEADER_B64URL },
      }),
    }),
  )
  assert.equal(spent.allow, false)
  assert.equal(spent.status, 403)
  assert.equal(spent.code, 'INVALID_HOLDINGS_PROOF')

  // 6. Expired proof fails fast BEFORE RPC (0 extra RPC calls)
  nullifierState = [null]
  const prevCalls = rpcCalls
  const expiredHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 10_000_000n,
    verifierDomain: VERIFIER_DOMAIN,
    expectedChallenge: () => CHALLENGE_HEX,
    nowUnix: () => 2_000_000_001,
    fetchMultipleAccounts: async () => {
      rpcCalls += 1
      return [rootHistoryBytes, null, null]
    },
  })
  const expRes = await expiredHook.onRequest(
    makeCtx({
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': HEADER_B64URL },
      }),
    }),
  )
  assert.equal(expRes.allow, false)
  assert.equal(expRes.status, 403)
  assert.equal(rpcCalls, prevCalls)

  // 7. require_proof mode rejects missing header with 403 HOLDINGS_PROOF_REQUIRED + challenge header
  const strictHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 10_000_000n,
    verifierDomain: VERIFIER_DOMAIN,
    mode: 'require_proof',
    nowUnix: () => 1_750_000_000,
    fetchMultipleAccounts: async () => [rootHistoryBytes, null, null],
  })
  const missingStrict = await strictHook.onRequest(makeCtx())
  assert.equal(missingStrict.allow, false)
  assert.equal(missingStrict.status, 403)
  assert.equal(missingStrict.code, 'HOLDINGS_PROOF_REQUIRED')
  assert.match(missingStrict.headers?.['x-audren-holdings-challenge'] ?? '', /^[0-9a-f]{64}$/)

  // 8. RPC failure fails closed with 503 HOLDINGS_VERIFICATION_UNAVAILABLE
  const outageHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 10_000_000n,
    verifierDomain: VERIFIER_DOMAIN,
    expectedChallenge: () => CHALLENGE_HEX,
    nowUnix: () => 1_750_000_000,
    fetchMultipleAccounts: async () => {
      throw new Error('RPC timeout')
    },
  })
  const outageRes = await outageHook.onRequest(
    makeCtx({
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': HEADER_B64URL },
      }),
    }),
  )
  assert.equal(outageRes.allow, false)
  assert.equal(outageRes.status, 503)
  assert.equal(outageRes.code, 'HOLDINGS_VERIFICATION_UNAVAILABLE')

  // 9. GET /v1/fee-quote receives VIP feeExempt when header attached (and stays discoverable without header)
  const quoteNoHeader = await hook.onRequest(
    makeCtx({
      route: 'fee-quote',
      request: new Request('https://gateway.example/v1/fee-quote?op=transfer'),
    }),
  )
  assert.equal(quoteNoHeader.allow, true)
  assert.equal(quoteNoHeader.feeExempt, undefined)

  const quoteWithProof = await hook.onRequest(
    makeCtx({
      route: 'fee-quote',
      request: new Request('https://gateway.example/v1/fee-quote?op=transfer', {
        headers: { 'x-audren-holdings-proof': HEADER_B64URL },
      }),
    }),
  )
  assert.equal(quoteWithProof.allow, true)
  assert.equal(quoteWithProof.feeExempt, true)
  assert.equal(quoteWithProof.metadata?.holdingsVerified, 'true')

  // 10. Malformed header returns 403 INVALID_HOLDINGS_PROOF AND includes x-audren-holdings-challenge
  const malformedRes = await strictHook.onRequest(
    makeCtx({
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': '!!!not-valid-base64url!!!' },
      }),
    }),
  )
  assert.equal(malformedRes.allow, false)
  assert.equal(malformedRes.status, 403)
  assert.equal(malformedRes.code, 'INVALID_HOLDINGS_PROOF')
  assert.match(malformedRes.headers?.['x-audren-holdings-challenge'] ?? '', /^[0-9a-f]{64}$/)

  // 11. fetchMultipleAccountsWithOwner enforces owner filtering inside SDK (defeats SystemProgram dust)
  const ownerHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 10_000_000n,
    verifierDomain: VERIFIER_DOMAIN,
    expectedChallenge: () => CHALLENGE_HEX,
    nowUnix: () => 1_750_000_000,
    fetchMultipleAccountsWithOwner: async () => [
      { owner: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3', data: rootHistoryBytes },
      null,
      { owner: '11111111111111111111111111111111', data: new Uint8Array(0) },
    ],
  })
  const ownerDustOk = await ownerHook.onRequest(
    makeCtx({
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': HEADER_B64URL },
      }),
    }),
  )
  assert.equal(ownerDustOk.allow, true)

  // 11b. fetchMultipleAccountsWithContext passes live contextSlot into maxRootAgeSlots checks
  let observedCtxCommit = null
  const ctxFreshHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 10_000_000n,
    verifierDomain: VERIFIER_DOMAIN,
    expectedChallenge: () => CHALLENGE_HEX,
    nowUnix: () => 1_750_000_000,
    maxRootAgeSlots: 100n,
    fetchMultipleAccountsWithContext: async (addrs, commit) => {
      observedCtxCommit = commit
      assert.equal(addrs.length, 3)
      return {
        contextSlot: 1_050n,
        accounts: [
          { owner: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3', data: rootHistoryBytes },
          null,
          null,
        ],
      }
    },
  })
  const ctxFreshOk = await ctxFreshHook.onRequest(
    makeCtx({
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': HEADER_B64URL },
      }),
    }),
  )
  assert.equal(ctxFreshOk.allow, true)
  assert.equal(observedCtxCommit, 'finalized')

  const ctxStaleHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 10_000_000n,
    verifierDomain: VERIFIER_DOMAIN,
    expectedChallenge: () => CHALLENGE_HEX,
    nowUnix: () => 1_750_000_000,
    maxRootAgeSlots: 100n,
    fetchMultipleAccountsWithContext: async () => ({
      contextSlot: 50_000n,
      accounts: [
        { owner: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3', data: rootHistoryBytes },
        null,
        null,
      ],
    }),
  })
  const ctxStaleRej = await ctxStaleHook.onRequest(
    makeCtx({
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': HEADER_B64URL },
      }),
    }),
  )
  assert.equal(ctxStaleRej.allow, false)
  assert.equal(ctxStaleRej.status, 403)
  assert.equal(ctxStaleRej.code, 'INVALID_HOLDINGS_PROOF')
  assert.equal(ctxStaleRej.error.includes('’'), false, 'Error message must use ASCII apostrophe')

  // Missing root hint mentions RootCheckpoint / ArchiveRoot (0x19)
  const missingRootHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 10_000_000n,
    verifierDomain: VERIFIER_DOMAIN,
    expectedChallenge: () => CHALLENGE_HEX,
    nowUnix: () => 1_750_000_000,
    fetchMultipleAccountsWithOwner: async () => [
      { owner: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3', data: emptyRootHistoryBytes },
      null,
      null,
    ],
  })
  const missingRootRej = await missingRootHook.onRequest(
    makeCtx({
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': HEADER_B64URL },
      }),
    }),
  )
  assert.equal(missingRootRej.allow, false)
  assert.equal(missingRootRej.status, 403)
  assert.match(missingRootRej.error ?? '', /RootCheckpoint.*ArchiveRoot/i)

  // Already-feeExempt caller (e.g. API key / JWT) does NOT receive holdingsGrantedFeeExempt='true'
  const preExemptOk = await hook.onRequest(
    makeCtx({
      feeExempt: true,
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': HEADER_B64URL },
      }),
    }),
  )
  assert.equal(preExemptOk.allow, true)
  assert.equal(preExemptOk.feeExempt, true)
  assert.equal(preExemptOk.metadata?.holdingsVerified, 'true')
  assert.equal(preExemptOk.metadata?.holdingsGrantedFeeExempt, undefined)

  // 12. ENVIRONMENT=local permits loopback http://127.0.0.1 RPC_URL (blocked in production)
  const localRpcHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 10_000_000n,
    verifierDomain: VERIFIER_DOMAIN,
    expectedChallenge: () => CHALLENGE_HEX,
    nowUnix: () => 1_750_000_000,
    rpcUrl: 'http://127.0.0.1:8899',
  })
  const origFetchLocal = globalThis.fetch
  try {
    globalThis.fetch = async () =>
      new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            context: { slot: 779 },
            value: [
              { lamports: 5_000_000, owner: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3', data: rhB64 ? [rhB64, 'base64'] : ['', 'base64'] },
              null,
              null,
            ],
          },
        }),
        { status: 200 },
      )
    const prodBlocked = await localRpcHook.onRequest(
      makeCtx({
        env: { ENVIRONMENT: 'production' },
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { 'x-audren-holdings-proof': HEADER_B64URL },
        }),
      }),
    )
    assert.equal(prodBlocked.allow, false)
    assert.equal(prodBlocked.status, 503)

    const localAllowed = await localRpcHook.onRequest(
      makeCtx({
        env: { ENVIRONMENT: 'local', PROGRAM_ID: '   ' },
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { 'x-audren-holdings-proof': HEADER_B64URL },
        }),
      }),
    )
    assert.equal(localAllowed.allow, true)
  } finally {
    globalThis.fetch = origFetchLocal
  }

  // minThreshold > u64::MAX and invalid poolId/programId/commitment/maxRootAgeSlots rejected at construction
  assert.throws(() =>
    createHoldingsThresholdGateHook({
      mint: WSOL_MINT,
      minThreshold: 0x1_0000_0000_0000_0000n,
      verifierDomain: 'audren.xyz',
    }),
  )
  assert.throws(() =>
    createHoldingsThresholdGateHook({
      mint: WSOL_MINT,
      minThreshold: 1n,
      verifierDomain: 'audren.xyz',
      poolId: -1,
    }),
  )
  assert.throws(() =>
    createHoldingsThresholdGateHook({
      mint: WSOL_MINT,
      minThreshold: 1n,
      verifierDomain: 'audren.xyz',
      programId: 'not-a-valid-pubkey!!!',
    }),
  )
  assert.throws(() =>
    createHoldingsThresholdGateHook({
      mint: WSOL_MINT,
      minThreshold: 1n,
      verifierDomain: 'audren.xyz',
      maxRootAgeSlots: -5,
    }),
  )
  // Whitespace-padded custom expectedChallenge is trimmed on X-Audren-Holdings-Challenge
  const wsChallengeHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 1_000_000n,
    verifierDomain: 'audren.xyz',
    mode: 'require_proof',
    expectedChallenge: () => `  0x${CHALLENGE_HEX}  `,
  })
  const wsMissing = await wsChallengeHook.onRequest(makeCtx())
  assert.equal(wsMissing.allow, false)
  assert.equal(wsMissing.headers?.['x-audren-holdings-challenge'], CHALLENGE_HEX)
})

test('Config validation fails closed on invalid target/self-pay mints, missing R2 bucket, malformed FEE_SCHEDULE_JSON numerics, and invalid API_KEYS_JSON', () => {
  const badTargets = loadGatewayConfig({ ALLOWED_TARGET_PROGRAMS: 'not-a-valid-pubkey' })
  assert.ok(badTargets.configErrors.some((e) => e.includes('ALLOWED_TARGET_PROGRAMS')))

  const badSelfPay = loadGatewayConfig({ SELF_PAY_FEE_MINTS: 'bad-mint-pubkey' })
  assert.ok(badSelfPay.configErrors.some((e) => e.includes('SELF_PAY_FEE_MINTS')))

  const missingR2 = loadGatewayConfig({
    SCREENING_ENABLED: 'true',
    SCREENING_LIST_URL: 'r2://screening-v1.json',
    SCREENING_SIGNING_PUBKEY_HEX: '11'.repeat(32),
  })
  assert.equal(missingR2.configErrors.length, 1)
  assert.ok(missingR2.configErrors.some((e) => e.includes('SCREENING_BUCKET')))

  const badScheduleNum = loadGatewayConfig({
    FEE_SCHEDULE_JSON: JSON.stringify({
      So11111111111111111111111111111111111111112: { bps: -10, maxFeeBps: 15000, minFeeBaseUnits: '-5' },
    }),
  })
  assert.ok(badScheduleNum.configErrors.some((e) => e.includes('bps')))
  assert.ok(badScheduleNum.configErrors.some((e) => e.includes('maxFeeBps')))
  assert.ok(badScheduleNum.configErrors.some((e) => e.includes('minFeeBaseUnits')))

  const badScheduleOp = loadGatewayConfig({
    FEE_SCHEDULE_JSON: JSON.stringify({
      So11111111111111111111111111111111111111112: { ops: { unknown_op: { bps: 5 } } },
    }),
  })
  assert.ok(badScheduleOp.configErrors.some((e) => e.includes('unknown op')))

  const badApiKeys = loadGatewayConfig({
    API_KEYS_JSON: JSON.stringify([
      {
        callerId: 'partner-bad-rate',
        keySha256Hex: 'ab'.repeat(32),
        rateLimitPerMin: -1,
      },
      {
        callerId: 'partner-bad-override',
        keySha256Hex: 'cd'.repeat(32),
        feeOverride: { bps: 600, maxFeeBps: 500, minFeeBaseUnits: 'abc' },
      },
    ]),
  })
  assert.ok(badApiKeys.configErrors.some((e) => e.includes('rateLimitPerMin')))
  assert.ok(badApiKeys.configErrors.some((e) => e.includes('feeOverride')))
})

test('Screening snapshot enforces UTF-8 byte length ceiling (not UTF-16 .length)', async () => {
  const { verifySignedScreeningSnapshot } = await import('../src/hooks/screen.ts')
  const privKey = new Uint8Array(32).fill(9)
  const pubKey = ed25519.getPublicKey(privKey)
  const pubHex = Buffer.from(pubKey).toString('hex')
  // Each '€' is 1 UTF-16 code unit (.length === 1) but 3 UTF-8 bytes (.byteLength === 3).
  // 1_500_000 code units < 4_194_304 chars, yet 4_500_000 bytes > 4 MiB!
  const multiBytePayload = '€'.repeat(1_500_000)
  assert.ok(multiBytePayload.length < 4 * 1024 * 1024)
  assert.ok(new TextEncoder().encode(multiBytePayload).byteLength > 4 * 1024 * 1024)
  const res = verifySignedScreeningSnapshot(multiBytePayload, pubHex, 3600)
  assert.equal(res.ok, false)
  assert.match(res.reason, /ceiling/i)
})

test('x402 micropayment hook blocks concurrent in-flight replay races and settles non-submit protected routes', async () => {
  const origFetch = globalThis.fetch
  let verifyCalls = 0
  let settleCalls = 0
  let releaseVerify
  const verifyBarrier = new Promise((r) => {
    releaseVerify = r
  })
  try {
    globalThis.fetch = async (url, init) => {
      const s = String(url)
      const parsedBody = init?.body ? JSON.parse(String(init.body)) : null
      if (s.includes('/verify')) {
        verifyCalls++
        assert.equal(parsedBody?.x402Version, 2)
        assert.ok(parsedBody?.paymentPayload && typeof parsedBody.paymentPayload === 'object')
        assert.equal(parsedBody?.paymentRequirements?.amount, '1000')
        await verifyBarrier
        return new Response(JSON.stringify({ isValid: true, payer: 'payer-1' }), { status: 200 })
      }
      if (s.includes('/settle')) {
        settleCalls++
        assert.equal(parsedBody?.x402Version, 2)
        assert.ok(parsedBody?.paymentPayload && typeof parsedBody.paymentPayload === 'object')
        assert.equal(parsedBody?.paymentRequirements?.amount, '1000')
        return new Response(JSON.stringify({ success: true }), { status: 200 })
      }
      return new Response('not found', { status: 404 })
    }

    const hook = createX402MicropaymentHook({
      facilitatorVerifyUrl: 'https://facilitator.example/verify',
      facilitatorSettleUrl: 'https://facilitator.example/settle',
      network: 'solana:mainnet',
      assetMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
      amountBaseUnits: '1000',
      payToAddress: '11111111111111111111111111111111',
      protectedRoutes: ['fee-quote', 'submit'],
    })

    // 1. Two concurrent /v1/fee-quote calls with identical PAYMENT-SIGNATURE:
    //    second MUST be rejected synchronously BEFORE first's /verify resolves!
    const mkQuoteCtx = (reqId, sig) =>
      makeCtx({
        requestId: reqId,
        route: 'fee-quote',
        request: new Request('https://gateway.example/v1/fee-quote?op=withdraw', {
          headers: { 'payment-signature': sig },
        }),
      })

    const p1 = hook.onRequest(mkQuoteCtx('req-1', 'sig-concurrent-1'))
    const res2 = await hook.onRequest(mkQuoteCtx('req-2', 'sig-concurrent-1'))
    assert.equal(res2.allow, false)
    assert.equal(res2.status, 402)
    assert.equal(verifyCalls, 1, 'Second concurrent duplicate must not even hit /verify')

    releaseVerify()
    const res1 = await p1
    assert.equal(res1.allow, true)
    assert.equal(
      settleCalls,
      0,
      'Non-submit protected route MUST defer settlement until onSettleBeforeResponse (2xx)',
    )

    // 1b. Simulating a 503 error calls onAfterResponse without settling, leaving the payment retryable!
    hook.onAfterResponse({ ...mkQuoteCtx('req-1', 'sig-concurrent-1'), metadata: res1.metadata }, 503)
    assert.equal(settleCalls, 0)

    const pRetry = hook.onRequest(mkQuoteCtx('req-1-retry', 'sig-concurrent-1'))
    releaseVerify()
    const resRetry = await pRetry
    assert.equal(resRetry.allow, true)
    const settleDecision = await hook.onSettleBeforeResponse(
      { ...mkQuoteCtx('req-1-retry', 'sig-concurrent-1'), metadata: resRetry.metadata },
      new Response(JSON.stringify({ ok: true }), { status: 200 }),
    )
    assert.equal(settleDecision.allow, true)
    assert.equal(settleCalls, 1, 'onSettleBeforeResponse MUST settle on 2xx and attach payment-response')
    assert.ok(settleDecision.headers?.['payment-response'])

    // 2. Replaying the same signature on /v1/fee-quote after settlement is rejected
    const res3 = await hook.onRequest(mkQuoteCtx('req-3', 'sig-concurrent-1'))
    assert.equal(res3.allow, false)
    assert.equal(res3.status, 402)
  } finally {
    globalThis.fetch = origFetch
  }
})

test('x402 inFlightPaymentSigs is released immediately on later onRequest reject, 400 FIREWALL_REJECTED, 503 LOW_BALANCE, and unexpected exception so retry succeeds', async () => {
  const { clearGatewayRuntimeCaches, handleGatewayRequest } = await import('../src/router.ts')
  const { createSqliteGuard, makeMockExecCtx, makeSigner, makeValidTransactPayload } = await import('./helpers.mjs')
  clearGatewayRuntimeCaches()
  const signer = makeSigner(31)
  const origFetch = globalThis.fetch
  let verifyCalls = 0
  let payerLamports = 5_000_000_000
  try {
    globalThis.fetch = async (url, init) => {
      if (String(url).includes('/verify')) {
        verifyCalls++
        return new Response(JSON.stringify({ isValid: true, payer: 'payer-retry' }), { status: 200 })
      }
      const rpcBody = init?.body ? JSON.parse(String(init.body)) : {}
      if (rpcBody.method === 'getGenesisHash') {
        return new Response(
          JSON.stringify({ jsonrpc: '2.0', id: 1, result: 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG' }),
          { status: 200 },
        )
      }
      return new Response(
        JSON.stringify({
          jsonrpc: '2.0',
          id: 1,
          result: {
            value: [
              {
                lamports: payerLamports,
                owner: '11111111111111111111111111111111',
                data: ['', 'base64'],
              },
            ],
          },
        }),
        { status: 200 },
      )
    }

    const x402Hook = createX402MicropaymentHook({
      facilitatorVerifyUrl: 'https://facilitator.example/verify',
      facilitatorSettleUrl: 'https://facilitator.example/settle',
      network: 'solana:mainnet',
      assetMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
      amountBaseUnits: '1000',
      payToAddress: '11111111111111111111111111111111',
      protectedRoutes: ['submit'],
    })

    const env = {
      CLUSTER: 'devnet',
      RPC_URL: 'https://mock-rpc.example',
      SEND_RPC_URL: 'https://mock-rpc.example',
      FEE_MODEL: 'free',
      RELAYER_SECRETS_JSON: JSON.stringify([signer.secretB64]),
    }
    const { rpc } = createSqliteGuard()

    // 1. Later onRequest hook rejects after x402 reserved inFlightPaymentSigs -> immediately released!
    let rejectLater = true
    const laterGate = {
      onRequest() {
        if (rejectLater) {
          return { allow: false, status: 403, code: 'POLICY_DENIED', error: 'Secondary gate denied.' }
        }
        return { allow: true }
      },
    }
    const sig = 'sig-release-on-early-reject'
    const execCtx1 = makeMockExecCtx()
    const res1 = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'payment-signature': sig },
        body: JSON.stringify({ instructionDataB64: 'AA==', accounts: [] }),
      }),
      env,
      execCtx1,
      { guardOverride: rpc, extraHooks: [x402Hook, laterGate] },
    )
    await execCtx1.flush()
    assert.equal(res1.status, 403)
    assert.equal((await res1.json()).code, 'POLICY_DENIED')
    assert.equal(verifyCalls, 1)

    // 2. Retry with the SAME payment signature passes laterGate and fails pre-try with 400 FIREWALL_REJECTED
    //    (NOT 402 PAYMENT_REQUIRED "currently in flight"!), and ALSO immediately releases inFlightPaymentSigs!
    rejectLater = false
    const execCtx2 = makeMockExecCtx()
    const res2 = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'payment-signature': sig },
        body: JSON.stringify({ instructionDataB64: 'AA==', accounts: [] }),
      }),
      env,
      execCtx2,
      { guardOverride: rpc, extraHooks: [x402Hook, laterGate] },
    )
    await execCtx2.flush()
    assert.equal(res2.status, 400)
    assert.equal((await res2.json()).code, 'FIREWALL_REJECTED')
    assert.equal(verifyCalls, 2)

    // 3. Pre-try 503 LOW_BALANCE rejection also immediately releases inFlightPaymentSigs!
    payerLamports = 1_000
    clearGatewayRuntimeCaches()
    const execCtxLowBal = makeMockExecCtx()
    const resLowBal = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'payment-signature': sig },
        body: JSON.stringify(makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 76 })),
      }),
      env,
      execCtxLowBal,
      { guardOverride: rpc, extraHooks: [x402Hook] },
    )
    await execCtxLowBal.flush()
    assert.equal(resLowBal.status, 503)
    assert.equal((await resLowBal.json()).code, 'LOW_BALANCE')
    assert.equal(verifyCalls, 3)

    // 4. Retry with an unexpected exception inside guard.begin() -> outer finally emits rejected outcome
    //    and releases inFlightPaymentSigs so subsequent retry STILL succeeds in onRequest!
    payerLamports = 5_000_000_000
    clearGatewayRuntimeCaches()
    const throwingGuard = {
      ...rpc,
      async begin() {
        throw new Error('simulated DO storage failure')
      },
    }
    const execCtx3 = makeMockExecCtx()
    const res3 = await handleGatewayRequest(
      new Request('https://gw.test/v1/relay/submit', {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'payment-signature': sig },
        body: JSON.stringify(makeValidTransactPayload({ payerB58: signer.pubkeyB58, nf0Byte: 77 })),
      }),
      env,
      execCtx3,
      { guardOverride: throwingGuard, extraHooks: [x402Hook] },
    )
    await execCtx3.flush()
    assert.equal(res3.status, 500)
    assert.equal((await res3.json()).code, 'INTERNAL_ERROR')
    assert.equal(verifyCalls, 4)

    // 5. Final retry with the exact same payment signature passes x402 onRequest again cleanly!
    const retryDecision = await x402Hook.onRequest(
      makeCtx({
        requestId: 'req-retry-ok',
        route: 'submit',
        request: new Request('https://gw.test/v1/relay/submit', {
          method: 'POST',
          headers: { 'payment-signature': sig },
        }),
      }),
    )
    assert.equal(retryDecision.allow, true)
    assert.equal(verifyCalls, 5)
  } finally {
    globalThis.fetch = origFetch
  }
})

test('Config SSRF validation for RPC_URL/SEND_RPC_URL, SEND_RPC_HEADERS_JSON requires SEND_RPC_URL, strict numeric parsers, and RFC 7230 CORS headers', () => {
  // 1. RPC_URL & SEND_RPC_URL SSRF checks
  const prodLoopbackRpc = loadGatewayConfig({
    ENVIRONMENT: 'production',
    RPC_URL: 'http://127.0.0.1:8899',
  })
  assert.ok(prodLoopbackRpc.configErrors.some((e) => e.includes('RPC_URL')))

  const prodPrivateSend = loadGatewayConfig({
    ENVIRONMENT: 'production',
    RPC_URL: 'https://rpc.example.com',
    SEND_RPC_URL: 'https://169.254.169.254/latest/meta-data',
  })
  assert.ok(prodPrivateSend.configErrors.some((e) => e.includes('SEND_RPC_URL')))

  const localLoopbackOk = loadGatewayConfig({
    ENVIRONMENT: 'local',
    RPC_URL: 'http://127.0.0.1:8899',
    SEND_RPC_URL: 'http://[::1]:8899',
  })
  assert.equal(localLoopbackOk.configErrors.length, 0)

  const localNonLoopbackPrivate = loadGatewayConfig({
    ENVIRONMENT: 'local',
    RPC_URL: 'http://10.0.0.5:8899',
  })
  assert.ok(localNonLoopbackPrivate.configErrors.some((e) => e.includes('RPC_URL')))

  // 2. SEND_RPC_HEADERS_JSON without explicit SEND_RPC_URL fails closed
  const headersNoSendUrl = loadGatewayConfig({
    RPC_URL: 'https://rpc.example.com',
    SEND_RPC_HEADERS_JSON: '{"x-api-key":"secret"}',
  })
  assert.ok(
    headersNoSendUrl.configErrors.some((e) => e.includes('SEND_RPC_HEADERS_JSON') && e.includes('SEND_RPC_URL')),
  )
  const headersWithSendUrl = loadGatewayConfig({
    RPC_URL: 'https://rpc.example.com',
    SEND_RPC_URL: 'https://sender.example.com',
    SEND_RPC_HEADERS_JSON: '{"x-api-key":"secret"}',
  })
  assert.equal(headersWithSendUrl.configErrors.length, 0)

  // 3. Strict integer / SOL / boolean parsers reject NaN, negative, float, and trailing garbage
  const badNums = loadGatewayConfig({
    RPC_URL: 'https://rpc.example.com',
    MAX_DAILY_SPONSORED_SOL: '0.5abc',
    MAX_DAILY_EXEMPT_SOL: '-1',
    MAX_DAILY_REVERT_BURN_SOL: '1e2',
    SPONSORED_PER_IP_PER_HOUR: '10px',
    SPONSORED_PER_IP_PER_DAY: '3.5',
    SPONSORED_COOLDOWN_SEC: '-5',
    JWT_RATE_LIMIT_PER_MIN: '0',
    SCREENING_MAX_AGE_SEC: 'abc',
    REFILL_MIN_SOL: '0.0000000001',
    ENABLE_REFILL_CRON: 'maybe',
    ENABLE_OPEN_PAGE_LOOKAHEAD_CRON: 'yep',
  })
  for (const key of [
    'MAX_DAILY_SPONSORED_SOL',
    'MAX_DAILY_EXEMPT_SOL',
    'MAX_DAILY_REVERT_BURN_SOL',
    'SPONSORED_PER_IP_PER_HOUR',
    'SPONSORED_PER_IP_PER_DAY',
    'SPONSORED_COOLDOWN_SEC',
    'JWT_RATE_LIMIT_PER_MIN',
    'SCREENING_MAX_AGE_SEC',
    'REFILL_MIN_SOL',
    'ENABLE_REFILL_CRON',
    'ENABLE_OPEN_PAGE_LOOKAHEAD_CRON',
  ]) {
    assert.ok(
      badNums.configErrors.some((e) => e.includes(key)),
      `Expected configErrors entry for invalid ${key}, got ${JSON.stringify(badNums.configErrors)}`,
    )
  }

  // 4. CORS_EXTRA_ALLOW_HEADERS enforces RFC 7230 token syntax
  const badCors = loadGatewayConfig({
    RPC_URL: 'https://rpc.example.com',
    CORS_EXTRA_ALLOW_HEADERS: 'x-good-header, bad header, x-evil\r\ninject',
  })
  assert.ok(badCors.configErrors.some((e) => e.includes('CORS_EXTRA_ALLOW_HEADERS')))
  const goodCors = loadGatewayConfig({
    RPC_URL: 'https://rpc.example.com',
    CORS_EXTRA_ALLOW_HEADERS: 'Payment-Signature, X-Custom-Token',
  })
  assert.equal(goodCors.configErrors.length, 0)
  assert.deepEqual(goodCors.corsExtraAllowHeaders, ['payment-signature', 'x-custom-token'])
})

test('HoldingsThresholdGate IPv6 /64 throttle, factory guards, upfront RPC validation, non-downgrade feeExempt, extended holdingsGateInfo & corsAllowHeaders', async () => {
  const { encodeBalanceProofHeader } = await import('@audren-xyz/sdk')
  const WSOL_MINT = 'So11111111111111111111111111111111111111112'
  const CHALLENGE_HEX = '77'.repeat(32)

  // 1. Factory rejects maxRootAgeSlots with non-context custom fetchers and invalid challengeBucketSec
  assert.throws(
    () =>
      createHoldingsThresholdGateHook({
        mint: WSOL_MINT,
        minThreshold: 1n,
        verifierDomain: 'audren.xyz',
        maxRootAgeSlots: 100n,
        fetchMultipleAccounts: async () => [],
      }),
    RangeError,
  )
  assert.throws(
    () =>
      createHoldingsThresholdGateHook({
        mint: WSOL_MINT,
        minThreshold: 1n,
        verifierDomain: 'audren.xyz',
        maxRootAgeSlots: 100n,
        fetchMultipleAccountsWithOwner: async () => [],
      }),
    RangeError,
  )
  for (const badBucket of [0, -60, 12.5, Number.NaN, Number.POSITIVE_INFINITY]) {
    assert.throws(
      () =>
        createHoldingsThresholdGateHook({
          mint: WSOL_MINT,
          minThreshold: 1n,
          verifierDomain: 'audren.xyz',
          challengeBucketSec: badBucket,
        }),
      RangeError,
    )
  }

  // 2. holdingsGateInfo exposes maxSubProofs, maxProofAgeSec, maxRootAgeSlots, commitment; corsAllowHeaders registered
  const infoHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 500n,
    verifierDomain: 'audren.xyz',
    maxSubProofs: 3,
    maxProofAgeSec: 600,
    maxRootAgeSlots: 250n,
    commitment: 'confirmed',
    fetchMultipleAccountsWithContext: async () => ({ contextSlot: 100n, accounts: [] }),
  })
  assert.deepEqual(infoHook.corsAllowHeaders, ['x-audren-holdings-proof'])
  assert.equal(infoHook.holdingsGateInfo?.maxSubProofs, 3)
  assert.equal(infoHook.holdingsGateInfo?.maxProofAgeSec, 600)
  assert.equal(infoHook.holdingsGateInfo?.maxRootAgeSlots, '250')
  assert.equal(infoHook.holdingsGateInfo?.commitment, 'confirmed')

  const x402 = createX402MicropaymentHook({
    facilitatorVerifyUrl: 'https://facilitator.example/verify',
    facilitatorSettleUrl: 'https://facilitator.example/settle',
    network: 'solana:mainnet',
    assetMint: WSOL_MINT,
    amountBaseUnits: '1000',
    payToAddress: '11111111111111111111111111111111',
  })
  assert.deepEqual(x402.corsAllowHeaders, ['payment-signature'])
  // Missing facilitatorSettleUrl must fail closed with 503 POLICY_ERROR (zero free-relay bypass)
  const x402NoSettle = createX402MicropaymentHook({
    facilitatorVerifyUrl: 'https://facilitator.example/verify',
    facilitatorSettleUrl: '',
    network: 'solana:mainnet',
    assetMint: WSOL_MINT,
    amountBaseUnits: '1000',
    payToAddress: '11111111111111111111111111111111',
  })
  const noSettleRes = await x402NoSettle.onRequest(
    makeCtx({
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'payment-signature': 'sig-no-settle-test' },
      }),
    }),
  )
  assert.equal(noSettleRes.allow, false)
  assert.equal(noSettleRes.status, 503)
  assert.equal(noSettleRes.code, 'POLICY_ERROR')

  // Construct a synthetic header that passes challenge & structure checks (corrupted proof bytes)
  const bogusHeader = encodeBalanceProofHeader({
    schema: 'audren-balance-proof/v2',
    programId: 'AUDRBK6kVkQoEGm3EB7swd34SUPqrHZeNEkB5vZWVSv3',
    poolId: 0,
    vkId: 0,
    mint: WSOL_MINT,
    verifierDomain: 'audren.xyz',
    challengeHex: CHALLENGE_HEX,
    expiresAtUnix: 1_900_000_000,
    minThreshold: '1',
    proofs: [
      {
        subThreshold: '1',
        aGlobalHex: 'c0' + '00'.repeat(47),
        sha256RootHex: '11'.repeat(32),
        rootRingKind: 0,
        rootRingIdx: 0,
        nullifiersHex: ['22'.repeat(32), '00'.repeat(32)],
        outCommitmentsHex: ['00'.repeat(32), '00'.repeat(32), '00'.repeat(32)],
        bInnerHex: '00'.repeat(32),
        proofHex: 'aa'.repeat(192),
      },
    ],
  })

  // 3. Upfront RPC URL check returns 503 BEFORE invoking Groth16 pairings (even on invalid proof bytes!)
  const badRpcHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 1n,
    verifierDomain: 'audren.xyz',
    expectedChallenge: () => CHALLENGE_HEX,
    nowUnix: () => 1_750_000_000,
    rpcUrl: 'http://169.254.169.254/latest',
  })
  const badRpcRes = await badRpcHook.onRequest(
    makeCtx({
      env: { ENVIRONMENT: 'production' },
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': bogusHeader },
      }),
    }),
  )
  assert.equal(badRpcRes.allow, false)
  assert.equal(badRpcRes.status, 503)
  assert.equal(badRpcRes.code, 'HOLDINGS_VERIFICATION_UNAVAILABLE')

  // 4. IPv6 /64 rotation shares the SAME pre-pairing throttle bucket!
  const throttleHook = createHoldingsThresholdGateHook({
    mint: WSOL_MINT,
    minThreshold: 1n,
    verifierDomain: 'audren.xyz',
    expectedChallenge: () => CHALLENGE_HEX,
    nowUnix: () => 1_750_000_000,
    maxVerifyAttemptsPerIpPerMin: 2,
    fetchMultipleAccounts: async () => [],
  })
  for (let i = 1; i <= 2; i++) {
    const r = await throttleHook.onRequest(
      makeCtx({
        clientIp: `2001:db8:feed:face::${i.toString(16)}`,
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { 'x-audren-holdings-proof': bogusHeader },
        }),
      }),
    )
    assert.equal(r.status, 403)
  }
  const thirdRotatedIpv6 = await throttleHook.onRequest(
    makeCtx({
      clientIp: '2001:db8:feed:face::dead:beef',
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'x-audren-holdings-proof': bogusHeader },
      }),
    }),
  )
  assert.equal(thirdRotatedIpv6.allow, false)
  assert.equal(thirdRotatedIpv6.status, 429)
  assert.equal(thirdRotatedIpv6.code, 'RATE_LIMITED')
})

test('WAL prepared state returns 409 (not 202) until broadcast, x402 settles after veto hooks, and 422 grants one-shot credit', async () => {
  const { createSqliteGuard } = await import('./helpers.mjs')
  const { core } = createSqliteGuard()
  const now = 1_750_000_000_000
  const nf = 'ab'.repeat(32)
  const hash = 'cd'.repeat(32)
  const b1 = core.begin(
    {
      clientIp: '198.51.100.10',
      nullifiers: [nf],
      payloadHash: hash,
      isSelfPaying: false,
      dailyBudgetLamports: 1_000_000_000n,
      dailyExemptBudgetLamports: 1_000_000_000n,
      dailyRevertBurnCapLamports: 500_000_000n,
      perIpHourlyCap: 10,
      perIpDailyCap: 20,
      cooldownSec: 0,
      selfPayPer10mCap: 50,
    },
    now,
  )
  assert.equal(b1.allowed, true)
  core.recordPendingBroadcast(
    {
      signature: '2'.repeat(88),
      payerPubkey: makePubkey(9).b58,
      ipHash: b1.ipHash,
      opKind: 'transfer',
      selfPaying: false,
      sponsoredLamports: 5_000,
      burnedFeeLamports: 5_000,
      lastValidBlockHeight: 500,
      reservationId: b1.reservationId,
      nullifiers: [nf],
      lockOwner: b1.lockOwner,
      payloadHash: hash,
      initialStatus: 'prepared',
    },
    now + 10,
  )
  // Concurrent identical submit while WAL is still 'prepared' MUST return 409 (never 202 sent_unconfirmed!)
  const concurrentPrepared = core.begin(
    {
      clientIp: '198.51.100.10',
      nullifiers: [nf],
      payloadHash: hash,
      isSelfPaying: false,
      dailyBudgetLamports: 1_000_000_000n,
      dailyExemptBudgetLamports: 1_000_000_000n,
      dailyRevertBurnCapLamports: 500_000_000n,
      perIpHourlyCap: 10,
      perIpDailyCap: 20,
      cooldownSec: 0,
      selfPayPer10mCap: 50,
    },
    now + 20,
  )
  assert.equal(concurrentPrepared.allowed, false)
  assert.equal(concurrentPrepared.status, 409)
  assert.equal(concurrentPrepared.code, 'NULLIFIER_IN_FLIGHT')

  // Once markPendingBroadcastSent promotes 'prepared' -> 'broadcast', exact retry gets 202 IDEMPOTENT_REPLAY
  core.markPendingBroadcastSent(
    { signature: '2'.repeat(88), nullifiers: [nf], lockOwner: b1.lockOwner },
    now + 30,
  )
  const replayBroadcast = core.begin(
    {
      clientIp: '198.51.100.10',
      nullifiers: [nf],
      payloadHash: hash,
      isSelfPaying: false,
      dailyBudgetLamports: 1_000_000_000n,
      dailyExemptBudgetLamports: 1_000_000_000n,
      dailyRevertBurnCapLamports: 500_000_000n,
      perIpHourlyCap: 10,
      perIpDailyCap: 20,
      cooldownSec: 0,
      selfPayPer10mCap: 50,
    },
    now + 40,
  )
  assert.equal(replayBroadcast.allowed, false)
  assert.equal(replayBroadcast.status, 202)
  assert.equal(replayBroadcast.code, 'IDEMPOTENT_REPLAY')

  // x402 two-phase veto vs settle + onBroadcastAborted one-shot retry credit
  const origFetch = globalThis.fetch
  let settleCalls = 0
  try {
    globalThis.fetch = async (url) => {
      if (String(url).includes('/verify')) {
        return new Response(JSON.stringify({ isValid: true, payer: 'payer-r8' }), { status: 200 })
      }
      if (String(url).includes('/settle')) {
        settleCalls++
        return new Response(JSON.stringify({ success: true }), { status: 200 })
      }
      return new Response('not found', { status: 404 })
    }
    const x402 = createX402MicropaymentHook({
      facilitatorVerifyUrl: 'https://facilitator.example/verify',
      facilitatorSettleUrl: 'https://facilitator.example/settle',
      network: 'solana:mainnet',
      assetMint: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v',
      amountBaseUnits: '1000',
      payToAddress: '11111111111111111111111111111111',
    })
    const txSummary = {
      op: 'transfer',
      tag: 'transact_private',
      poolId: 0,
      instructionCount: 1,
      isSelfPaying: false,
      simulatedCostLamports: 1_000_000n,
      feeMint: null,
      feePaidUnits: 0n,
      recipientAccount: null,
      targetProgramId: null,
      mintIn: null,
      mintOut: null,
      publicAmountOut: null,
      involvedAddresses: [],
      innocenceProof: null,
    }
    const baseCtx = makeCtx({
      requestId: 'r8-req-1',
      route: 'submit',
      request: new Request('https://gateway.example/v1/relay/submit', {
        method: 'POST',
        headers: { 'payment-signature': 'sig-r8-abort' },
      }),
      metadata: { submitPayloadSha256: 'ee'.repeat(32) },
    })
    const reqDec = await x402.onRequest(baseCtx)
    assert.equal(reqDec.allow, true)
    const mergedCtx = makeCtx({
      ...baseCtx,
      metadata: { ...baseCtx.metadata, ...reqDec.metadata },
    })
    // Phase 1 veto-only: does NOT call /settle!
    const preDec = await x402.onBeforeBroadcast(mergedCtx, txSummary)
    assert.equal(preDec.allow, true)
    assert.equal(settleCalls, 0)
    // Phase 2 post-veto settlement: calls /settle once
    const setDec = await x402.onSettleBeforeBroadcast(mergedCtx, txSummary)
    assert.equal(setDec.allow, true)
    assert.equal(settleCalls, 1)
    // Preflight 422 aborts broadcast -> grants one-shot retry credit for exact payload
    x402.onBroadcastAborted(mergedCtx, txSummary)
    // Different payload with same paymentSig MUST still be denied 402
    const diffPayloadRes = await x402.onRequest(
      makeCtx({
        requestId: 'r8-req-diff',
        route: 'submit',
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { 'payment-signature': 'sig-r8-abort' },
        }),
        metadata: { submitPayloadSha256: 'ff'.repeat(32) },
      }),
    )
    assert.equal(diffPayloadRes.allow, false)
    assert.equal(diffPayloadRes.status, 402)
    // Same payload retries cleanly WITHOUT hitting /settle a second time
    const retryReq = await x402.onRequest(
      makeCtx({
        requestId: 'r8-req-2',
        route: 'submit',
        request: new Request('https://gateway.example/v1/relay/submit', {
          method: 'POST',
          headers: { 'payment-signature': 'sig-r8-abort' },
        }),
        metadata: { submitPayloadSha256: 'ee'.repeat(32) },
      }),
    )
    assert.equal(retryReq.allow, true)
    const retryMerged = makeCtx({
      requestId: 'r8-req-2',
      route: 'submit',
      metadata: { submitPayloadSha256: 'ee'.repeat(32), ...retryReq.metadata },
    })
    assert.equal((await x402.onSettleBeforeBroadcast(retryMerged, txSummary)).allow, true)
    assert.equal(settleCalls, 1, 'One-shot retry credit must not settle payment a second time')
  } finally {
    globalThis.fetch = origFetch
  }
})
