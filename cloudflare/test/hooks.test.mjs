import assert from 'node:assert/strict'
import test from 'node:test'
import { ed25519 } from '@noble/curves/ed25519.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { loadGatewayConfig } from '../src/config.ts'
import { buildZeroPiiAuditRecord } from '../src/hooks/audit.ts'
import { createAuthHook } from '../src/hooks/auth.ts'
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

    // Default config still accepts RS256 for backward compatibility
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
