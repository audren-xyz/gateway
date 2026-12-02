import { sha256 } from '@noble/hashes/sha2.js'
import { loadApiKeys, type GatewayConfig } from '../config'
import { timingSafeEqualStr, toHex, utf8 } from '../solana/codec'
import type { GatewayRequestContext, HookDecision } from '../types'

interface JwkKey extends JsonWebKey {
  kid?: string
  alg?: string
  use?: string
}

interface CachedJwks {
  keys: JwkKey[]
  expiresAtMs: number
  lastForceRefreshAtMs: number
}

const JWKS_CACHE = new Map<string, CachedJwks>()
const JWKS_CACHE_TTL_MS = 300_000
const JWKS_FORCE_REFRESH_COOLDOWN_MS = 30_000
const MAX_JWKS_BODY_BYTES = 256 * 1024

async function readBoundedText(res: Response, maxBytes: number): Promise<string | null> {
  const cl = Number(res.headers.get('content-length') ?? '')
  if (Number.isFinite(cl) && cl > maxBytes) {
    await res.body?.cancel?.().catch(() => {})
    return null
  }
  if (!res.body) {
    const text = await res.text()
    return new TextEncoder().encode(text).byteLength <= maxBytes ? text : null
  }
  const reader = res.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (!value) continue
      total += value.byteLength
      if (total > maxBytes) {
        try {
          await reader.cancel()
        } catch {
          // ignore
        }
        return null
      }
      chunks.push(value)
    }
  } finally {
    reader.releaseLock()
  }
  const merged = new Uint8Array(total)
  let offset = 0
  for (const c of chunks) {
    merged.set(c, offset)
    offset += c.byteLength
  }
  return new TextDecoder().decode(merged)
}

const STRICT_BASE64URL_RE = /^[A-Za-z0-9_-]+$/

function base64UrlDecodeToBytes(input: string): Uint8Array {
  if (!input || !STRICT_BASE64URL_RE.test(input) || input.length % 4 === 1) {
    throw new Error('Invalid base64url encoding')
  }
  const padded = input.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (input.length % 4)) % 4)
  const bin = atob(padded)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function base64UrlDecodeJson<T>(input: string): T | null {
  try {
    const text = new TextDecoder().decode(base64UrlDecodeToBytes(input))
    return JSON.parse(text) as T
  } catch {
    return null
  }
}

async function fetchJwksKeys(jwksUrl: string, forceRefresh = false): Promise<JwkKey[] | null> {
  const now = Date.now()
  const cached = JWKS_CACHE.get(jwksUrl)
  if (!forceRefresh && cached && cached.expiresAtMs > now) return cached.keys
  // Rate-limit unauthenticated unknown-`kid` cache-busting refreshes against upstream IdP
  if (forceRefresh && cached && now - cached.lastForceRefreshAtMs < JWKS_FORCE_REFRESH_COOLDOWN_MS) {
    return cached.keys
  }
  // Stamp synchronously BEFORE await fetch() so concurrent bursts or error responses cannot bypass cooldown
  if (forceRefresh && cached) {
    cached.lastForceRefreshAtMs = now
  }
  try {
    const res = await fetch(jwksUrl, {
      headers: { accept: 'application/json' },
      redirect: 'manual',
      signal: AbortSignal.timeout(5_000),
    })
    if (!res.ok) {
      await res.body?.cancel?.().catch(() => {})
      return null
    }
    const rawText = await readBoundedText(res, MAX_JWKS_BODY_BYTES)
    if (rawText === null) return null
    const body = JSON.parse(rawText) as { keys?: unknown }
    if (!Array.isArray(body?.keys)) return null
    const keys = body.keys.filter((k): k is JwkKey => Boolean(k && typeof k === 'object'))
    JWKS_CACHE.set(jwksUrl, {
      keys,
      expiresAtMs: now + JWKS_CACHE_TTL_MS,
      // Stamp lastForceRefreshAtMs on any fresh fetch so an unknown-kid request on cold start
      // or TTL expiry never triggers a redundant second upstream fetch milliseconds later.
      lastForceRefreshAtMs: now,
    })
    return keys
  } catch {
    return null
  }
}

function isJwkCompatibleWithAlg(alg: string, jwk: JwkKey): boolean {
  if (jwk.use !== undefined && jwk.use !== 'sig') return false
  if (Array.isArray(jwk.key_ops) && !jwk.key_ops.includes('verify')) return false
  if (alg === 'RS256') {
    if (jwk.alg !== undefined && jwk.alg !== 'RS256') return false
    return jwk.kty === 'RSA'
  }
  if (alg === 'ES256') {
    if (jwk.alg !== undefined && jwk.alg !== 'ES256') return false
    return jwk.kty === 'EC' && jwk.crv === 'P-256'
  }
  if (alg === 'EdDSA') {
    // RFC 8037 uses `EdDSA`; W3C WebCrypto & RFC 9864 export `Ed25519` for OKP/Ed25519 JWKs
    if (jwk.alg !== undefined && jwk.alg !== 'EdDSA' && jwk.alg !== 'Ed25519') return false
    return jwk.kty === 'OKP' && jwk.crv === 'Ed25519'
  }
  return false
}

async function verifyJwtSignature(
  alg: string,
  jwk: JwkKey,
  signingInput: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  if (!isJwkCompatibleWithAlg(alg, jwk)) return false
  try {
    const keyInput = jwk as JsonWebKey
    const sigBuf = new Uint8Array(signature)
    const msgBuf = new Uint8Array(signingInput)
    if (alg === 'RS256') {
      const key = await crypto.subtle.importKey(
        'jwk',
        keyInput,
        { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
        false,
        ['verify'],
      )
      return await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, sigBuf, msgBuf)
    }
    if (alg === 'ES256') {
      const key = await crypto.subtle.importKey(
        'jwk',
        keyInput,
        { name: 'ECDSA', namedCurve: 'P-256' },
        false,
        ['verify'],
      )
      return await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sigBuf, msgBuf)
    }
    if (alg === 'EdDSA') {
      const key = await crypto.subtle.importKey('jwk', keyInput, { name: 'Ed25519' }, false, ['verify'])
      return await crypto.subtle.verify('Ed25519', key, sigBuf, msgBuf)
    }
    return false
  } catch {
    return false
  }
}

function claimsMatch(
  payload: Record<string, unknown>,
  required: Readonly<Record<string, unknown>>,
): boolean {
  for (const [k, expected] of Object.entries(required)) {
    if (!Object.hasOwn(payload, k) || payload[k] !== expected) return false
  }
  return true
}

const MAX_JWKS_CANDIDATES = 16

async function verifyBearerJwt(
  token: string,
  cfg: GatewayConfig,
): Promise<{ ok: true; callerId: string; metadata: Record<string, string> } | { ok: false }> {
  if (!cfg.jwtJwksUrl) return { ok: false }
  const parts = token.split('.')
  if (parts.length !== 3) return { ok: false }
  const [headB64, payloadB64, sigB64] = parts as [string, string, string]
  const header = base64UrlDecodeJson<{ alg?: unknown; kid?: unknown; crit?: unknown }>(headB64)
  const payload = base64UrlDecodeJson<Record<string, unknown>>(payloadB64)
  if (
    !header ||
    typeof header !== 'object' ||
    Array.isArray(header) ||
    typeof header.alg !== 'string' ||
    !payload ||
    typeof payload !== 'object' ||
    Array.isArray(payload)
  ) {
    return { ok: false }
  }
  // RFC 7515 §4.1.11: reject any JWS with unsupported `crit` critical header extensions
  if (header.crit !== undefined) {
    return { ok: false }
  }
  if (header.kid !== undefined && (typeof header.kid !== 'string' || header.kid.length === 0)) {
    return { ok: false }
  }
  const kid = typeof header.kid === 'string' ? header.kid : undefined
  if (
    (header.alg !== 'RS256' && header.alg !== 'ES256' && header.alg !== 'EdDSA') ||
    !cfg.jwtAllowedAlgs.has(header.alg)
  ) {
    return { ok: false }
  }

  const nowSec = Math.floor(Date.now() / 1000)
  if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp) || payload.exp <= nowSec - 30) {
    return { ok: false }
  }
  if (
    payload.nbf !== undefined &&
    (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf) || payload.nbf > nowSec + 60)
  ) {
    return { ok: false }
  }
  if (cfg.jwtIssuer && payload.iss !== cfg.jwtIssuer) return { ok: false }
  if (cfg.jwtAudience) {
    const aud = payload.aud
    const matched = Array.isArray(aud) ? aud.includes(cfg.jwtAudience) : aud === cfg.jwtAudience
    if (!matched) return { ok: false }
  }
  if (!claimsMatch(payload, cfg.jwtRequiredClaims)) return { ok: false }

  let sigBytes: Uint8Array
  try {
    sigBytes = base64UrlDecodeToBytes(sigB64)
  } catch {
    return { ok: false }
  }

  let keys = await fetchJwksKeys(cfg.jwtJwksUrl, false)
  if (!keys || keys.length === 0) return { ok: false }
  let candidates = kid ? keys.filter((k) => k.kid === kid) : keys
  // One-shot refresh on unknown `kid` to support zero-downtime IdP key rotation
  if (kid && candidates.length === 0) {
    keys = await fetchJwksKeys(cfg.jwtJwksUrl, true)
    if (!keys || keys.length === 0) return { ok: false }
    candidates = keys.filter((k) => k.kid === kid)
  }
  const signingInput = utf8(`${headB64}.${payloadB64}`)

  for (const jwk of candidates.slice(0, MAX_JWKS_CANDIDATES)) {
    if (await verifyJwtSignature(header.alg, jwk, signingInput, sigBytes)) {
      // Require a non-empty `sub` claim so distinct JWT callers never collide in one shared rate-limit bucket
      const sub = typeof payload.sub === 'string' ? payload.sub.trim() : ''
      if (!sub) return { ok: false }
      const metadata: Record<string, string> = { authType: 'jwt' }
      if (typeof payload.tier === 'string') metadata.tier = payload.tier
      return { ok: true, callerId: sub, metadata }
    }
  }
  return { ok: false }
}

/**
 * Opt-in Authentication middleware (`onRequest`):
 *   - `AUTH_MODE="none"` (default): pass-through unless `AUTH_REQUIRED="true"`.
 *   - `AUTH_MODE="apikey"`: constant-time SHA-256 match of `x-api-key` against `API_KEYS_JSON`.
 *   - `AUTH_MODE="jwt"`: WebCrypto EdDSA/ES256/RS256 JWT verification against `JWT_JWKS_URL`
 *     (restrictable via `JWT_ALLOWED_ALGS`, e.g. `"EdDSA,ES256"` to disable RSA) with `exp`, `nbf`,
 *     `iss`, `aud`, and exact-match `JWT_REQUIRED_CLAIMS_JSON`.
 *   - `AUTH_MODE="either"`: accepts either valid API key or valid Bearer JWT.
 */
export function createAuthHook(cfg: GatewayConfig) {
  return async function onAuthRequest(ctx: GatewayRequestContext): Promise<HookDecision> {
    const requireAuthForRoute =
      ctx.route === 'info' ? cfg.requireAuthOnInfo : cfg.authRequired
    if (cfg.authMode === 'none' && !requireAuthForRoute) {
      return { allow: true }
    }

    const rawApiKey = ctx.request.headers.get('x-api-key')?.trim() ?? ''
    const rawAuthz = ctx.request.headers.get('authorization')?.trim() ?? ''
    const bearerMatch = rawAuthz.match(/^Bearer\s+(.+)$/i)
    const rawBearer = bearerMatch?.[1]?.trim() ?? ''

    // 1. API Key check (iterate all entries without early-break to avoid list-position timing leaks)
    if (rawApiKey && (cfg.authMode === 'apikey' || cfg.authMode === 'either')) {
      const apiKeys = loadApiKeys(ctx.env)
      const digestHex = toHex(sha256(utf8(rawApiKey)))
      let matchedEntry: (typeof apiKeys)[number] | null = null
      for (const entry of apiKeys) {
        if (timingSafeEqualStr(digestHex, entry.keySha256Hex) && matchedEntry === null) {
          matchedEntry = entry
        }
      }
      if (matchedEntry) {
        return {
          allow: true,
          callerId: matchedEntry.callerId,
          feeExempt: matchedEntry.feeExempt,
          rateLimitPerMin: matchedEntry.rateLimitPerMin,
          feeOverride: matchedEntry.feeOverride,
          metadata: { authType: 'apikey' },
        }
      }
      return {
        allow: false,
        status: 401,
        code: 'AUTH_REQUIRED',
        error: 'Invalid API key.',
        headers: { 'www-authenticate': 'ApiKey realm="audren-gateway"' },
      }
    }

    // 2. Bearer JWT check
    if (rawBearer && (cfg.authMode === 'jwt' || cfg.authMode === 'either')) {
      const verified = await verifyBearerJwt(rawBearer, cfg)
      if (verified.ok) {
        return {
          allow: true,
          callerId: verified.callerId,
          feeExempt: cfg.feeModel === 'offchain',
          rateLimitPerMin: cfg.jwtRateLimitPerMin,
          metadata: verified.metadata,
        }
      }
      return {
        allow: false,
        status: 401,
        code: 'AUTH_REQUIRED',
        error: 'Invalid or expired Bearer token.',
        headers: { 'www-authenticate': 'Bearer realm="audren-gateway"' },
      }
    }

    if (requireAuthForRoute) {
      const challenge =
        cfg.authMode === 'jwt'
          ? 'Bearer realm="audren-gateway"'
          : cfg.authMode === 'apikey'
            ? 'ApiKey realm="audren-gateway"'
            : 'ApiKey realm="audren-gateway", Bearer realm="audren-gateway"'
      return {
        allow: false,
        status: 401,
        code: 'AUTH_REQUIRED',
        error: 'Authentication is required for this gateway endpoint.',
        headers: { 'www-authenticate': challenge },
      }
    }

    return { allow: true }
  }
}
