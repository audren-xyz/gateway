import { ed25519 } from '@noble/curves/ed25519.js'
import { isSafePublicHttpsUrl, type GatewayConfig } from '../config'
import { fromHex, isValidPubkey, utf8 } from '../solana/codec'
import type { GatewayEnv, GatewayRequestContext, HookDecision, PreBroadcastTxSummary } from '../types'

export const SCREENING_SCHEMA = 'audren-gateway-screen-v1' as const
export const SCREENING_SIGNING_DOMAIN = `${SCREENING_SCHEMA}\n`
const SCREENING_CACHE_TTL_MS = 300_000
const SCREENING_MAX_FUTURE_SKEW_SEC = 300
const SCREENING_MAX_SNAPSHOT_BYTES = 4 * 1024 * 1024

interface SignedScreeningSnapshot {
  schema: string
  version: number
  updatedAt: number
  verifiedAt: number
  sources: string[]
  addresses: string[]
  signatureHex: string
}

let snapshotCache: {
  cacheKey: string
  blockedSet: ReadonlySet<string>
  verifiedAt: number
  expiresAtMs: number
} | null = null

export function clearScreeningCache(): void {
  snapshotCache = null
}

export function canonicalScreeningSigningBytes(
  payload: Omit<SignedScreeningSnapshot, 'signatureHex'>,
): Uint8Array {
  const canonical = JSON.stringify({
    addresses: payload.addresses,
    schema: payload.schema,
    sources: payload.sources,
    updatedAt: payload.updatedAt,
    verifiedAt: payload.verifiedAt,
    version: payload.version,
  })
  return utf8(`${SCREENING_SIGNING_DOMAIN}${canonical}`)
}

export function verifySignedScreeningSnapshot(
  rawJson: string,
  signingPubkeyHex: string,
  maxAgeSec: number,
  nowSec = Math.floor(Date.now() / 1000),
): { ok: true; blockedSet: ReadonlySet<string>; verifiedAt: number } | { ok: false; reason: string } {
  if (
    rawJson.length > SCREENING_MAX_SNAPSHOT_BYTES ||
    utf8(rawJson).byteLength > SCREENING_MAX_SNAPSHOT_BYTES
  ) {
    return { ok: false, reason: 'Screening snapshot exceeds byte ceiling' }
  }
  const pubkey = fromHex(signingPubkeyHex)
  if (!pubkey || pubkey.byteLength !== 32) {
    return { ok: false, reason: 'Invalid SCREENING_SIGNING_PUBKEY_HEX' }
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(rawJson)
  } catch {
    return { ok: false, reason: 'Malformed screening JSON' }
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, reason: 'Screening payload must be an object' }
  }
  const snap = parsed as Partial<SignedScreeningSnapshot>
  if (snap.schema !== SCREENING_SCHEMA || snap.version !== 1) {
    return { ok: false, reason: 'Unsupported screening schema or version' }
  }
  if (
    typeof snap.updatedAt !== 'number' ||
    !Number.isSafeInteger(snap.updatedAt) ||
    typeof snap.verifiedAt !== 'number' ||
    !Number.isSafeInteger(snap.verifiedAt)
  ) {
    return { ok: false, reason: 'Invalid screening timestamps' }
  }
  if (snap.verifiedAt > nowSec + SCREENING_MAX_FUTURE_SKEW_SEC || nowSec - snap.verifiedAt > maxAgeSec) {
    return { ok: false, reason: 'Screening snapshot is stale or future-dated' }
  }
  if (
    !Array.isArray(snap.sources) ||
    !snap.sources.every((s) => typeof s === 'string') ||
    !Array.isArray(snap.addresses) ||
    !snap.addresses.every((a) => isValidPubkey(a))
  ) {
    return { ok: false, reason: 'Invalid screening sources or addresses' }
  }
  if (typeof snap.signatureHex !== 'string') {
    return { ok: false, reason: 'Missing screening signatureHex' }
  }
  const sig = fromHex(snap.signatureHex)
  if (!sig || sig.byteLength !== 64) {
    return { ok: false, reason: 'Invalid 64-byte Ed25519 signatureHex' }
  }
  const msg = canonicalScreeningSigningBytes({
    schema: snap.schema,
    version: snap.version,
    updatedAt: snap.updatedAt,
    verifiedAt: snap.verifiedAt,
    sources: snap.sources,
    addresses: snap.addresses,
  })
  let valid = false
  try {
    valid = ed25519.verify(sig, msg, pubkey)
  } catch {
    valid = false
  }
  if (!valid) return { ok: false, reason: 'Ed25519 signature verification failed' }
  return { ok: true, blockedSet: new Set(snap.addresses), verifiedAt: snap.verifiedAt }
}

async function readStreamBoundedUtf8(
  stream: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<string | null> {
  if (!stream) return null
  const reader = stream.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (!value) continue
      total += value.byteLength
      if (total > maxBytes) {
        await reader.cancel().catch(() => {})
        return null
      }
      chunks.push(value)
    }
  } catch {
    return null
  }
  const merged = new Uint8Array(total)
  let off = 0
  for (const c of chunks) {
    merged.set(c, off)
    off += c.byteLength
  }
  return new TextDecoder('utf-8', { fatal: true }).decode(merged)
}

async function loadBlockedAddressSet(
  cfg: GatewayConfig,
  env: GatewayEnv,
): Promise<{ ok: true; blockedSet: ReadonlySet<string> } | { ok: false }> {
  const listUrl = cfg.screeningListUrl
  const pubkeyHex = cfg.screeningSigningPubkeyHex
  if (!listUrl || !pubkeyHex) return { ok: false }

  const nowMs = Date.now()
  const nowSec = Math.floor(nowMs / 1000)
  const cacheKey = `${listUrl}|${pubkeyHex}`
  if (
    snapshotCache &&
    snapshotCache.cacheKey === cacheKey &&
    snapshotCache.expiresAtMs > nowMs &&
    nowSec - snapshotCache.verifiedAt <= cfg.screeningMaxAgeSec
  ) {
    return { ok: true, blockedSet: snapshotCache.blockedSet }
  }

  let rawText: string | null = null
  try {
    if (listUrl.startsWith('r2://')) {
      const key = listUrl.slice('r2://'.length)
      if (!key || !env.SCREENING_BUCKET) return { ok: false }
      const obj = await env.SCREENING_BUCKET.get(key)
      if (!obj) return { ok: false }
      if ('size' in obj && typeof obj.size === 'number' && obj.size > SCREENING_MAX_SNAPSHOT_BYTES) {
        if ('body' in obj && obj.body instanceof ReadableStream) {
          await obj.body.cancel().catch(() => {})
        }
        return { ok: false }
      }
      rawText =
        'body' in obj && obj.body instanceof ReadableStream
          ? await readStreamBoundedUtf8(obj.body as ReadableStream<Uint8Array>, SCREENING_MAX_SNAPSHOT_BYTES)
          : await obj.text()
    } else if (isSafePublicHttpsUrl(listUrl)) {
      const res = await fetch(listUrl, {
        headers: { accept: 'application/json' },
        redirect: 'manual',
        signal: AbortSignal.timeout(5_000),
      })
      if (!res.ok) {
        await res.body?.cancel?.().catch(() => {})
        return { ok: false }
      }
      const declared = Number(res.headers.get('content-length') ?? '')
      if (Number.isFinite(declared) && declared > SCREENING_MAX_SNAPSHOT_BYTES) {
        await res.body?.cancel?.().catch(() => {})
        return { ok: false }
      }
      rawText = res.body
        ? await readStreamBoundedUtf8(res.body, SCREENING_MAX_SNAPSHOT_BYTES)
        : await res.text()
    } else {
      return { ok: false }
    }
  } catch {
    return { ok: false }
  }

  if (!rawText) return { ok: false }
  const verified = verifySignedScreeningSnapshot(rawText, pubkeyHex, cfg.screeningMaxAgeSec, nowSec)
  if (!verified.ok) return { ok: false }
  snapshotCache = {
    cacheKey,
    blockedSet: verified.blockedSet,
    verifiedAt: verified.verifiedAt,
    expiresAtMs: nowMs + SCREENING_CACHE_TTL_MS,
  }
  return { ok: true, blockedSet: verified.blockedSet }
}

/**
 * Opt-in Layer 1 Signed-Snapshot Address Screening middleware (`onBeforeBroadcast`).
 *
 * Ships DISABLED by default (`SCREENING_ENABLED="false"`). When enabled:
 *   - Fails closed (`503 SCREENING_UNAVAILABLE`) if snapshot is missing, stale, or invalid.
 *   - Checks every decoded address in `tx.involvedAddresses` (recipients, SPL/Token-2022 owners,
 *     delegates, closeAuthorities, target programs, router accounts).
 *   - Returns opaque `403 POLICY_DENIED` on match (never echoing matched address or feed name).
 */
export function createScreeningHook(cfg: GatewayConfig) {
  return async function onScreenBeforeBroadcast(
    ctx: GatewayRequestContext,
    tx: PreBroadcastTxSummary,
  ): Promise<HookDecision> {
    if (!cfg.screeningEnabled) return { allow: true }
    if (tx.involvedAddresses.length === 0) return { allow: true }

    const loaded = await loadBlockedAddressSet(cfg, ctx.env)
    if (!loaded.ok) {
      return {
        allow: false,
        status: 503,
        code: 'SCREENING_UNAVAILABLE',
        error: 'Screening service unavailable.',
      }
    }
    for (const addr of tx.involvedAddresses) {
      if (loaded.blockedSet.has(addr)) {
        return {
          allow: false,
          status: 403,
          code: 'POLICY_DENIED',
          error: 'Request denied by operator policy.',
        }
      }
    }
    return { allow: true }
  }
}
