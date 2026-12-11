#!/usr/bin/env node
import { realpathSync } from 'node:fs'
import { readFile, writeFile } from 'node:fs/promises'
import { fileURLToPath } from 'node:url'
import { randomBytes } from 'node:crypto'
import { ed25519 } from '@noble/curves/ed25519.js'

export const SCREENING_SCHEMA = 'audren-gateway-screen-v1' as const
export const SCREENING_SIGNING_DOMAIN = `${SCREENING_SCHEMA}\n`
export const OFAC_SDN_PRIMARY_URL =
  'https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.XML'
export const OFAC_SDN_FALLBACK_URL = 'https://www.treasury.gov/ofac/downloads/sdn.xml'
export const PUBLISHER_USER_AGENT = 'audren-gateway-screening-publisher/2.0.21'
export const MAX_REMOTE_FEED_BYTES = 50 * 1024 * 1024

function isPrivateOrReservedIpv4Octets(a: number, b: number, c: number, d: number): boolean {
  if (a === 0 || a === 10 || a === 127) return true
  if (a === 100 && b >= 64 && b <= 127) return true
  if (a === 169 && b === 254) return true
  if (a === 172 && b >= 16 && b <= 31) return true
  if (a === 192 && b === 168) return true
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return true
  if (a === 198 && (b === 18 || b === 19)) return true
  if (a === 198 && b === 51 && c === 100) return true
  if (a === 203 && b === 0 && c === 113) return true
  if (a >= 224) return true
  if (a === 255 && b === 255 && c === 255 && d === 255) return true
  return false
}

function parseIpv6Hextets(raw: string): number[] | null {
  const host = raw.split('%', 1)[0]!.toLowerCase()
  const parts = host.split('::')
  if (parts.length > 2) return null
  const parseSide = (side: string): number[] | null => {
    if (!side) return []
    const tokens = side.split(':')
    const out: number[] = []
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i]!
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null
        const v4 = tok.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
        if (!v4) return null
        const oct = [Number(v4[1]), Number(v4[2]), Number(v4[3]), Number(v4[4])]
        if (oct.some((n) => n < 0 || n > 255)) return null
        out.push((oct[0]! << 8) | oct[1]!, (oct[2]! << 8) | oct[3]!)
      } else {
        if (!/^[0-9a-f]{1,4}$/.test(tok)) return null
        out.push(Number.parseInt(tok, 16))
      }
    }
    return out
  }
  const left = parseSide(parts[0]!)
  const right = parts.length === 2 ? parseSide(parts[1]!) : []
  if (!left || !right) return null
  if (parts.length === 1) return left.length === 8 ? left : null
  const missing = 8 - (left.length + right.length)
  if (missing < 1) return null
  return [...left, ...new Array<number>(missing).fill(0), ...right]
}

export function isSafePublicHttpsUrl(raw: string): boolean {
  let u: URL
  try {
    u = new URL(raw)
  } catch {
    return false
  }
  if (u.protocol !== 'https:') return false
  if (u.username || u.password) return false
  const host = u.hostname.toLowerCase().replace(/\.$/, '')
  if (!host) return false
  if (
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === 'metadata.google.internal'
  ) {
    return false
  }
  if (host.startsWith('[') && host.endsWith(']')) {
    const inner = host.slice(1, -1)
    const words = parseIpv6Hextets(inner)
    if (!words) return false
    const allZero = words.every((w) => w === 0)
    const isLoopback = words.slice(0, 7).every((w) => w === 0) && words[7] === 1
    if (allZero || isLoopback) return false
    const w0 = words[0]!
    if ((w0 & 0xfe00) === 0xfc00) return false
    if ((w0 & 0xffc0) === 0xfe80) return false
    if ((w0 & 0xff00) === 0xff00) return false
    if ((w0 & 0xffc0) === 0xfec0) return false
    const isMappedV4 = words.slice(0, 5).every((w) => w === 0) && words[5] === 0xffff
    const isCompatV4 = words.slice(0, 6).every((w) => w === 0)
    const isNat64 =
      words[0] === 0x0064 &&
      words[1] === 0xff9b &&
      words.slice(2, 6).every((w) => w === 0)
    if (isMappedV4 || isCompatV4 || isNat64) {
      const a = (words[6]! >> 8) & 0xff
      const b = words[6]! & 0xff
      const c = (words[7]! >> 8) & 0xff
      const d = words[7]! & 0xff
      if (isPrivateOrReservedIpv4Octets(a, b, c, d)) return false
    }
    if (words[0] === 0x2002) {
      const a = (words[1]! >> 8) & 0xff
      const b = words[1]! & 0xff
      const c = (words[2]! >> 8) & 0xff
      const d = words[2]! & 0xff
      if (isPrivateOrReservedIpv4Octets(a, b, c, d)) return false
    }
    if (words[0] === 0x2001 && words[1] === 0x0000) return false
    if (words[0] === 0x2001 && words[1] === 0x0db8) return false
    return true
  }
  const v4 = host.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/)
  if (v4) {
    const a = Number(v4[1])
    const b = Number(v4[2])
    const c = Number(v4[3])
    const d = Number(v4[4])
    if (a > 255 || b > 255 || c > 255 || d > 255) return false
    return !isPrivateOrReservedIpv4Octets(a, b, c, d)
  }
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(host)) return false
  if (!host.includes('.')) return false
  return true
}

export async function readResponseTextWithLimit(
  res: Response,
  maxBytes: number,
  label: string,
): Promise<string> {
  const clHeader = res.headers.get('content-length')
  if (clHeader !== null && /^\d+$/.test(clHeader.trim())) {
    const declared = Number(clHeader.trim())
    if (Number.isFinite(declared) && declared > maxBytes) {
      await res.body?.cancel?.().catch(() => {})
      throw new Error(`${label} response exceeds maximum allowed size (${maxBytes} bytes)`)
    }
  }
  if (!res.body) {
    const buf = new Uint8Array(await res.arrayBuffer())
    if (buf.byteLength > maxBytes) {
      throw new Error(`${label} response exceeds maximum allowed size (${maxBytes} bytes)`)
    }
    return new TextDecoder().decode(buf)
  }
  const reader = res.body.getReader()
  const decoder = new TextDecoder()
  let totalBytes = 0
  let out = ''
  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      if (value) {
        totalBytes += value.byteLength
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {})
          throw new Error(`${label} response exceeds maximum allowed size (${maxBytes} bytes)`)
        }
        out += decoder.decode(value, { stream: true })
      }
    }
    out += decoder.decode()
    return out
  } finally {
    reader.releaseLock()
  }
}

const BASE58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
const BASE58_MAP = new Uint8Array(128).fill(255)
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP[BASE58_ALPHABET.charCodeAt(i)] = i
}

export interface SignedScreeningSnapshot {
  schema: typeof SCREENING_SCHEMA
  version: 1
  updatedAt: number
  verifiedAt: number
  sources: string[]
  addresses: string[]
  signatureHex: string
}

export function decodeBase58Strict(input: string): Uint8Array | null {
  if (!input || input.length < 32 || input.length > 44) return null
  const digits: number[] = []
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i)
    if (code >= 128) return null
    const val = BASE58_MAP[code]!
    if (val === 255) return null
    let carry = val
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j]! * 58
      digits[j] = carry & 0xff
      carry >>= 8
    }
    while (carry > 0) {
      digits.push(carry & 0xff)
      carry >>= 8
    }
  }
  let leadingZeros = 0
  while (leadingZeros < input.length && input[leadingZeros] === '1') {
    leadingZeros += 1
  }
  const out = new Uint8Array(leadingZeros + digits.length)
  for (let i = 0; i < digits.length; i++) {
    out[leadingZeros + i] = digits[digits.length - 1 - i]!
  }
  return out
}

export function isValidSolanaPubkey(addr: string): boolean {
  const bytes = decodeBase58Strict(addr.trim())
  return bytes !== null && bytes.byteLength === 32
}

function safeFromCodePoint(cp: number, fallback: string): string {
  return Number.isInteger(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : fallback
}

function decodeXmlEntities(s: string): string {
  const unwrapped = s.replace(/<!\[CDATA\[([\s\S]*?)\]\]>/g, '$1')
  return unwrapped
    .replace(/&#x([0-9a-fA-F]+);/g, (m, hex: string) =>
      safeFromCodePoint(Number.parseInt(hex, 16), m),
    )
    .replace(/&#(\d+);/g, (m, dec: string) =>
      safeFromCodePoint(Number.parseInt(dec, 10), m),
    )
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&')
}

/**
 * Extract canonical 32-byte Base58 Solana (`Digital Currency Address - SOL`) entries and
 * `<Publish_Date>` from official US Treasury OFAC SDN XML (`sdn.xml`).
 */
export function parseOfacSdnSolanaXml(xml: string): {
  publishDate: string | null
  addresses: string[]
} {
  // Strip XML comments before scanning tags
  const cleanXml = xml.replace(/<!--[\s\S]*?-->/g, '')
  const pubMatch = cleanXml.match(/<Publish_Date\b[^>]*>([\s\S]*?)<\/Publish_Date>/i)
  const publishDate = pubMatch?.[1] ? decodeXmlEntities(pubMatch[1]).trim() : null

  const found = new Set<string>()
  const idBlockRe = /<id\b[^>]*>([\s\S]*?)<\/id>/gi
  let match: RegExpExecArray | null
  while ((match = idBlockRe.exec(cleanXml)) !== null) {
    const block = match[1]!
    const typeMatch = block.match(/<idType\b[^>]*>([\s\S]*?)<\/idType>/i)
    if (!typeMatch?.[1]) continue
    const idType = decodeXmlEntities(typeMatch[1]).trim()
    if (!/^Digital\s+Currency\s+Address\s*-\s*SOL$/i.test(idType)) continue
    const numMatch = block.match(/<idNumber\b[^>]*>([\s\S]*?)<\/idNumber>/i)
    if (!numMatch?.[1]) continue
    const candidate = decodeXmlEntities(numMatch[1]).trim()
    if (isValidSolanaPubkey(candidate)) {
      found.add(candidate)
    }
  }
  return {
    publishDate,
    addresses: Array.from(found).sort(),
  }
}

/**
 * Parse a supplementary feed payload (JSON `{ addresses: string[] }`, JSON `string[]`,
 * or newline-separated Base58 addresses with optional `#` comments).
 */
export function parseExtraFeedText(raw: string): string[] {
  const trimmed = raw.trim()
  if (!trimmed) return []
  const found = new Set<string>()
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    const parsed = JSON.parse(trimmed) as unknown
    let list: unknown[]
    if (Array.isArray(parsed)) {
      list = parsed
    } else if (
      parsed &&
      typeof parsed === 'object' &&
      Array.isArray((parsed as { addresses?: unknown }).addresses)
    ) {
      list = (parsed as { addresses: unknown[] }).addresses
    } else {
      throw new Error(
        'Unexpected JSON extra-feed shape: expected string[] or { addresses: string[] }.',
      )
    }
    for (const item of list) {
      if (typeof item === 'string' && isValidSolanaPubkey(item.trim())) {
        found.add(item.trim())
      }
    }
  } else {
    for (const line of trimmed.split(/\r?\n/)) {
      const clean = line.split('#', 1)[0]?.trim() ?? ''
      if (clean && isValidSolanaPubkey(clean)) {
        found.add(clean)
      }
    }
  }
  return Array.from(found).sort()
}

function parseHexBytes(hex: string, expectedBytes: number): Uint8Array | null {
  const clean = hex.trim().replace(/^0x/i, '')
  if (clean.length !== expectedBytes * 2 || !/^[0-9a-fA-F]+$/.test(clean)) return null
  const out = new Uint8Array(expectedBytes)
  for (let i = 0; i < expectedBytes; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex')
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
  return new TextEncoder().encode(`${SCREENING_SIGNING_DOMAIN}${canonical}`)
}

export function signScreeningSnapshot(params: {
  addresses: readonly string[]
  sources: readonly string[]
  updatedAt: number
  verifiedAt?: number
  signingSeed32: Uint8Array
}): { snapshot: SignedScreeningSnapshot; publicKeyHex: string } {
  if (params.signingSeed32.byteLength !== 32) {
    throw new Error('signingSeed32 must be exactly 32 bytes')
  }
  const uniqueSortedAddresses = Array.from(
    new Set(params.addresses.map((a) => a.trim()).filter((a) => isValidSolanaPubkey(a))),
  ).sort()
  const uniqueSortedSources = Array.from(
    new Set(params.sources.map((s) => s.trim()).filter(Boolean)),
  ).sort()
  const verifiedAt = params.verifiedAt ?? Math.floor(Date.now() / 1000)
  const unsigned: Omit<SignedScreeningSnapshot, 'signatureHex'> = {
    schema: SCREENING_SCHEMA,
    version: 1,
    updatedAt: Math.trunc(params.updatedAt),
    verifiedAt: Math.trunc(verifiedAt),
    sources: uniqueSortedSources,
    addresses: uniqueSortedAddresses,
  }
  const msg = canonicalScreeningSigningBytes(unsigned)
  const sig = ed25519.sign(msg, params.signingSeed32)
  const pub = ed25519.getPublicKey(params.signingSeed32)
  const snapshot: SignedScreeningSnapshot = {
    ...unsigned,
    signatureHex: toHex(sig),
  }
  return { snapshot, publicKeyHex: toHex(pub) }
}

const MAX_SCREENING_SNAPSHOT_BYTES = 4 * 1024 * 1024

export function verifyScreeningSnapshot(
  rawJson: string,
  signingPubkeyHex: string,
  maxAgeSec = 86_400,
  nowSec = Math.floor(Date.now() / 1000),
): { ok: true; snapshot: SignedScreeningSnapshot } | { ok: false; reason: string } {
  if (Buffer.byteLength(rawJson, 'utf8') > MAX_SCREENING_SNAPSHOT_BYTES) {
    return {
      ok: false,
      reason: `Snapshot exceeds ${MAX_SCREENING_SNAPSHOT_BYTES} B (4 MiB) gateway ceiling`,
    }
  }
  const pub = parseHexBytes(signingPubkeyHex, 32)
  if (!pub) return { ok: false, reason: 'Invalid signing public key hex' }
  let parsed: unknown
  try {
    parsed = JSON.parse(rawJson)
  } catch {
    return { ok: false, reason: 'Invalid JSON' }
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, reason: 'Snapshot must be a JSON object' }
  }
  const snap = parsed as Partial<SignedScreeningSnapshot>
  if (snap.schema !== SCREENING_SCHEMA || snap.version !== 1) {
    return { ok: false, reason: 'Unsupported schema or version' }
  }
  if (
    typeof snap.updatedAt !== 'number' ||
    !Number.isSafeInteger(snap.updatedAt) ||
    typeof snap.verifiedAt !== 'number' ||
    !Number.isSafeInteger(snap.verifiedAt)
  ) {
    return { ok: false, reason: 'Invalid updatedAt/verifiedAt timestamps' }
  }
  if (snap.verifiedAt > nowSec + 300 || nowSec - snap.verifiedAt > maxAgeSec) {
    return { ok: false, reason: 'Snapshot verifiedAt is stale or future-dated' }
  }
  if (
    !Array.isArray(snap.sources) ||
    !snap.sources.every((s) => typeof s === 'string') ||
    !Array.isArray(snap.addresses) ||
    !snap.addresses.every((a) => typeof a === 'string' && a === a.trim() && isValidSolanaPubkey(a))
  ) {
    return { ok: false, reason: 'Invalid sources or addresses array' }
  }
  if (typeof snap.signatureHex !== 'string') {
    return { ok: false, reason: 'Missing signatureHex' }
  }
  const sig = parseHexBytes(snap.signatureHex, 64)
  if (!sig) return { ok: false, reason: 'Invalid 64-byte signatureHex' }
  const msg = canonicalScreeningSigningBytes({
    schema: snap.schema,
    version: snap.version,
    updatedAt: snap.updatedAt,
    verifiedAt: snap.verifiedAt,
    sources: snap.sources,
    addresses: snap.addresses,
  })
  if (!ed25519.verify(sig, msg, pub)) {
    return { ok: false, reason: 'Ed25519 signature verification failed' }
  }
  return { ok: true, snapshot: snap as SignedScreeningSnapshot }
}

function parsePublishDateToUnixSec(publishDate: string | null, fallbackSec: number): number {
  if (!publishDate) return fallbackSec
  // US Treasury format is typically MM/DD/YYYY
  const mdy = publishDate.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})$/)
  if (mdy) {
    const ms = Date.UTC(Number(mdy[3]), Number(mdy[1]) - 1, Number(mdy[2]), 0, 0, 0)
    if (Number.isFinite(ms)) return Math.floor(ms / 1000)
  }
  const parsed = Date.parse(publishDate)
  return Number.isFinite(parsed) ? Math.floor(parsed / 1000) : fallbackSec
}

const MAX_OFAC_REDIRECT_HOPS = 3

const ALLOWED_OFAC_REDIRECT_HOSTS = new Set([
  'sanctionslistservice.ofac.treas.gov',
  'www.treasury.gov',
  'wc2h-sls-prod-public-published.s3.us-gov-west-1.amazonaws.com',
])

function isAllowedOfacRedirectOrigin(url: string): boolean {
  let u: URL
  try {
    u = new URL(url)
  } catch {
    return false
  }
  if (u.protocol !== 'https:') return false
  if (u.port !== '' && u.port !== '443') return false
  const host = u.hostname.toLowerCase().replace(/\.$/, '')
  return ALLOWED_OFAC_REDIRECT_HOSTS.has(host)
}

function sanitizeUrlForLog(raw: string): string {
  try {
    const u = new URL(raw)
    return `${u.origin}${u.pathname}`
  } catch {
    return '<invalid-url>'
  }
}

export async function fetchOfacSdnXml(
  urls: string[],
  maxBytes = MAX_REMOTE_FEED_BYTES,
): Promise<string> {
  let lastErr: unknown
  for (const startUrl of urls) {
    if (!isSafePublicHttpsUrl(startUrl)) {
      lastErr = new Error(`Refusing non-public or non-HTTPS OFAC URL: ${sanitizeUrlForLog(startUrl)}`)
      continue
    }
    try {
      let currentUrl = startUrl
      let hops = 0
      while (true) {
        const res = await fetch(currentUrl, {
          headers: { 'user-agent': PUBLISHER_USER_AGENT },
          redirect: 'manual',
          signal: AbortSignal.timeout(60_000),
        })
        if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
          const location = res.headers.get('location')
          await res.body?.cancel?.().catch(() => {})
          if (!location || hops >= MAX_OFAC_REDIRECT_HOPS) {
            lastErr = new Error(
              `OFAC fetch refused HTTP redirect (${res.status}) from ${sanitizeUrlForLog(currentUrl)}`,
            )
            break
          }
          let resolved: string
          try {
            resolved = new URL(location, currentUrl).toString()
          } catch {
            lastErr = new Error(
              `OFAC fetch refused HTTP redirect (${res.status}) from ${sanitizeUrlForLog(currentUrl)}`,
            )
            break
          }
          if (!isSafePublicHttpsUrl(resolved) || !isAllowedOfacRedirectOrigin(resolved)) {
            lastErr = new Error(
              `OFAC fetch refused HTTP redirect (${res.status}) to disallowed origin ${sanitizeUrlForLog(resolved)}`,
            )
            break
          }
          currentUrl = resolved
          hops += 1
          continue
        }
        if (!res.ok) {
          await res.body?.cancel?.().catch(() => {})
          lastErr = new Error(`OFAC fetch HTTP ${res.status} from ${sanitizeUrlForLog(currentUrl)}`)
          break
        }
        const text = await readResponseTextWithLimit(
          res,
          maxBytes,
          `OFAC feed ${sanitizeUrlForLog(currentUrl)}`,
        )
        if ((text.includes('<sdnList') || text.includes('<sdnEntry')) && text.includes('</sdnList>')) {
          const parsedCandidate = parseOfacSdnSolanaXml(text)
          if (parsedCandidate.addresses.length > 0) {
            return text
          }
          lastErr = new Error(
            `OFAC SDN XML from ${sanitizeUrlForLog(currentUrl)} yielded 0 valid Solana addresses`,
          )
          break
        }
        lastErr = new Error(
          `Incomplete or unexpected XML document from ${sanitizeUrlForLog(currentUrl)}`,
        )
        break
      }
    } catch (err) {
      lastErr = err
    }
  }
  throw lastErr ?? new Error('Failed to fetch OFAC SDN XML')
}

export async function loadExtraFeed(
  spec: string,
  maxBytes = MAX_REMOTE_FEED_BYTES,
): Promise<{ name: string; addresses: string[] }> {
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(spec)) {
    if (!isSafePublicHttpsUrl(spec)) {
      throw new Error(
        `Extra feed URL must be a safe public https:// URL (refusing non-HTTPS or private/loopback/metadata host): ${sanitizeUrlForLog(spec)}`,
      )
    }
    const res = await fetch(spec, {
      headers: { 'user-agent': PUBLISHER_USER_AGENT },
      redirect: 'manual',
      signal: AbortSignal.timeout(15_000),
    })
    if (res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
      await res.body?.cancel?.().catch(() => {})
      throw new Error(`Extra feed refused HTTP redirect (${res.status}): ${sanitizeUrlForLog(spec)}`)
    }
    if (!res.ok) {
      await res.body?.cancel?.().catch(() => {})
      throw new Error(`Extra feed HTTP ${res.status}: ${sanitizeUrlForLog(spec)}`)
    }
    const text = await readResponseTextWithLimit(
      res,
      maxBytes,
      `Extra feed ${sanitizeUrlForLog(spec)}`,
    )
    const host = new URL(spec).hostname
    return { name: `extra:${host}`, addresses: parseExtraFeedText(text) }
  }
  const text = await readFile(spec, 'utf8')
  const base = spec.split(/[\\/]/).pop() || 'extra-file'
  return { name: `extra:${base}`, addresses: parseExtraFeedText(text) }
}

function parseSigningSeedFromHex(rawHex: string): Uint8Array {
  const clean = rawHex.trim().replace(/^0x/i, '')
  if (clean.length === 64) {
    const seed = parseHexBytes(clean, 32)
    if (!seed) throw new Error('Invalid 32-byte signing key hex')
    return seed
  }
  if (clean.length === 128) {
    const full = parseHexBytes(clean, 64)
    if (!full) throw new Error('Invalid 64-byte signing keypair hex')
    const seed = full.subarray(0, 32)
    const derivedPub = ed25519.getPublicKey(seed)
    const embeddedPub = full.subarray(32, 64)
    for (let i = 0; i < 32; i++) {
      if (derivedPub[i] !== embeddedPub[i]) {
        throw new Error('64-byte signing keypair public key does not match seed')
      }
    }
    return seed
  }
  throw new Error('SCREENING_SIGNING_KEY_HEX must be 64 hex chars (32B seed) or 128 hex chars (64B keypair)')
}

export async function runCli(argv: string[]): Promise<void> {
  let outPath = ''
  let minAddresses = 1
  let skipOfac = false
  let ofacFile = ''
  let signingKeyHex = process.env.SCREENING_SIGNING_KEY_HEX ?? ''
  let generateKey = false
  const extraFeeds: string[] = []

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]!
    if (arg === '--') continue
    if (arg === '--help' || arg === '-h') {
      console.log(
        'Usage: audren-gateway-screening-publisher [--generate-key] [--out <path>] [--min-addresses <n>] [--extra-feed <url-or-file>] [--ofac-file <path>] [--skip-ofac] [--signing-key-hex <64-or-128-hex>]',
      )
      console.log('\nFetches official US Treasury OFAC SDN XML (plus optional supplementary feeds) and emits an Ed25519-signed audren-gateway-screen-v1 JSON snapshot.')
      return
    }
    const requireValue = (flag: string): string => {
      const val = argv[++i]
      if (val === undefined || val.startsWith('--')) {
        throw new Error(`Missing required value for ${flag}`)
      }
      return val
    }
    if (arg === '--generate-key' || arg === '--keygen') {
      generateKey = true
    } else if (arg === '--out') {
      outPath = requireValue('--out')
    } else if (arg === '--min-addresses') {
      const rawMin = requireValue('--min-addresses')
      if (!/^\d+$/.test(rawMin)) {
        throw new Error(`Invalid --min-addresses value "${rawMin}" (must be a non-negative integer)`)
      }
      minAddresses = Number.parseInt(rawMin, 10)
    } else if (arg === '--skip-ofac') {
      skipOfac = true
    } else if (arg === '--ofac-file') {
      ofacFile = requireValue('--ofac-file')
    } else if (arg === '--signing-key-hex') {
      signingKeyHex = requireValue('--signing-key-hex')
    } else if (arg === '--extra-feed') {
      extraFeeds.push(requireValue('--extra-feed'))
    } else {
      throw new Error(`Unknown CLI argument: ${arg} (run with --help for usage)`)
    }
  }

  if (generateKey) {
    const seed = randomBytes(32)
    const pub = ed25519.getPublicKey(seed)
    console.log(
      JSON.stringify(
        {
          signingKeySeedHex: toHex(seed),
          signingPubkeyHex: toHex(pub),
        },
        null,
        2,
      ),
    )
    return
  }

  if (!signingKeyHex.trim()) {
    throw new Error('Provide --signing-key-hex or set SCREENING_SIGNING_KEY_HEX (or run --generate-key)')
  }
  const signingSeed32 = parseSigningSeedFromHex(signingKeyHex)
  const nowSec = Math.floor(Date.now() / 1000)

  const sources: string[] = []
  const merged = new Set<string>()
  let updatedAt = nowSec

  if (!skipOfac) {
    const xml = ofacFile
      ? await readFile(ofacFile, 'utf8')
      : await fetchOfacSdnXml([OFAC_SDN_PRIMARY_URL, OFAC_SDN_FALLBACK_URL])
    if (!xml.includes('<sdnList') || !xml.includes('</sdnList>')) {
      throw new Error('Incomplete or unexpected OFAC SDN XML document (missing <sdnList>...</sdnList>)')
    }
    const parsed = parseOfacSdnSolanaXml(xml)
    if (parsed.addresses.length === 0) {
      throw new Error(
        'Refusing to publish screening snapshot: primary OFAC SDN XML yielded 0 valid Solana addresses (pass --skip-ofac to publish supplemental-only snapshots)',
      )
    }
    sources.push('ofac-sdn')
    updatedAt = parsePublishDateToUnixSec(parsed.publishDate, nowSec)
    for (const addr of parsed.addresses) merged.add(addr)
  }

  for (const feedSpec of extraFeeds) {
    const loaded = await loadExtraFeed(feedSpec)
    if (loaded.addresses.length === 0) {
      throw new Error(
        `Refusing to publish screening snapshot: supplementary feed "${loaded.name}" yielded 0 valid Solana addresses`,
      )
    }
    sources.push(loaded.name)
    for (const addr of loaded.addresses) merged.add(addr)
  }

  if (merged.size < minAddresses) {
    throw new Error(
      `Refusing to publish screening snapshot: extracted ${merged.size} addresses (< --min-addresses ${minAddresses})`,
    )
  }

  const { snapshot, publicKeyHex } = signScreeningSnapshot({
    addresses: Array.from(merged),
    sources,
    updatedAt,
    verifiedAt: nowSec,
    signingSeed32,
  })
  const serialized = `${JSON.stringify(snapshot, null, 2)}\n`

  // Mandatory post-sign self-verification before writing
  const check = verifyScreeningSnapshot(serialized, publicKeyHex, 3600, nowSec)
  if (!check.ok) {
    throw new Error(`Post-sign self-verification failed: ${check.reason}`)
  }

  if (outPath) {
    await writeFile(outPath, serialized, 'utf8')
    console.log(
      `Published signed screening snapshot (${snapshot.addresses.length} addresses, sources=${snapshot.sources.join(',')}, pubkey=${publicKeyHex}) -> ${outPath}`,
    )
  } else {
    process.stdout.write(serialized)
  }
}

function isDirectEntrypoint(): boolean {
  if (!process.argv[1]) return false
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1])
  } catch {
    return fileURLToPath(import.meta.url) === process.argv[1]
  }
}

if (isDirectEntrypoint()) {
  runCli(process.argv.slice(2)).catch((err) => {
    console.error(err instanceof Error ? err.message : String(err))
    process.exit(1)
  })
}
