import {
  AUDREN_AUDITED_SWAP_ROUTERS,
  AUDREN_PROGRAM_ID,
  ELGAMAL_REGISTRY_PROGRAM_ID,
  WSOL_MINT,
  base58Decode,
  base58Encode,
  computeKemKeyHash,
  formatAudrenAddress,
  formatAudrenFullAddress,
  frFromBeBytesStrict,
  validateNk,
  xwingPublicKeyFromSeed,
  type FullViewingKey,
} from '@audren-xyz/sdk'
import { ed25519 } from '@noble/curves/ed25519.js'
import type {
  AudrenOpKind,
  AuthMode,
  CallerFeeOverride,
  Cluster,
  FeeModel,
  GatewayEnv,
} from './types'

export const GATEWAY_SPEC_VERSION = 'audren-gateway/v1' as const
export const MAX_POST_BODY_BYTES = 32_768
export const MAX_TX_OUTFLOW_LAMPORTS = 50_000_000n
export const MAX_SELF_PAY_OPEN_PAGE_OUTFLOW_LAMPORTS = 300_000_000n
export const LOW_BALANCE_LAMPORTS = 20_000_000n
export const MAX_PRIORITY_FEE_LAMPORTS = 50_000n
export const MAX_UNTRUSTED_CPI_PRIORITY_FEE_LAMPORTS = 5_000n
export const CONFIRM_TIMEOUT_MS = 25_000
export const CONFIRM_POLL_INTERVAL_MS = 500
export const INFO_BALANCE_CACHE_TTL_MS = 30_000
export const RENT_CACHE_TTL_MS = 300_000
export const OPEN_PAGE_GRACE_TTL_MS = 12_000

/** Trusted regulated stablecoins whose issuer FreezeAuthority is accepted for self-pay credit on Mainnet. */
export const TRUSTED_FREEZE_AUTHORITY_MINTS: ReadonlySet<string> = new Set([
  'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', // USDC (Mainnet)
  'Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB', // USDT (Mainnet)
  'HzwqbKZw8HxMN6bF2yFZNrht3c2iXXzpKcFu7uBEDKtr', // EURC (Mainnet)
])

/** Cluster-aware trusted FreezeAuthority mints (Devnet adds Circle's official Devnet USDC). */
export const DEVNET_TRUSTED_FREEZE_AUTHORITY_MINTS: ReadonlySet<string> = new Set([
  ...TRUSTED_FREEZE_AUTHORITY_MINTS,
  '4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU', // USDC (Devnet)
])

export function getTrustedFreezeAuthorityMints(cluster: Cluster): ReadonlySet<string> {
  return cluster === 'devnet'
    ? DEVNET_TRUSTED_FREEZE_AUTHORITY_MINTS
    : TRUSTED_FREEZE_AUTHORITY_MINTS
}

/** Unconditionally blocked canonical SPL ElGamal Registry Program ID (imported from @audren-xyz/sdk). */
export { ELGAMAL_REGISTRY_PROGRAM_ID }

export interface PreIxRule {
  programId: string
  discriminatorPrefixHex: string
  discriminatorBytes: Uint8Array
  maxDataLen: number
}

export interface OpFeeScheduleOverride {
  minFeeBaseUnits?: bigint
  flatTollBaseUnits?: bigint
  bps?: number
  maxFeeBps?: number | null
  costMultiplierBps?: number
}

export interface MintFeeScheduleEntry {
  minFeeBaseUnits: bigint
  flatTollBaseUnits: bigint
  bps: number
  maxFeeBps: number | null
  costMultiplierBps?: number
  perMissingAtaBaseUnits: bigint
  ops: Partial<Record<AudrenOpKind, OpFeeScheduleOverride>>
}

export interface ApiKeyEntry {
  keySha256Hex: string
  callerId: string
  feeExempt: boolean
  rateLimitPerMin?: number
  feeOverride?: CallerFeeOverride
}

export interface RelayerSigner {
  secret32: Uint8Array
  pubkey: Uint8Array
  pubkeyB58: string
}

export interface RelayerFvkBundle {
  fvk: FullViewingKey
  /** Zero-RPC full `audpq1...` address embedding the Gateway's 1,216 B X-Wing public key. */
  shieldedAddress: string
  /** Compact `aud1...` address (usable once registered via `RegisterKemKey 0x13`). */
  shortShieldedAddress: string
}

export type SupportedJwtAlg = 'EdDSA' | 'ES256' | 'RS256'
export const DEFAULT_JWT_ALLOWED_ALGS: readonly SupportedJwtAlg[] = ['EdDSA', 'ES256', 'RS256']
const SUPPORTED_JWT_ALG_SET: ReadonlySet<string> = new Set(DEFAULT_JWT_ALLOWED_ALGS)

export interface GatewayConfig {
  cluster: Cluster
  environment: 'production' | 'local'
  programId: string
  programIdBytes: Uint8Array
  allowedPoolIds: ReadonlySet<number>
  allowedPoolIdList: number[]
  allowedEscrowShards: ReadonlySet<number>
  allowedEscrowShardList: number[]
  rpcUrl: string | null
  sendRpcUrl: string | null
  sendRpcHeaders: Readonly<Record<string, string>>
  feeModel: FeeModel
  feeOwnerPubkey: string | null
  drainingRelayerPubkeys: ReadonlySet<string>
  feeSchedule: ReadonlyMap<string, MintFeeScheduleEntry>
  acceptedFeeMints: ReadonlySet<string>
  priceFeedUrl: string | null
  priceFeedApiKey: string | null
  selfPayMarginBps: number
  allowPublicOnboardingSubsidy: boolean
  allowMicroSubsidy: boolean
  maxDailySponsoredLamports: bigint
  maxDailyExemptLamports: bigint
  maxDailyRevertBurnLamports: bigint
  sponsoredPerIpPerHour: number
  sponsoredPerIpPerDay: number
  sponsoredCooldownSec: number
  selfPayPerIpPer10m: number
  auditedSwapRouters: ReadonlySet<string>
  allowedPreIxRules: readonly PreIxRule[]
  allowedTargetPrograms: ReadonlySet<string> | null
  corsOrigins: string[] | '*'
  corsExtraAllowHeaders: string[]
  blockedCountries: ReadonlySet<string>
  blockedUsStates: ReadonlySet<string>
  geoFailClosed: boolean
  geoBlockInfo: boolean
  blockTorExit: boolean
  authMode: AuthMode
  authRequired: boolean
  requireAuthOnInfo: boolean
  jwtJwksUrl: string | null
  jwtIssuer: string | null
  jwtAudience: string | null
  jwtRequiredClaims: Readonly<Record<string, unknown>>
  jwtAllowedAlgs: ReadonlySet<SupportedJwtAlg>
  jwtRateLimitPerMin: number
  screeningEnabled: boolean
  screeningListUrl: string | null
  screeningSigningPubkeyHex: string | null
  screeningMaxAgeSec: number
  enableOpenPageLookaheadCron: boolean
  enableRefillCron: boolean
  refillMinLamports: bigint
  adminToken: string | null
  statsToken: string | null
  termsUrl: string | null
  policyUrl: string | null
  /** Non-empty when any security-critical env var failed validation (triggers fail-closed 503). */
  configErrors: readonly string[]
}

function parseBoolStrict(
  raw: string | undefined,
  fallback: boolean,
  name: string,
  configErrors: string[],
): boolean {
  if (raw === undefined || raw.trim() === '') return fallback
  const v = raw.trim().toLowerCase()
  if (v === 'true' || v === '1' || v === 'yes') return true
  if (v === 'false' || v === '0' || v === 'no') return false
  configErrors.push(`Invalid boolean ${name} "${raw.trim()}" (expected "true" or "false")`)
  return fallback
}

function parseIntStrict(
  raw: string | undefined,
  fallback: number,
  min: number,
  max: number,
  name: string,
  configErrors: string[],
): number {
  if (raw === undefined || raw.trim() === '') return fallback
  const trimmed = raw.trim()
  if (!/^\d+$/.test(trimmed)) {
    configErrors.push(`Invalid ${name} "${trimmed}" (expected integer in ${min}..=${max})`)
    return fallback
  }
  const n = Number(trimmed)
  if (!Number.isSafeInteger(n) || n < min || n > max) {
    configErrors.push(`Invalid ${name} "${trimmed}" (expected integer in ${min}..=${max})`)
    return fallback
  }
  return n
}

const MAX_CONFIG_SOL_LAMPORTS = 1_000_000_000_000_000n // 1,000,000 SOL (strictly <= Number.MAX_SAFE_INTEGER)

function parseSolToLamportsStrict(
  raw: string | undefined,
  fallbackSol: number,
  name: string,
  configErrors: string[],
): bigint {
  const fallbackLamports = BigInt(Math.round(fallbackSol * 1e9))
  if (raw === undefined || raw.trim() === '') return fallbackLamports
  const trimmed = raw.trim()
  if (!/^\d+(?:\.\d+)?$/.test(trimmed)) {
    configErrors.push(`Invalid ${name} "${trimmed}" (expected non-negative decimal SOL amount)`)
    return fallbackLamports
  }
  const [whole, fracRaw = ''] = trimmed.split('.')
  const fracTrimmed = fracRaw.replace(/0+$/, '')
  if (fracTrimmed.length > 9) {
    configErrors.push(`Invalid ${name} "${trimmed}" (exceeds 9 decimal places / 1 lamport precision)`)
    return fallbackLamports
  }
  const lamports = BigInt(whole!) * 1_000_000_000n + BigInt(fracTrimmed.padEnd(9, '0'))
  if (lamports < 0n || lamports > MAX_CONFIG_SOL_LAMPORTS) {
    configErrors.push(`Out-of-range ${name} "${trimmed}" (must be <= 1000000 SOL)`)
    return fallbackLamports
  }
  return lamports
}

function parseCsvList(raw: string | undefined): string[] {
  if (!raw || !raw.trim()) return []
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
}

function isValidPubkey32(raw: string): boolean {
  if (raw.length < 32 || raw.length > 44) return false
  try {
    return base58Decode(raw).byteLength === 32
  } catch {
    return false
  }
}

function parseHexBytes(hex: string): Uint8Array | null {
  const clean = hex.trim().replace(/^0x/i, '')
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) return null
  const out = new Uint8Array(clean.length / 2)
  for (let i = 0; i < out.byteLength; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16)
  }
  return out
}

const U64_MAX = (1n << 64n) - 1n

function parseStrictOptionalBigIntNonNeg(
  raw: unknown,
  label: string,
  configErrors: string[],
): bigint | undefined {
  if (raw === undefined) return undefined
  if (typeof raw === 'number') {
    if (Number.isSafeInteger(raw) && raw >= 0) return BigInt(raw)
    configErrors.push(`${label} must be a non-negative integer (<= u64::MAX)`)
    return undefined
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (/^\d{1,20}$/.test(trimmed)) {
      const v = BigInt(trimmed)
      if (v <= U64_MAX) return v
    }
    configErrors.push(`${label} must be a non-negative integer string (<= u64::MAX)`)
    return undefined
  }
  configErrors.push(`${label} must be a non-negative integer or unsigned decimal string`)
  return undefined
}

function parseStrictOptionalIntRange(
  raw: unknown,
  min: number,
  max: number,
  label: string,
  configErrors: string[],
): number | undefined {
  if (raw === undefined) return undefined
  if (typeof raw === 'number' && Number.isInteger(raw) && raw >= min && raw <= max) {
    return raw
  }
  configErrors.push(`${label} must be an integer in ${min}..=${max}`)
  return undefined
}

function parseFeeSchedule(
  raw: string | undefined,
  configErrors: string[],
): Map<string, MintFeeScheduleEntry> {
  const map = new Map<string, MintFeeScheduleEntry>()
  if (!raw || !raw.trim()) return map
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    configErrors.push('Malformed FEE_SCHEDULE_JSON')
    return map
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    configErrors.push('FEE_SCHEDULE_JSON must be a JSON object')
    return map
  }
  for (const [mint, val] of Object.entries(parsed as Record<string, unknown>)) {
    if (!isValidPubkey32(mint)) {
      configErrors.push(`FEE_SCHEDULE_JSON contains invalid mint pubkey "${mint}"`)
      continue
    }
    if (!val || typeof val !== 'object' || Array.isArray(val)) {
      configErrors.push(`FEE_SCHEDULE_JSON entry for mint "${mint}" must be a JSON object`)
      continue
    }
    const obj = val as Record<string, unknown>
    const ops: Partial<Record<AudrenOpKind, OpFeeScheduleOverride>> = {}
    if (obj.ops !== undefined) {
      if (!obj.ops || typeof obj.ops !== 'object' || Array.isArray(obj.ops)) {
        configErrors.push(`FEE_SCHEDULE_JSON mint ${mint} ops must be a JSON object`)
      } else {
        for (const [opKey, rawOp] of Object.entries(obj.ops as Record<string, unknown>)) {
          if (opKey !== 'transfer' && opKey !== 'withdraw' && opKey !== 'exec_escrow') {
            configErrors.push(`FEE_SCHEDULE_JSON mint ${mint} contains unknown op "${opKey}"`)
            continue
          }
          if (!rawOp || typeof rawOp !== 'object' || Array.isArray(rawOp)) {
            configErrors.push(`FEE_SCHEDULE_JSON mint ${mint} op ${opKey} must be a JSON object`)
            continue
          }
          const opObj = rawOp as Record<string, unknown>
          const opMinFee = parseStrictOptionalBigIntNonNeg(
            opObj.minFeeBaseUnits,
            `FEE_SCHEDULE_JSON mint ${mint} op ${opKey}.minFeeBaseUnits`,
            configErrors,
          )
          const opFlatToll = parseStrictOptionalBigIntNonNeg(
            opObj.flatTollBaseUnits,
            `FEE_SCHEDULE_JSON mint ${mint} op ${opKey}.flatTollBaseUnits`,
            configErrors,
          )
          const opBps = parseStrictOptionalIntRange(
            opObj.bps,
            0,
            2_000,
            `FEE_SCHEDULE_JSON mint ${mint} op ${opKey}.bps`,
            configErrors,
          )
          let opMaxFeeBps: number | null | undefined = undefined
          if (opObj.maxFeeBps === null) {
            opMaxFeeBps = null
          } else if (opObj.maxFeeBps !== undefined) {
            opMaxFeeBps = parseStrictOptionalIntRange(
              opObj.maxFeeBps,
              1,
              5_000,
              `FEE_SCHEDULE_JSON mint ${mint} op ${opKey}.maxFeeBps`,
              configErrors,
            )
          }
          const opCostMult = parseStrictOptionalIntRange(
            opObj.costMultiplierBps,
            10_000,
            1_000_000,
            `FEE_SCHEDULE_JSON mint ${mint} op ${opKey}.costMultiplierBps`,
            configErrors,
          )
          ops[opKey] = {
            ...(opMinFee !== undefined ? { minFeeBaseUnits: opMinFee } : {}),
            ...(opFlatToll !== undefined ? { flatTollBaseUnits: opFlatToll } : {}),
            ...(opBps !== undefined ? { bps: opBps } : {}),
            ...(opMaxFeeBps !== undefined ? { maxFeeBps: opMaxFeeBps } : {}),
            ...(opCostMult !== undefined ? { costMultiplierBps: opCostMult } : {}),
          }
        }
      }
    }
    let maxFeeBps: number | null = null
    if (obj.maxFeeBps === null || obj.maxFeeBps === undefined) {
      maxFeeBps = null
    } else {
      maxFeeBps =
        parseStrictOptionalIntRange(
          obj.maxFeeBps,
          1,
          5_000,
          `FEE_SCHEDULE_JSON mint ${mint}.maxFeeBps`,
          configErrors,
        ) ?? null
    }
    const bps =
      parseStrictOptionalIntRange(
        obj.bps,
        0,
        2_000,
        `FEE_SCHEDULE_JSON mint ${mint}.bps`,
        configErrors,
      ) ?? 0
    if (maxFeeBps !== null && bps > maxFeeBps) {
      configErrors.push(`FEE_SCHEDULE_JSON mint ${mint} has bps (${bps}) > maxFeeBps (${maxFeeBps})`)
    }
    for (const [opKey, opVal] of Object.entries(ops)) {
      const effBps = opVal?.bps ?? bps
      const effMax = opVal && 'maxFeeBps' in opVal ? (opVal.maxFeeBps ?? null) : maxFeeBps
      if (effMax !== null && effBps > effMax) {
        configErrors.push(
          `FEE_SCHEDULE_JSON mint ${mint} op ${opKey} has bps (${effBps}) > maxFeeBps (${effMax})`,
        )
      }
    }
    const costMultiplierBps = parseStrictOptionalIntRange(
      obj.costMultiplierBps,
      10_000,
      1_000_000,
      `FEE_SCHEDULE_JSON mint ${mint}.costMultiplierBps`,
      configErrors,
    )
    const minFeeBaseUnits =
      parseStrictOptionalBigIntNonNeg(
        obj.minFeeBaseUnits,
        `FEE_SCHEDULE_JSON mint ${mint}.minFeeBaseUnits`,
        configErrors,
      ) ?? 0n
    const flatTollBaseUnits =
      parseStrictOptionalBigIntNonNeg(
        obj.flatTollBaseUnits,
        `FEE_SCHEDULE_JSON mint ${mint}.flatTollBaseUnits`,
        configErrors,
      ) ?? 0n
    const perMissingAtaBaseUnits =
      parseStrictOptionalBigIntNonNeg(
        obj.perMissingAtaBaseUnits,
        `FEE_SCHEDULE_JSON mint ${mint}.perMissingAtaBaseUnits`,
        configErrors,
      ) ?? 0n
    map.set(mint, {
      minFeeBaseUnits,
      flatTollBaseUnits,
      bps,
      maxFeeBps,
      ...(costMultiplierBps !== undefined ? { costMultiplierBps } : {}),
      perMissingAtaBaseUnits,
      ops,
    })
  }
  return map
}

function parsePreIxRules(raw: string | undefined, configErrors: string[]): PreIxRule[] {
  if (!raw || !raw.trim()) return []
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    configErrors.push('Malformed ALLOWED_PRE_IX_RULES_JSON')
    return []
  }
  if (!Array.isArray(parsed)) {
    configErrors.push('ALLOWED_PRE_IX_RULES_JSON must be a JSON array')
    return []
  }
  const rules: PreIxRule[] = []
  for (let i = 0; i < parsed.length; i++) {
    const item = parsed[i]
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      configErrors.push(`ALLOWED_PRE_IX_RULES_JSON[${i}] must be a JSON object`)
      continue
    }
    const obj = item as Record<string, unknown>
    const programId = typeof obj.programId === 'string' ? obj.programId.trim() : ''
    const discHex =
      typeof obj.discriminatorPrefixHex === 'string' ? obj.discriminatorPrefixHex.trim() : ''
    const maxDataLen =
      typeof obj.maxDataLen === 'number' && Number.isInteger(obj.maxDataLen)
        ? Math.min(512, Math.max(1, obj.maxDataLen))
        : 0
    if (!isValidPubkey32(programId) || !discHex || maxDataLen <= 0) {
      configErrors.push(`ALLOWED_PRE_IX_RULES_JSON[${i}] has invalid programId, discriminatorPrefixHex, or maxDataLen`)
      continue
    }
    const discBytes = parseHexBytes(discHex)
    if (!discBytes || discBytes.byteLength === 0 || discBytes.byteLength > maxDataLen) {
      configErrors.push(`ALLOWED_PRE_IX_RULES_JSON[${i}] has invalid discriminatorPrefixHex bytes`)
      continue
    }
    rules.push({
      programId,
      discriminatorPrefixHex: discHex.toLowerCase().replace(/^0x/, ''),
      discriminatorBytes: discBytes,
      maxDataLen,
    })
  }
  return rules
}

export const RFC7230_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/

export function isSafePublicHttpsUrl(raw: string): boolean {
  let parsed: URL
  try {
    parsed = new URL(raw)
  } catch {
    return false
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password) return false
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '')
  if (
    !host ||
    host === 'localhost' ||
    host === '0.0.0.0' ||
    host === '::' ||
    host === '::1' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    /^(0\.|10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.)/.test(host) ||
    host.startsWith('::ffff:') ||
    /^::[0-9a-f]{1,4}:[0-9a-f]{1,4}$/.test(host) ||
    /^0{1,4}(:0{1,4}){0,7}$/.test(host) ||
    /^0{1,4}(:0{1,4}){6}:0{0,3}1$/.test(host) ||
    /^f[cd][0-9a-f]{0,2}:/.test(host) ||
    /^fe[89ab][0-9a-f]?:/.test(host)
  ) {
    return false
  }
  return true
}

export function isAllowedRpcUrl(
  raw: string,
  environment: string | undefined = 'production',
): boolean {
  if (isSafePublicHttpsUrl(raw)) return true
  if (environment?.trim().toLowerCase() === 'local') {
    try {
      const parsed = new URL(raw)
      if (parsed.protocol !== 'http:' || parsed.username || parsed.password) return false
      const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '')
      return host === '127.0.0.1' || host === 'localhost' || host === '::1'
    } catch {
      return false
    }
  }
  return false
}

export function loadGatewayConfig(env: GatewayEnv): GatewayConfig {
  const configErrors: string[] = []

  const rawCluster = env.CLUSTER?.trim().toLowerCase() ?? ''
  let cluster: Cluster = 'devnet'
  if (rawCluster === 'mainnet' || rawCluster === 'devnet') {
    cluster = rawCluster
  } else if (rawCluster !== '') {
    configErrors.push(`Invalid CLUSTER "${rawCluster}" (expected "mainnet" or "devnet")`)
  }
  const environment: 'production' | 'local' =
    env.ENVIRONMENT?.trim().toLowerCase() === 'local' ? 'local' : 'production'

  const rawProgramIdInput = env.PROGRAM_ID?.trim() ?? ''
  let programId: string = AUDREN_PROGRAM_ID
  if (rawProgramIdInput) {
    if (isValidPubkey32(rawProgramIdInput)) {
      programId = rawProgramIdInput
    } else {
      configErrors.push('Invalid PROGRAM_ID (must be a valid 32-byte Base58 Solana public key)')
    }
  }
  const programIdBytes = base58Decode(programId)

  const rawPoolTokens = parseCsvList(env.ALLOWED_POOL_IDS)
  const poolIds: number[] = []
  for (const tok of rawPoolTokens) {
    if (!/^\d+$/.test(tok)) {
      configErrors.push(`Invalid ALLOWED_POOL_IDS entry "${tok}"`)
      continue
    }
    const n = Number(tok)
    if (!Number.isInteger(n) || n < 0 || n > 0xffff_ffff) {
      configErrors.push(`Out-of-range ALLOWED_POOL_IDS entry "${tok}"`)
      continue
    }
    poolIds.push(n)
  }
  const allowedPoolIdList = poolIds.length > 0 ? Array.from(new Set(poolIds)).sort((a, b) => a - b) : [0]
  const allowedPoolIds = new Set<number>(allowedPoolIdList)

  const rawFeeModel = env.FEE_MODEL?.trim().toLowerCase() ?? ''
  let feeModel: FeeModel = 'free'
  if (
    rawFeeModel === 'onchain' ||
    rawFeeModel === 'offchain' ||
    rawFeeModel === 'hybrid' ||
    rawFeeModel === 'free'
  ) {
    feeModel = rawFeeModel
  } else if (rawFeeModel !== '') {
    configErrors.push(`Invalid FEE_MODEL "${rawFeeModel}"`)
  }

  const rawFeeOwner = env.FEE_OWNER_PUBKEY?.trim() || ''
  let feeOwnerPubkey: string | null = null
  if (rawFeeOwner) {
    if (isValidPubkey32(rawFeeOwner)) {
      feeOwnerPubkey = rawFeeOwner
    } else {
      configErrors.push('Invalid FEE_OWNER_PUBKEY')
    }
  }

  const rawPriceUrl = env.PRICE_FEED_URL?.trim() || ''
  let priceFeedUrl: string | null = null
  if (rawPriceUrl) {
    if (isSafePublicHttpsUrl(rawPriceUrl)) {
      priceFeedUrl = rawPriceUrl.replace(/\/+$/, '')
    } else {
      configErrors.push('Invalid PRICE_FEED_URL (must be a safe public https:// URL)')
    }
  }

  const feeSchedule = parseFeeSchedule(env.FEE_SCHEDULE_JSON, configErrors)
  const ALL_FEE_OPS: readonly AudrenOpKind[] = ['transfer', 'withdraw', 'exec_escrow']
  const hasAnyEffectivePositiveFloor = (entry: MintFeeScheduleEntry | undefined): boolean => {
    if (!entry) return false
    return ALL_FEE_OPS.some((op) => {
      const ov = entry.ops[op]
      const effFloor = ov?.minFeeBaseUnits !== undefined ? ov.minFeeBaseUnits : entry.minFeeBaseUnits
      return effFloor > 0n
    })
  }
  const acceptedFeeMints = new Set<string>()
  for (const [m, entry] of feeSchedule.entries()) {
    // Non-WSOL mints require either a live PRICE_FEED_URL or an effective non-zero static floor
    // on at least one operation after applying per-operation overrides (Codex R5 M07 + R6 M5).
    if (m === WSOL_MINT || priceFeedUrl !== null || hasAnyEffectivePositiveFloor(entry)) {
      acceptedFeeMints.add(m)
    }
  }
  for (const m of parseCsvList(env.SELF_PAY_FEE_MINTS)) {
    if (!isValidPubkey32(m)) {
      configErrors.push(`Invalid SELF_PAY_FEE_MINTS entry "${m}"`)
      continue
    }
    if (m === WSOL_MINT || priceFeedUrl !== null || hasAnyEffectivePositiveFloor(feeSchedule.get(m))) {
      acceptedFeeMints.add(m)
    }
  }
  if (feeModel === 'onchain' || feeModel === 'hybrid') {
    if (acceptedFeeMints.size === 0) {
      acceptedFeeMints.add(WSOL_MINT)
    }
  }

  const defaultDailySponsored = cluster === 'devnet' ? 1.0 : 0.05
  const maxDailySponsoredLamports = parseSolToLamportsStrict(
    env.MAX_DAILY_SPONSORED_SOL,
    defaultDailySponsored,
    'MAX_DAILY_SPONSORED_SOL',
    configErrors,
  )
  const defaultDailyExempt = cluster === 'devnet' ? 2.0 : 0.5
  const maxDailyExemptLamports =
    env.MAX_DAILY_EXEMPT_SOL !== undefined && env.MAX_DAILY_EXEMPT_SOL.trim() !== ''
      ? parseSolToLamportsStrict(
          env.MAX_DAILY_EXEMPT_SOL,
          defaultDailyExempt,
          'MAX_DAILY_EXEMPT_SOL',
          configErrors,
        )
      : BigInt(Math.round(defaultDailyExempt * 1e9))
  const defaultRevertFloor = cluster === 'devnet' ? 250_000_000n : 50_000_000n
  const parsedRevertCap =
    env.MAX_DAILY_REVERT_BURN_SOL !== undefined && env.MAX_DAILY_REVERT_BURN_SOL.trim() !== ''
      ? parseSolToLamportsStrict(
          env.MAX_DAILY_REVERT_BURN_SOL,
          defaultDailySponsored,
          'MAX_DAILY_REVERT_BURN_SOL',
          configErrors,
        )
      : maxDailySponsoredLamports > defaultRevertFloor
        ? maxDailySponsoredLamports
        : defaultRevertFloor

  const rawTrustedTargetsCsv = env.TRUSTED_TARGET_PROGRAMS?.trim() ?? ''
  const rawAuditedRoutersCsv = env.AUDITED_SWAP_ROUTER_PROGRAMS?.trim() ?? ''
  // Explicit precedence: when TRUSTED_TARGET_PROGRAMS is set, it is the sole authoritative
  // trusted-target list (so removing a program from TRUSTED_TARGET_PROGRAMS never leaves it
  // silently trusted via a legacy AUDITED_SWAP_ROUTER_PROGRAMS variable). Fall back to the
  // legacy alias only when TRUSTED_TARGET_PROGRAMS is unset/empty.
  const hasExplicitTrustedTargets =
    rawTrustedTargetsCsv.length > 0 || rawAuditedRoutersCsv.length > 0
  const activeTrustedVar =
    rawTrustedTargetsCsv.length > 0 ? 'TRUSTED_TARGET_PROGRAMS' : 'AUDITED_SWAP_ROUTER_PROGRAMS'
  const activeTrustedCsv =
    rawTrustedTargetsCsv.length > 0 ? rawTrustedTargetsCsv : rawAuditedRoutersCsv
  const validAuditedRouters: string[] = []
  for (const tok of parseCsvList(activeTrustedCsv)) {
    if (isValidPubkey32(tok)) {
      validAuditedRouters.push(tok)
    } else {
      configErrors.push(`Invalid ${activeTrustedVar} entry "${tok}"`)
    }
  }
  // Fail closed: if operator set TRUSTED_TARGET_PROGRAMS or AUDITED_SWAP_ROUTER_PROGRAMS explicitly,
  // never fall back open to defaults.
  const auditedSwapRouters = new Set<string>(
    hasExplicitTrustedTargets ? validAuditedRouters : AUDREN_AUDITED_SWAP_ROUTERS,
  )

  const rawTargetsCsv = env.ALLOWED_TARGET_PROGRAMS?.trim() ?? ''
  const rawTargetTokens = parseCsvList(rawTargetsCsv)
  const validTargets: string[] = []
  for (const tok of rawTargetTokens) {
    if (isValidPubkey32(tok)) {
      validTargets.push(tok)
    } else {
      configErrors.push(`Invalid ALLOWED_TARGET_PROGRAMS entry "${tok}"`)
    }
  }
  // Fail closed: if operator set ALLOWED_TARGET_PROGRAMS with typos resulting in 0 valid pubkeys,
  // enforce an empty deny-all allowlist instead of silently opening all programs!
  const allowedTargetPrograms =
    rawTargetsCsv.length > 0 ? new Set<string>(validTargets) : null

  const rawCors = env.CORS_ORIGINS?.trim() || '*'
  const corsOrigins: string[] | '*' =
    rawCors === '*'
      ? '*'
      : rawCors
          .split(',')
          .map((o) => o.trim().replace(/\/+$/, ''))
          .filter(Boolean)

  const rawAuthMode = env.AUTH_MODE?.trim().toLowerCase() ?? ''
  let authMode: AuthMode = 'none'
  if (
    rawAuthMode === 'none' ||
    rawAuthMode === 'apikey' ||
    rawAuthMode === 'jwt' ||
    rawAuthMode === 'either'
  ) {
    authMode = rawAuthMode
  } else if (rawAuthMode !== '') {
    configErrors.push(`Invalid AUTH_MODE "${rawAuthMode}"`)
  }
  const authRequired =
    feeModel === 'offchain'
      ? true
      : parseBoolStrict(env.AUTH_REQUIRED, false, 'AUTH_REQUIRED', configErrors)
  const requireAuthOnInfo = parseBoolStrict(
    env.REQUIRE_AUTH_ON_INFO,
    false,
    'REQUIRE_AUTH_ON_INFO',
    configErrors,
  )
  if (feeModel === 'offchain' && authMode === 'none') {
    configErrors.push('FEE_MODEL="offchain" requires AUTH_MODE="apikey", "jwt", or "either"')
  } else if (authMode === 'none' && (authRequired || requireAuthOnInfo)) {
    configErrors.push(
      'AUTH_MODE="none" cannot satisfy AUTH_REQUIRED="true" or REQUIRE_AUTH_ON_INFO="true"; set AUTH_MODE="apikey", "jwt", or "either"',
    )
  }

  const drainingRelayerPubkeys = new Set<string>()
  for (const pk of parseCsvList(env.DRAINING_RELAYER_PUBKEYS)) {
    if (!isValidPubkey32(pk)) {
      configErrors.push(`Invalid pubkey in DRAINING_RELAYER_PUBKEYS: "${pk}"`)
    } else {
      drainingRelayerPubkeys.add(pk)
    }
  }

  let jwtRequiredClaims: Record<string, unknown> = {}
  if (env.JWT_REQUIRED_CLAIMS_JSON?.trim()) {
    try {
      const parsed = JSON.parse(env.JWT_REQUIRED_CLAIMS_JSON) as unknown
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        jwtRequiredClaims = parsed as Record<string, unknown>
      } else {
        configErrors.push('JWT_REQUIRED_CLAIMS_JSON must be a JSON object')
      }
    } catch {
      configErrors.push('Malformed JWT_REQUIRED_CLAIMS_JSON')
    }
  }

  const rawRpcUrl = env.RPC_URL?.trim() || ''
  let rpcUrl: string | null = null
  if (rawRpcUrl) {
    if (isAllowedRpcUrl(rawRpcUrl, environment)) {
      rpcUrl = rawRpcUrl
    } else {
      configErrors.push(
        environment === 'local'
          ? 'Invalid RPC_URL (must be a safe public https:// URL or local http://127.0.0.1 / localhost / [::1])'
          : 'Invalid RPC_URL (must be a safe public https:// URL)',
      )
    }
  }
  const rawSendRpcUrl = env.SEND_RPC_URL?.trim() || ''
  let sendRpcUrl: string | null = rpcUrl
  if (rawSendRpcUrl) {
    if (isAllowedRpcUrl(rawSendRpcUrl, environment)) {
      sendRpcUrl = rawSendRpcUrl
    } else {
      sendRpcUrl = null
      configErrors.push(
        environment === 'local'
          ? 'Invalid SEND_RPC_URL (must be a safe public https:// URL or local http://127.0.0.1 / localhost / [::1])'
          : 'Invalid SEND_RPC_URL (must be a safe public https:// URL)',
      )
    }
  }

  // Optional custom HTTP headers forwarded to `SEND_RPC_URL` (`sendTransaction` and send-host `getGenesisHash`).
  const FORBIDDEN_SEND_HEADERS = new Set([
    'host',
    'content-length',
    'content-type',
    'transfer-encoding',
    'connection',
    'keep-alive',
    'upgrade',
    'te',
    'trailer',
    'proxy-connection',
    'origin',
  ])
  const sendRpcHeaders: Record<string, string> = {}
  if (env.SEND_RPC_HEADERS_JSON?.trim()) {
    try {
      const parsed = JSON.parse(env.SEND_RPC_HEADERS_JSON)
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        configErrors.push('SEND_RPC_HEADERS_JSON must be a JSON object of header strings')
      } else {
        for (const [k, v] of Object.entries(parsed as Record<string, unknown>)) {
          const name = k.trim()
          if (
            !RFC7230_TOKEN_RE.test(name) ||
            FORBIDDEN_SEND_HEADERS.has(name.toLowerCase())
          ) {
            configErrors.push(`Invalid or forbidden header name in SEND_RPC_HEADERS_JSON`)
            break
          }
          if (typeof v !== 'string' || /[\r\n\0\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(v)) {
            configErrors.push(`Invalid header value in SEND_RPC_HEADERS_JSON`)
            break
          }
          sendRpcHeaders[name] = v
        }
        if (Object.keys(sendRpcHeaders).length > 0 && !rawSendRpcUrl) {
          for (const k of Object.keys(sendRpcHeaders)) delete sendRpcHeaders[k]
          configErrors.push(
            'SEND_RPC_HEADERS_JSON requires an explicit SEND_RPC_URL (refusing to forward send-only headers to general RPC_URL)',
          )
        }
      }
    } catch {
      configErrors.push('Malformed SEND_RPC_HEADERS_JSON')
    }
  }

  // Optional CSV of permitted ExecViaEscrow shard IDs (`0..=15`; defaults to all 16 shards).
  const allowedEscrowShards = new Set<number>()
  const rawEscrowShards = env.ALLOWED_ESCROW_SHARDS?.trim() ?? ''
  if (!rawEscrowShards) {
    for (let s = 0; s < 16; s++) allowedEscrowShards.add(s)
  } else {
    for (const tok of parseCsvList(rawEscrowShards)) {
      if (!/^\d{1,2}$/.test(tok)) {
        configErrors.push(`Invalid ALLOWED_ESCROW_SHARDS entry "${tok}" (expected integer 0..=15)`)
        continue
      }
      const shard = Number(tok)
      if (!Number.isInteger(shard) || shard < 0 || shard >= 16) {
        configErrors.push(`Out-of-range ALLOWED_ESCROW_SHARDS entry "${tok}" (expected 0..=15)`)
        continue
      }
      allowedEscrowShards.add(shard)
    }
    if (allowedEscrowShards.size === 0) {
      configErrors.push('ALLOWED_ESCROW_SHARDS must include at least one shard ID in 0..=15')
    }
  }
  const allowedEscrowShardList = Array.from(allowedEscrowShards).sort((a, b) => a - b)

  const rawJwtAllowedAlgs = env.JWT_ALLOWED_ALGS?.trim() ?? ''
  const jwtAllowedAlgs = new Set<SupportedJwtAlg>()
  if (!rawJwtAllowedAlgs) {
    for (const alg of DEFAULT_JWT_ALLOWED_ALGS) jwtAllowedAlgs.add(alg)
  } else {
    const parsedAlgs = parseCsvList(rawJwtAllowedAlgs)
    for (const tok of parsedAlgs) {
      if (SUPPORTED_JWT_ALG_SET.has(tok)) {
        jwtAllowedAlgs.add(tok as SupportedJwtAlg)
      } else {
        configErrors.push(
          `Unsupported JWT_ALLOWED_ALGS entry "${tok}" (allowed: EdDSA, ES256, RS256)`,
        )
      }
    }
    if (jwtAllowedAlgs.size === 0) {
      configErrors.push('JWT_ALLOWED_ALGS must specify at least one supported algorithm (EdDSA, ES256, RS256)')
    }
  }

  const rawJwtJwksUrl = env.JWT_JWKS_URL?.trim() ?? ''
  let jwtJwksUrl: string | null = null
  if (rawJwtJwksUrl) {
    if (isSafePublicHttpsUrl(rawJwtJwksUrl)) {
      jwtJwksUrl = rawJwtJwksUrl
    } else {
      configErrors.push('Invalid JWT_JWKS_URL (must be a safe public https:// URL)')
    }
  } else if (authMode === 'jwt' || authMode === 'either') {
    configErrors.push(`AUTH_MODE="${authMode}" requires a valid public https:// JWT_JWKS_URL`)
  }
  const rawJwtIssuer = env.JWT_ISSUER?.trim() || null
  const rawJwtAudience = env.JWT_AUDIENCE?.trim() || null
  if (authMode === 'jwt' || authMode === 'either') {
    if (!rawJwtIssuer || /[<>]/.test(rawJwtIssuer)) {
      configErrors.push(`AUTH_MODE="${authMode}" requires a non-empty JWT_ISSUER without placeholder syntax`)
    }
    if (!rawJwtAudience || /[<>]/.test(rawJwtAudience)) {
      configErrors.push(`AUTH_MODE="${authMode}" requires a non-empty JWT_AUDIENCE without placeholder syntax`)
    }
  }

  const rawBlockedCountries = parseCsvList(env.BLOCKED_COUNTRIES).map((c) => c.toUpperCase())
  const blockedCountries = new Set<string>()
  for (const code of rawBlockedCountries) {
    if (/^[A-Z]{2}$/.test(code)) {
      blockedCountries.add(code)
    } else {
      configErrors.push(`Invalid BLOCKED_COUNTRIES entry "${code}" (expected 2-letter ISO 3166-1 alpha-2 code)`)
    }
  }

  const rawBlockedUsStates = parseCsvList(env.BLOCKED_US_STATES).map((s) => s.toUpperCase())
  const blockedUsStates = new Set<string>()
  for (const state of rawBlockedUsStates) {
    if (/^[A-Z]{2}$/.test(state)) {
      blockedUsStates.add(state)
    } else {
      configErrors.push(`Invalid BLOCKED_US_STATES entry "${state}" (expected 2-letter US postal state code)`)
    }
  }

  const screeningEnabled = parseBoolStrict(
    env.SCREENING_ENABLED,
    false,
    'SCREENING_ENABLED',
    configErrors,
  )
  const rawScreeningListUrl = env.SCREENING_LIST_URL?.trim() || null
  const rawScreeningPubkeyHex = env.SCREENING_SIGNING_PUBKEY_HEX?.trim() || null
  if (screeningEnabled) {
    const isR2 = rawScreeningListUrl !== null && rawScreeningListUrl.startsWith('r2://')
    const urlValid =
      rawScreeningListUrl !== null &&
      ((isR2 && rawScreeningListUrl.length > 'r2://'.length) ||
        isSafePublicHttpsUrl(rawScreeningListUrl))
    if (!urlValid) {
      configErrors.push('SCREENING_ENABLED="true" requires a valid r2://<key> or safe public https:// SCREENING_LIST_URL')
    } else if (isR2 && !env.SCREENING_BUCKET) {
      configErrors.push(
        'SCREENING_ENABLED="true" with r2:// SCREENING_LIST_URL requires a configured SCREENING_BUCKET R2 binding',
      )
    }
    const pubBytes = rawScreeningPubkeyHex ? parseHexBytes(rawScreeningPubkeyHex) : null
    if (!pubBytes || pubBytes.byteLength !== 32) {
      configErrors.push('SCREENING_ENABLED="true" requires a valid 64-hex (32-byte) Ed25519 SCREENING_SIGNING_PUBKEY_HEX')
    }
  }

  const allowedPreIxRules = parsePreIxRules(env.ALLOWED_PRE_IX_RULES_JSON, configErrors)

  // Fail-closed secret syntax validation (strictly generic errors — never emit secret contents).
  if (env.RELAYER_SECRETS_JSON?.trim()) {
    const parsedSecrets = parseRelayerSecrets(env.RELAYER_SECRETS_JSON)
    if (parsedSecrets.invalid) {
      configErrors.push(
        'Malformed RELAYER_SECRETS_JSON (expected a 64-byte Base58 keypair, canonical padded Base64 key, solana-keygen byte array, or JSON array of keys)',
      )
    }
  }
  if (env.RELAYER_FVK_JSON?.trim() && loadRelayerFvk(env) === null) {
    configErrors.push('Malformed RELAYER_FVK_JSON')
  }
  const parsedApiKeys = env.API_KEYS_JSON?.trim()
    ? parseApiKeysStrict(env.API_KEYS_JSON, configErrors)
    : []
  if (authMode === 'apikey' && parsedApiKeys.length === 0) {
    configErrors.push('AUTH_MODE="apikey" requires at least one valid entry in API_KEYS_JSON')
  }
  const rawAuditWebhookUrl = env.AUDIT_WEBHOOK_URL?.trim() ?? ''
  if (rawAuditWebhookUrl && !isSafePublicHttpsUrl(rawAuditWebhookUrl)) {
    configErrors.push('Invalid AUDIT_WEBHOOK_URL (must be a safe public https:// URL)')
  }

  const corsExtraAllowHeaders: string[] = []
  for (const h of parseCsvList(env.CORS_EXTRA_ALLOW_HEADERS)) {
    const lower = h.toLowerCase()
    if (!RFC7230_TOKEN_RE.test(lower)) {
      configErrors.push(
        `Invalid CORS_EXTRA_ALLOW_HEADERS entry "${h}" (expected RFC 7230 HTTP header token)`,
      )
      continue
    }
    if (!corsExtraAllowHeaders.includes(lower)) {
      corsExtraAllowHeaders.push(lower)
    }
  }

  return {
    cluster,
    environment,
    programId,
    programIdBytes,
    allowedPoolIds,
    allowedPoolIdList,
    allowedEscrowShards,
    allowedEscrowShardList,
    rpcUrl,
    sendRpcUrl,
    sendRpcHeaders,
    feeModel,
    feeOwnerPubkey,
    drainingRelayerPubkeys,
    feeSchedule,
    acceptedFeeMints,
    priceFeedUrl,
    priceFeedApiKey: env.PRICE_FEED_API_KEY?.trim() || null,
    selfPayMarginBps: parseIntStrict(
      env.SELF_PAY_MARGIN_BPS,
      11_000,
      10_000,
      50_000,
      'SELF_PAY_MARGIN_BPS',
      configErrors,
    ),
    allowPublicOnboardingSubsidy: parseBoolStrict(
      env.ALLOW_PUBLIC_ONBOARDING_SUBSIDY,
      false,
      'ALLOW_PUBLIC_ONBOARDING_SUBSIDY',
      configErrors,
    ),
    allowMicroSubsidy: parseBoolStrict(
      env.ALLOW_MICRO_SUBSIDY,
      false,
      'ALLOW_MICRO_SUBSIDY',
      configErrors,
    ),
    maxDailySponsoredLamports,
    maxDailyExemptLamports,
    maxDailyRevertBurnLamports: parsedRevertCap,
    sponsoredPerIpPerHour: parseIntStrict(
      env.SPONSORED_PER_IP_PER_HOUR,
      cluster === 'devnet' ? 40 : 6,
      0,
      10_000,
      'SPONSORED_PER_IP_PER_HOUR',
      configErrors,
    ),
    sponsoredPerIpPerDay: parseIntStrict(
      env.SPONSORED_PER_IP_PER_DAY,
      cluster === 'devnet' ? 150 : 12,
      0,
      100_000,
      'SPONSORED_PER_IP_PER_DAY',
      configErrors,
    ),
    sponsoredCooldownSec: parseIntStrict(
      env.SPONSORED_COOLDOWN_SEC,
      cluster === 'devnet' ? 2 : 15,
      0,
      3_600,
      'SPONSORED_COOLDOWN_SEC',
      configErrors,
    ),
    selfPayPerIpPer10m: parseIntStrict(
      env.SELF_PAY_PER_IP_PER_10M,
      40,
      1,
      10_000,
      'SELF_PAY_PER_IP_PER_10M',
      configErrors,
    ),
    auditedSwapRouters,
    allowedPreIxRules,
    allowedTargetPrograms,
    corsOrigins,
    corsExtraAllowHeaders,
    blockedCountries,
    blockedUsStates,
    geoFailClosed: parseBoolStrict(env.GEO_FAIL_CLOSED, true, 'GEO_FAIL_CLOSED', configErrors),
    geoBlockInfo: parseBoolStrict(env.GEO_BLOCK_INFO, false, 'GEO_BLOCK_INFO', configErrors),
    blockTorExit: parseBoolStrict(env.BLOCK_TOR_EXIT, false, 'BLOCK_TOR_EXIT', configErrors),
    authMode,
    authRequired,
    requireAuthOnInfo,
    jwtJwksUrl,
    jwtIssuer: rawJwtIssuer,
    jwtAudience: rawJwtAudience,
    jwtRequiredClaims,
    jwtAllowedAlgs,
    jwtRateLimitPerMin: parseIntStrict(
      env.JWT_RATE_LIMIT_PER_MIN,
      60,
      1,
      10_000,
      'JWT_RATE_LIMIT_PER_MIN',
      configErrors,
    ),
    screeningEnabled,
    screeningListUrl: rawScreeningListUrl,
    screeningSigningPubkeyHex: rawScreeningPubkeyHex,
    screeningMaxAgeSec: parseIntStrict(
      env.SCREENING_MAX_AGE_SEC,
      86_400,
      60,
      7 * 86_400,
      'SCREENING_MAX_AGE_SEC',
      configErrors,
    ),
    enableOpenPageLookaheadCron: parseBoolStrict(
      env.ENABLE_OPEN_PAGE_LOOKAHEAD_CRON,
      false,
      'ENABLE_OPEN_PAGE_LOOKAHEAD_CRON',
      configErrors,
    ),
    enableRefillCron: parseBoolStrict(
      env.ENABLE_REFILL_CRON,
      false,
      'ENABLE_REFILL_CRON',
      configErrors,
    ),
    refillMinLamports: parseSolToLamportsStrict(
      env.REFILL_MIN_SOL,
      0.08,
      'REFILL_MIN_SOL',
      configErrors,
    ),
    adminToken: env.ADMIN_TOKEN?.trim() || null,
    statsToken: env.STATS_TOKEN?.trim() || null,
    termsUrl: env.TERMS_URL?.trim() || null,
    policyUrl: env.POLICY_URL?.trim() || null,
    configErrors,
  }
}

function fromBase64Strict(b64: string): Uint8Array {
  const bin = atob(b64.trim())
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

function toBase64Local(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.byteLength; i++) bin += String.fromCharCode(bytes[i]!)
  return btoa(bin)
}

function decodeRelayerKeyString(raw: string): Uint8Array | null {
  const trimmed = raw.trim()
  if (!trimmed) return null
  // Canonical padded Base64: 44 chars ending with '=' (32-byte seed) or 88 chars ending with '==' (64-byte keypair).
  if (
    (trimmed.length === 44 && trimmed.endsWith('=')) ||
    (trimmed.length === 88 && trimmed.endsWith('=='))
  ) {
    if (!/^[A-Za-z0-9+/]+={1,2}$/.test(trimmed)) return null
    try {
      const bytes = fromBase64Strict(trimmed)
      if ((bytes.byteLength !== 32 && bytes.byteLength !== 64) || toBase64Local(bytes) !== trimmed) {
        return null
      }
      return bytes
    } catch {
      return null
    }
  }
  // Base58: strictly require a full 64-byte Ed25519 Solana keypair (Phantom / Solflare / Backpack export)
  // with a cryptographically matching 32-byte pubkey tail — NEVER accept 32-byte Base58 strings so an
  // accidentally pasted public Solana wallet address always fails closed!
  if (/^[1-9A-HJ-NP-Za-km-z]{80,92}$/.test(trimmed)) {
    try {
      const b58 = base58Decode(trimmed)
      if (b58.byteLength !== 64) return null
      const pub = ed25519.getPublicKey(b58.slice(0, 32))
      for (let i = 0; i < 32; i++) {
        if (pub[i] !== b58[32 + i]) return null
      }
      return b58
    } catch {
      return null
    }
  }
  return null
}

function isSolanaByteArray(val: unknown): val is number[] {
  return (
    Array.isArray(val) &&
    (val.length === 32 || val.length === 64) &&
    val.every((n) => typeof n === 'number' && Number.isInteger(n) && n >= 0 && n <= 255)
  )
}

function bytesToRelayerSigner(bytes: Uint8Array): RelayerSigner | null {
  if (bytes.byteLength !== 32 && bytes.byteLength !== 64) return null
  const secret32 = bytes.slice(0, 32)
  // Reject all-zero placeholder seeds (e.g. accidental template copy) so nobody funds a publicly known key!
  if (secret32.every((b) => b === 0)) return null
  const pubkey = ed25519.getPublicKey(secret32)
  if (bytes.byteLength === 64) {
    for (let i = 0; i < 32; i++) {
      if (pubkey[i] !== bytes[32 + i]) return null
    }
  }
  return { secret32, pubkey, pubkeyB58: base58Encode(pubkey) }
}

function parseRelayerSecrets(rawInput: string | undefined): {
  signers: RelayerSigner[]
  invalid: boolean
} {
  const raw = rawInput?.trim()
  if (!raw) return { signers: [], invalid: false }

  const signers: RelayerSigner[] = []
  const seen = new Set<string>()
  const pushBytes = (bytes: Uint8Array | null): boolean => {
    if (!bytes) return false
    const signer = bytesToRelayerSigner(bytes)
    if (!signer) return false
    if (!seen.has(signer.pubkeyB58)) {
      seen.add(signer.pubkeyB58)
      signers.push(signer)
    }
    return true
  }

  let parsed: unknown
  let parsedAsJson = false
  try {
    parsed = JSON.parse(raw)
    parsedAsJson = true
  } catch {
    parsedAsJson = false
  }

  if (parsedAsJson) {
    // Format 1: raw `solana-keygen` 32- or 64-byte JSON integer array (`[12, 34, ...]`)
    if (isSolanaByteArray(parsed)) {
      const ok = pushBytes(Uint8Array.from(parsed))
      return { signers, invalid: !ok }
    }
    // Format 2: JSON string containing a single base64 or base58 key
    if (typeof parsed === 'string') {
      const ok = pushBytes(decodeRelayerKeyString(parsed))
      return { signers, invalid: !ok }
    }
    // Format 3: JSON array of key strings (`["base64"|"base58", ...]`) or nested byte arrays (`[[...64...]]`)
    if (Array.isArray(parsed)) {
      if (parsed.length === 0) return { signers: [], invalid: false }
      let invalid = false
      for (const entry of parsed) {
        if (typeof entry === 'string') {
          if (!pushBytes(decodeRelayerKeyString(entry))) invalid = true
        } else if (isSolanaByteArray(entry)) {
          if (!pushBytes(Uint8Array.from(entry))) invalid = true
        } else {
          invalid = true
        }
      }
      return { signers, invalid: invalid || signers.length === 0 }
    }
    return { signers: [], invalid: true }
  }

  // Format 4: bare unquoted Base58 (Phantom/Solflare export) or Base64 key string
  const ok = pushBytes(decodeRelayerKeyString(raw))
  return { signers, invalid: !ok }
}

/**
 * Load all configured hot fee-payer signers from `RELAYER_SECRETS_JSON`.
 * Accepts:
 *  - JSON array of canonical padded Base64 keys (44-char 32-byte seed `=` or 88-char 64-byte keypair `==`) or full 64-byte Base58 keypairs (`["..."]`)
 *  - Raw `solana-keygen` 32- or 64-byte JSON integer array (`[12, 34, ...]`)
 *  - Bare Phantom / Solflare 64-byte Base58 keypair or canonical padded Base64 private key string
 * Strictly rejects 32-byte Base58 strings (prevents accidental public wallet address paste), unpadded Base64,
 * and all-zero seeds; always verifies the embedded 32-byte public key on 64-byte inputs.
 */
export function loadRelayerSigners(env: GatewayEnv): RelayerSigner[] {
  const parsed = parseRelayerSecrets(env.RELAYER_SECRETS_JSON)
  return parsed.invalid ? [] : parsed.signers
}

/** Load optional read-only Audren `FullViewingKey` (zero spend authority) for shielded X-Wing `cm2` transfer fee verification. */
export function loadRelayerFvk(env: GatewayEnv): RelayerFvkBundle | null {
  const raw = env.RELAYER_FVK_JSON?.trim()
  if (!raw) return null
  try {
    const obj = JSON.parse(raw) as Record<string, unknown>
    const spendPk = parseHexBytes(String(obj.spendPkHex ?? ''))
    const nk = parseHexBytes(String(obj.nkHex ?? ''))
    const xwingSeed = parseHexBytes(String(obj.xwingSeedHex ?? ''))
    if (
      !spendPk ||
      spendPk.byteLength !== 32 ||
      !nk ||
      nk.byteLength !== 32 ||
      !xwingSeed ||
      xwingSeed.byteLength !== 32
    ) {
      return null
    }
    frFromBeBytesStrict(spendPk)
    validateNk(nk)
    const xwingPk = xwingPublicKeyFromSeed(xwingSeed)
    const fvk: FullViewingKey = {
      spendPk,
      nk,
      xwingSeed,
    }
    const shieldedAddress = formatAudrenFullAddress(spendPk, xwingPk)
    const shortShieldedAddress = formatAudrenAddress(spendPk, computeKemKeyHash(xwingPk))
    return { fvk, shieldedAddress, shortShieldedAddress }
  } catch {
    return null
  }
}

function parseApiKeysStrict(rawInput: string | undefined, configErrors: string[]): ApiKeyEntry[] {
  const raw = rawInput?.trim()
  if (!raw) return []
  let parsed: unknown
  try {
    parsed = JSON.parse(raw)
  } catch {
    configErrors.push('Malformed API_KEYS_JSON')
    return []
  }
  if (!Array.isArray(parsed)) {
    configErrors.push('Malformed API_KEYS_JSON (expected JSON array of { keySha256Hex, callerId })')
    return []
  }
  const out: ApiKeyEntry[] = []
  for (let i = 0; i < parsed.length; i++) {
    const item = parsed[i]
    if (!item || typeof item !== 'object' || Array.isArray(item)) {
      configErrors.push(`Malformed API_KEYS_JSON[${i}] (expected JSON object)`)
      continue
    }
    const obj = item as Record<string, unknown>
    const hash = typeof obj.keySha256Hex === 'string' ? obj.keySha256Hex.trim().toLowerCase() : ''
    const callerId = typeof obj.callerId === 'string' ? obj.callerId.trim() : ''
    if (!/^[0-9a-f]{64}$/.test(hash) || !callerId) {
      configErrors.push(`Malformed API_KEYS_JSON[${i}] (expected 64-hex keySha256Hex and non-empty callerId)`)
      continue
    }
    if (obj.feeExempt !== undefined && typeof obj.feeExempt !== 'boolean') {
      configErrors.push(`Malformed API_KEYS_JSON[${i}].feeExempt (expected boolean)`)
      continue
    }
    const rateLimitErrStart = configErrors.length
    const rateLimitPerMin = parseStrictOptionalIntRange(
      obj.rateLimitPerMin,
      1,
      100_000,
      `API_KEYS_JSON[${i}].rateLimitPerMin`,
      configErrors,
    )
    if (configErrors.length > rateLimitErrStart) continue

    let feeOverride: CallerFeeOverride | undefined = undefined
    if (obj.feeOverride !== undefined) {
      if (!obj.feeOverride || typeof obj.feeOverride !== 'object' || Array.isArray(obj.feeOverride)) {
        configErrors.push(`Malformed API_KEYS_JSON[${i}].feeOverride (expected JSON object)`)
        continue
      }
      const fo = obj.feeOverride as Record<string, unknown>
      const foErrStart = configErrors.length
      const minFee = parseStrictOptionalBigIntNonNeg(
        fo.minFeeBaseUnits,
        `API_KEYS_JSON[${i}].feeOverride.minFeeBaseUnits`,
        configErrors,
      )
      const flatToll = parseStrictOptionalBigIntNonNeg(
        fo.flatTollBaseUnits,
        `API_KEYS_JSON[${i}].feeOverride.flatTollBaseUnits`,
        configErrors,
      )
      const bps = parseStrictOptionalIntRange(
        fo.bps,
        0,
        2_000,
        `API_KEYS_JSON[${i}].feeOverride.bps`,
        configErrors,
      )
      let maxFeeBps: number | null | undefined = undefined
      if (fo.maxFeeBps === null) {
        maxFeeBps = null
      } else if (fo.maxFeeBps !== undefined) {
        maxFeeBps = parseStrictOptionalIntRange(
          fo.maxFeeBps,
          1,
          5_000,
          `API_KEYS_JSON[${i}].feeOverride.maxFeeBps`,
          configErrors,
        )
      }
      const costMultiplierBps = parseStrictOptionalIntRange(
        fo.costMultiplierBps,
        10_000,
        1_000_000,
        `API_KEYS_JSON[${i}].feeOverride.costMultiplierBps`,
        configErrors,
      )
      if (bps !== undefined && maxFeeBps !== undefined && maxFeeBps !== null && bps > maxFeeBps) {
        configErrors.push(
          `API_KEYS_JSON[${i}].feeOverride has bps (${bps}) > maxFeeBps (${maxFeeBps})`,
        )
      }
      if (configErrors.length > foErrStart) continue
      feeOverride = {
        ...(minFee !== undefined ? { minFeeBaseUnits: minFee.toString() } : {}),
        ...(flatToll !== undefined ? { flatTollBaseUnits: flatToll.toString() } : {}),
        ...(bps !== undefined ? { bps } : {}),
        ...(maxFeeBps !== undefined ? { maxFeeBps } : {}),
        ...(costMultiplierBps !== undefined ? { costMultiplierBps } : {}),
      }
    }

    out.push({
      keySha256Hex: hash,
      callerId,
      feeExempt: obj.feeExempt === true,
      ...(rateLimitPerMin !== undefined ? { rateLimitPerMin } : {}),
      ...(feeOverride !== undefined ? { feeOverride } : {}),
    })
  }
  return out
}

export function loadApiKeys(env: GatewayEnv): ApiKeyEntry[] {
  return parseApiKeysStrict(env.API_KEYS_JSON, [])
}
