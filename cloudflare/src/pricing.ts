import { computeToken2022NetAmount, type Token2022TransferFee } from '@audren-xyz/sdk'
import { sha256 } from '@noble/hashes/sha2.js'
import type { GatewayConfig } from './config'
import { TOKEN_2022_PROGRAM_ID_STR, WSOL_MINT_STR, toHex, utf8 } from './solana/codec'
import type { LiveRentSchedule } from './solana/rpc'
import type { AudrenOpKind, CallerFeeOverride, FeeQuoteDraft } from './types'

export const QUOTE_TTL_SEC = 60

export function estimateAtaRentLamports(
  ataRent: bigint,
  tokenProgram: string | null | undefined,
  ataByteLen = 165,
): bigint {
  if (ataRent <= 0n) return 0n
  if (tokenProgram === TOKEN_2022_PROGRAM_ID_STR) {
    const len = Math.max(170, Math.trunc(ataByteLen))
    return (ataRent * BigInt(len + 128) + 292n) / 293n
  }
  const len = Math.max(165, Math.trunc(ataByteLen))
  return len === 165 ? ataRent : (ataRent * BigInt(len + 128) + 292n) / 293n
}

export function grossUpToken2022Amount(
  netRequired: bigint,
  fee: Token2022TransferFee | null | undefined,
  hops: 1 | 2 = 2,
): bigint {
  if (netRequired <= 0n) return 0n
  if (!fee || fee.bps <= 0n) return netRequired
  const hopMult = BigInt(hops)
  const effectiveBps = fee.bps * hopMult
  if (effectiveBps >= 10_000n) {
    return netRequired + hopMult * fee.maxFee
  }
  const denom = 10_000n - effectiveBps
  const byBps = (netRequired * 10_000n + denom - 1n) / denom
  const byCap = netRequired + hopMult * fee.maxFee
  let gross = byBps < byCap ? byBps : byCap
  const netAfter = (g: bigint): bigint => {
    const afterOne = computeToken2022NetAmount(g, fee)
    const singleFee = g > afterOne ? g - afterOne : 0n
    const totalFee = hops === 1 ? singleFee : singleFee * 2n
    return g > totalFee ? g - totalFee : 0n
  }
  for (let i = 0; i < 6 && netAfter(gross) < netRequired; i++) {
    gross += 1n
  }
  return gross
}

/**
 * Parse a positive decimal price string or finite JS number into an exact reduced-zero rational
 * `num / den` WITHOUT `toExponential(15)` truncation (Codex R4 L7). Accepts decimal literals
 * (e.g. `"1.0000000000000002"`) and scientific notation (e.g. `"1.25e-8"`).
 */
function positiveDecimalToRational(value: number | string): { num: bigint; den: bigint } | null {
  let raw: string
  if (typeof value === 'string') {
    raw = value.trim()
    if (!raw || raw.startsWith('-')) return null
    if (raw.startsWith('+')) raw = raw.slice(1)
  } else {
    if (!Number.isFinite(value) || value <= 0) return null
    // String(number) preserves all significant IEEE-754 decimal digits (up to 17), never truncating
    // the final digit like `toExponential(15)` does.
    raw = String(value)
  }
  const m = raw.match(/^(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/)
  if (!m) return null
  const intPart = m[1]!
  const fracPart = m[2] ?? ''
  const expPart = m[3] ? Number.parseInt(m[3], 10) : 0
  if (!Number.isSafeInteger(expPart) || Math.abs(expPart) > 400) return null
  const combined = `${intPart}${fracPart}`
  if (/^0+$/.test(combined)) return null
  const strippedTrailing = combined.replace(/0+$/, '')
  const trimmedZeros = combined.length - strippedTrailing.length
  const exp10 = expPart - fracPart.length + trimmedZeros
  const mantissa = BigInt(strippedTrailing)
  if (mantissa <= 0n) return null
  if (exp10 >= 0) {
    if (exp10 > 400) return null
    return { num: mantissa * 10n ** BigInt(exp10), den: 1n }
  }
  if (-exp10 > 400) return null
  return { num: mantissa, den: 10n ** BigInt(-exp10) }
}

export function lamportsToNetTokenUnits(params: {
  costLamports: bigint
  marginBps: number
  mint: string
  decimals: number
  solPriceUsd: number | string | null
  tokenPriceUsd: number | string | null
}): bigint | null {
  const { costLamports, marginBps, mint, decimals, solPriceUsd, tokenPriceUsd } = params
  const clampedMargin = BigInt(Math.max(10_000, Math.trunc(marginBps)))
  const requiredLamports = (costLamports * clampedMargin + 9_999n) / 10_000n
  if (mint === WSOL_MINT_STR) return requiredLamports
  if (solPriceUsd === null || tokenPriceUsd === null) return null
  if (!Number.isInteger(decimals) || decimals < 0 || decimals > 255) return null
  const solRat = positiveDecimalToRational(solPriceUsd)
  const tokRat = positiveDecimalToRational(tokenPriceUsd)
  if (!solRat || !tokRat) return null
  // Exact BigInt rational ceiling across full SPL 0..=255 decimal range (Codex M09 & R4 L7):
  // units = ceil(requiredLamports * solPriceUsd / (1e9 * tokenPriceUsd) * 10^decimals)
  const numerator = requiredLamports * solRat.num * tokRat.den * 10n ** BigInt(decimals)
  const denominator = 1_000_000_000n * solRat.den * tokRat.num
  if (denominator <= 0n) return null
  const units = (numerator + denominator - 1n) / denominator
  return units > 0n ? units : 1n
}

const PRICE_CACHE = new Map<string, { usd: string | null; fetchedAt: number }>()
const PRICE_TTL_MS = 60_000
const NEGATIVE_PRICE_TTL_MS = 15_000
const PRICE_CACHE_MAX = 512

function priceCacheScopePrefix(cfg: GatewayConfig): string {
  const keyScope = cfg.priceFeedApiKey
    ? `auth:${toHex(sha256(utf8(cfg.priceFeedApiKey))).slice(0, 16)}`
    : 'pub'
  return `${cfg.cluster}|${cfg.priceFeedUrl ?? ''}|${keyScope}|`
}

/**
 * Parse a JSON price-feed payload while preserving exact decimal tokens for `"usdPrice"` and
 * `"price"` numeric values so prices above IEEE-754 double precision (`100.000000000000001`)
 * feed losslessly into `positiveDecimalToRational` (Codex R5 L05).
 */
function parsePriceFeedJsonLossless(rawText: string): unknown {
  JSON.parse(rawText)
  let out = ''
  let i = 0
  const n = rawText.length
  while (i < n) {
    const ch = rawText[i]!
    if (ch === '"') {
      const start = i
      i++
      while (i < n) {
        const c = rawText[i]!
        if (c === '\\') {
          i += 2
        } else if (c === '"') {
          i++
          break
        } else {
          i++
        }
      }
      const keyToken = rawText.slice(start, i)
      out += keyToken
      let j = i
      while (j < n && (rawText[j] === ' ' || rawText[j] === '\t' || rawText[j] === '\n' || rawText[j] === '\r')) {
        j++
      }
      if (j < n && rawText[j] === ':') {
        const decodedKey = keyToken.includes('\\')
          ? (JSON.parse(keyToken) as string)
          : keyToken.slice(1, -1)
        if (decodedKey === 'usdPrice' || decodedKey === 'price') {
          j++
          while (j < n && (rawText[j] === ' ' || rawText[j] === '\t' || rawText[j] === '\n' || rawText[j] === '\r')) {
            j++
          }
          const numStart = j
          const first = rawText[numStart]
          if (first !== undefined && (first === '-' || (first >= '0' && first <= '9'))) {
            while (
              j < n &&
              ((rawText[j]! >= '0' && rawText[j]! <= '9') ||
                rawText[j] === '.' ||
                rawText[j] === 'e' ||
                rawText[j] === 'E' ||
                rawText[j] === '+' ||
                rawText[j] === '-')
            ) {
              j++
            }
            out += rawText.slice(i, numStart) + '"' + rawText.slice(numStart, j) + '"'
            i = j
          }
        }
      }
    } else {
      out += ch
      i++
    }
  }
  return JSON.parse(out)
}

export async function fetchOptInMintPricesUsd(
  cfg: GatewayConfig,
  mints: string[],
): Promise<Record<string, string>> {
  const out: Record<string, string> = {}
  if (!cfg.priceFeedUrl || mints.length === 0) return out
  const now = Date.now()
  const scopePrefix = priceCacheScopePrefix(cfg)
  const missing: string[] = []
  for (const m of mints) {
    const cacheKey = `${scopePrefix}${m}`
    const cached = PRICE_CACHE.get(cacheKey)
    const ttl = cached?.usd === null ? NEGATIVE_PRICE_TTL_MS : PRICE_TTL_MS
    if (cached && now - cached.fetchedAt < ttl) {
      if (cached.usd !== null) out[m] = cached.usd
    } else {
      if (cached) PRICE_CACHE.delete(cacheKey)
      if (!missing.includes(m)) missing.push(m)
    }
  }
  if (missing.length === 0) return out

  try {
    const headers: Record<string, string> = {
      accept: 'application/json',
      ...(cfg.priceFeedApiKey ? { 'x-api-key': cfg.priceFeedApiKey } : {}),
    }
    const sep = cfg.priceFeedUrl.includes('?') ? '&' : '?'
    const res = await fetch(
      `${cfg.priceFeedUrl}${sep}ids=${encodeURIComponent(missing.join(','))}`,
      { headers, redirect: 'manual', signal: AbortSignal.timeout(4_000) },
    )
    if (!res.ok) {
      await res.body?.cancel?.().catch(() => {})
      return out
    }
    const rawText = await res.text()
    const body = parsePriceFeedJsonLossless(rawText) as Record<
      string,
      { usdPrice?: number | string; price?: string | number }
    >
    const map =
      (body as { data?: Record<string, { usdPrice?: number | string; price?: string | number }> }).data ?? body
    for (const m of missing) {
      const cacheKey = `${scopePrefix}${m}`
      const entry = map[m]
      const rawVal = entry?.usdPrice ?? entry?.price
      const strVal =
        typeof rawVal === 'string'
          ? rawVal.trim()
          : typeof rawVal === 'number' && Number.isFinite(rawVal) && rawVal > 0
            ? String(rawVal)
            : null
      if (PRICE_CACHE.size >= PRICE_CACHE_MAX) {
        const oldest = PRICE_CACHE.keys().next().value
        if (oldest !== undefined) PRICE_CACHE.delete(oldest)
      }
      if (strVal !== null && positiveDecimalToRational(strVal) !== null) {
        out[m] = strVal
        PRICE_CACHE.set(cacheKey, { usd: strVal, fetchedAt: now })
      } else {
        PRICE_CACHE.set(cacheKey, { usd: null, fetchedAt: now })
      }
    }
  } catch {
    // Price feed optional — fail gracefully to static schedule / WSOL 1:1
  }
  return out
}

export interface EffectiveMintFeeRules {
  minFeeBaseUnits: bigint
  flatTollBaseUnits: bigint
  bps: number
  maxFeeBps: number | null
  costMultiplierBps: number
  perMissingAtaBaseUnits: bigint
}

function parseOverrideBigInt(raw: string | undefined): bigint | undefined {
  if (!raw || !/^\d+$/.test(raw.trim())) return undefined
  return BigInt(raw.trim())
}

/**
 * Resolve effective per-mint + per-op fee parameters with strict precedence:
 *   mint top-level defaults <- ops[op] override <- onRequest caller feeOverride
 */
export function resolveEffectiveMintFeeRules(
  cfg: GatewayConfig,
  mint: string,
  op: AudrenOpKind,
  callerOverride: CallerFeeOverride | null,
): EffectiveMintFeeRules {
  const entry = cfg.feeSchedule.get(mint)
  const opOv = entry?.ops[op]
  const baseMin = opOv?.minFeeBaseUnits ?? entry?.minFeeBaseUnits ?? 0n
  const baseToll = opOv?.flatTollBaseUnits ?? entry?.flatTollBaseUnits ?? 0n
  const baseBps = opOv?.bps ?? entry?.bps ?? 0
  const baseMaxBps =
    opOv && 'maxFeeBps' in opOv ? (opOv.maxFeeBps ?? null) : (entry?.maxFeeBps ?? null)
  const baseMult = opOv?.costMultiplierBps ?? entry?.costMultiplierBps ?? cfg.selfPayMarginBps
  const perMissingAta = entry?.perMissingAtaBaseUnits ?? 0n

  const resolvedMaxBps =
    callerOverride && 'maxFeeBps' in callerOverride
      ? callerOverride.maxFeeBps === null
        ? null
        : typeof callerOverride.maxFeeBps === 'number' && Number.isFinite(callerOverride.maxFeeBps)
          ? Math.min(5_000, Math.max(1, Math.trunc(callerOverride.maxFeeBps)))
          : baseMaxBps
      : baseMaxBps
  const rawBps =
    typeof callerOverride?.bps === 'number' && Number.isFinite(callerOverride.bps)
      ? Math.min(2_000, Math.max(0, Math.trunc(callerOverride.bps)))
      : baseBps
  const resolvedBps = resolvedMaxBps !== null ? Math.min(rawBps, resolvedMaxBps) : rawBps

  return {
    minFeeBaseUnits: parseOverrideBigInt(callerOverride?.minFeeBaseUnits) ?? baseMin,
    flatTollBaseUnits: parseOverrideBigInt(callerOverride?.flatTollBaseUnits) ?? baseToll,
    bps: resolvedBps,
    maxFeeBps: resolvedMaxBps,
    costMultiplierBps:
      typeof callerOverride?.costMultiplierBps === 'number' &&
      Number.isFinite(callerOverride.costMultiplierBps)
        ? Math.max(10_000, Math.trunc(callerOverride.costMultiplierBps))
        : baseMult,
    perMissingAtaBaseUnits: perMissingAta,
  }
}

export function estimateTxCostLamports(params: {
  rentSchedule: LiveRentSchedule
  op: AudrenOpKind
  omitNf1: boolean
  outputCount: number
  kemCount?: number
  missingAtaCount: number
  extraAtaRentLamports?: bigint
  feeAtaRentLamports?: bigint
  needsFeeAtaSetup: boolean
}): bigint {
  const nfCount = BigInt(params.omitNf1 ? 1 : 2)
  const outCount = BigInt(
    Math.max(0, Math.min(params.op === 'exec_escrow' ? 4 : 3, Math.trunc(params.outputCount))),
  )
  const kemCount = BigInt(Math.max(0, Math.min(2, Math.trunc(params.kemCount ?? 0))))
  const baseRent =
    nfCount *
      (params.rentSchedule.nullifierRentLamports + params.rentSchedule.nfPageRentPerNfLamports) +
    outCount * params.rentSchedule.noteRentPerLeafLamports +
    kemCount * params.rentSchedule.kemRentPerCapsuleLamports +
    20_000n
  const extraAtas =
    params.extraAtaRentLamports !== undefined
      ? params.extraAtaRentLamports
      : BigInt(Math.max(0, Math.min(5, Math.trunc(params.missingAtaCount)))) *
        params.rentSchedule.ataRentLamports
  const feeAta = params.needsFeeAtaSetup
    ? (params.feeAtaRentLamports ?? params.rentSchedule.ataRentLamports)
    : 0n
  return baseRent + extraAtas + feeAta
}

export interface ComputedFeeDraftResult {
  ok: true
  draft: FeeQuoteDraft
  minFlatFeeUnits: bigint
}

export interface FeeDraftRejected {
  ok: false
  status: 400 | 402 | 500 | 503
  code: 'AMOUNT_TOO_SMALL' | 'FEE_REQUIRED' | 'FEE_OVERFLOW' | 'PRICE_FEED_UNAVAILABLE'
  error: string
}

/**
 * Compute exact ceiling-rounded required net fee units across all 4 commercial models
 * (`free`, `offchain`, `onchain`, `hybrid`), respecting `costMultiplierBps`, `flatTollBaseUnits`,
 * `maxFeeBps`, and `transfer` amount-privacy invariants.
 */
/**
 * Return true iff `mint` is accepted AND has an active self-pay pricing path for `op`
 * (either WSOL, a live USD price feed, or a positive effective static floor for that operation).
 */
export function isMintSelfPayEligibleForOp(
  cfg: GatewayConfig,
  mint: string,
  op: AudrenOpKind,
  callerOverride?: CallerFeeOverride | null,
): boolean {
  if (!mint || !cfg.acceptedFeeMints.has(mint)) return false
  if (mint === WSOL_MINT_STR || cfg.priceFeedUrl !== null) return true
  const rules = resolveEffectiveMintFeeRules(cfg, mint, op, callerOverride ?? null)
  return rules.minFeeBaseUnits > 0n
}

export function computeFeeQuoteDraft(params: {
  cfg: GatewayConfig
  op: AudrenOpKind
  feeMint: string
  feeDecimals: number
  basisAmount: bigint | null
  estimatedCostLamports: bigint
  missingAtaCount: number
  /** Number of Audren instructions in this submission (1..4); scales commercial per-tx floors/tolls. */
  instructionCount?: number
  feeExempt: boolean
  mintSafeForSelfPay: boolean
  hasShieldedFvk: boolean
  callerOverride: CallerFeeOverride | null
  solPriceUsd: number | string | null
  feeTokenPriceUsd: number | string | null
  /** True when the operation requires creating a withdraw recipient ATA (anti-siphon self-pay required). */
  requiresWithdrawRecipientAta?: boolean
  /** True at submit time to apply 10% downward dynamic fee/rent jitter tolerance. */
  applySubmitJitterTolerance?: boolean
  /**
   * True when custom `onQuoteFee` hooks are registered so affordability / `maxFeeBps` checks
   * run post-hook (after toll waivers / tier discounts) on both `/v1/fee-quote` and `/v1/relay/submit`.
   */
  deferAffordabilityCheck?: boolean
}): ComputedFeeDraftResult | FeeDraftRejected {
  const {
    cfg,
    op,
    feeMint,
    feeDecimals,
    basisAmount,
    estimatedCostLamports,
    missingAtaCount,
    instructionCount = 1,
    feeExempt,
    mintSafeForSelfPay,
    hasShieldedFvk,
    callerOverride,
    solPriceUsd,
    feeTokenPriceUsd,
    requiresWithdrawRecipientAta = false,
    applySubmitJitterTolerance = false,
  } = params

  if (feeExempt) {
    if (requiresWithdrawRecipientAta) {
      return {
        ok: false,
        status: 402,
        code: 'FEE_REQUIRED',
        error: 'Creating a withdraw recipient ATA requires verified on-chain self-pay fee coverage.',
      }
    }
    return {
      ok: true,
      minFlatFeeUnits: 0n,
      draft: {
        billingMode: 'sponsored',
        requiredNetUnits: 0n,
        minFlatFeeUnits: 0n,
        feeBps: 0,
        flatTollUnits: 0n,
        maxFeeBps: null,
        subsidyKind: 'none',
        reason: 'Authenticated caller is fee-exempt under operator policy.',
      },
    }
  }

  if (cfg.feeModel === 'free' || cfg.feeModel === 'offchain') {
    if (requiresWithdrawRecipientAta) {
      return {
        ok: false,
        status: 402,
        code: 'FEE_REQUIRED',
        error: 'Creating a withdraw recipient ATA requires verified on-chain self-pay fee coverage.',
      }
    }
    return {
      ok: true,
      minFlatFeeUnits: 0n,
      draft: {
        billingMode: 'sponsored',
        requiredNetUnits: 0n,
        minFlatFeeUnits: 0n,
        feeBps: 0,
        flatTollUnits: 0n,
        maxFeeBps: null,
        subsidyKind: 'none',
        reason:
          cfg.feeModel === 'offchain'
            ? 'Transaction fees and rent covered via off-chain account billing.'
            : 'Gateway sponsors transaction fees, priority fees, and rent under rate limits.',
      },
    }
  }

  // Private transfers without FVK: only sponsored in hybrid mode when onboarding subsidy is enabled
  if (op === 'transfer' && !hasShieldedFvk) {
    if (cfg.feeModel === 'hybrid' && cfg.allowPublicOnboardingSubsidy) {
      return {
        ok: true,
        minFlatFeeUnits: 0n,
        draft: {
          billingMode: 'sponsored',
          requiredNetUnits: 0n,
          minFlatFeeUnits: 0n,
          feeBps: 0,
          flatTollUnits: 0n,
          maxFeeBps: null,
          subsidyKind: 'onboarding',
          reason: 'Private transfer sponsored under onboarding rate limits.',
        },
      }
    }
    return {
      ok: false,
      status: 402,
      code: 'FEE_REQUIRED',
      error: 'Gateway does not accept shielded cm2 transfer fees without a configured FVK.',
    }
  }

  const rules = resolveEffectiveMintFeeRules(cfg, feeMint, op, callerOverride)
  if (!isMintSelfPayEligibleForOp(cfg, feeMint, op, callerOverride) || !mintSafeForSelfPay) {
    if (cfg.feeModel === 'hybrid' && op === 'transfer' && cfg.allowPublicOnboardingSubsidy) {
      return {
        ok: true,
        minFlatFeeUnits: 0n,
        draft: {
          billingMode: 'sponsored',
          requiredNetUnits: 0n,
          minFlatFeeUnits: 0n,
          feeBps: 0,
          flatTollUnits: 0n,
          maxFeeBps: null,
          subsidyKind: 'onboarding',
          reason: 'Private transfer eligible for bounded onboarding sponsorship.',
        },
      }
    }
    return {
      ok: false,
      status: 402,
      code: 'FEE_REQUIRED',
      error: 'Mint is not eligible for on-chain self-pay fee settlement on this gateway.',
    }
  }

  // Allow submit-time quote jitter tolerance without EVER dropping below 1.00x (10_000 bps)
  // break-even of actual on-chain SOL outflow (prevents guaranteed net SOL drain).
  const effectiveMarginBps = applySubmitJitterTolerance
    ? Math.max(10_000, Math.floor((rules.costMultiplierBps * 90) / 100))
    : rules.costMultiplierBps

  const bps = op === 'transfer' ? 0 : rules.bps
  const bpsFee =
    op === 'transfer' || !basisAmount || basisAmount <= 0n || bps <= 0
      ? 0n
      : (basisAmount * BigInt(bps)) / 10_000n

  const batchScale = BigInt(Math.max(1, Math.min(4, Math.trunc(instructionCount))))
  const scaledMinFee = rules.minFeeBaseUnits * batchScale
  const scaledFlatToll = rules.flatTollBaseUnits * batchScale

  let baseFloor: bigint
  if (feeMint === WSOL_MINT_STR) {
    const costFloor =
      (estimatedCostLamports * BigInt(effectiveMarginBps) + 9_999n) / 10_000n
    baseFloor = scaledMinFee > costFloor ? scaledMinFee : costFloor
  } else {
    const staticFloor =
      scaledMinFee +
      BigInt(Math.max(0, missingAtaCount)) * rules.perMissingAtaBaseUnits
    const dynamicFloor = lamportsToNetTokenUnits({
      costLamports: estimatedCostLamports,
      marginBps: effectiveMarginBps,
      mint: feeMint,
      decimals: feeDecimals,
      solPriceUsd,
      tokenPriceUsd: feeTokenPriceUsd,
    })
    if (dynamicFloor === null) {
      // Fail closed if non-WSOL mint has zero static floor OR heavy rent outflow during price feed outage
      if (staticFloor <= 0n) {
        return {
          ok: false,
          status: 503,
          code: 'PRICE_FEED_UNAVAILABLE',
          error: 'Unable to price non-WSOL self-pay fee without a live price feed or non-zero static floor.',
        }
      }
      if (estimatedCostLamports > 10_000_000n) {
        return {
          ok: false,
          status: 503,
          code: 'PRICE_FEED_UNAVAILABLE',
          error: 'High-rent transaction requires live price feed or WSOL fee settlement.',
        }
      }
      baseFloor = staticFloor
    } else {
      baseFloor = dynamicFloor > staticFloor ? dynamicFloor : staticFloor
    }
  }

  const U64_MAX = 0xffff_ffff_ffff_ffffn
  const minFlatFeeUnits = baseFloor + scaledFlatToll
  const coreRequired = bpsFee > baseFloor ? bpsFee : baseFloor
  const requiredNetUnits = coreRequired + scaledFlatToll
  if (minFlatFeeUnits > U64_MAX || requiredNetUnits > U64_MAX || scaledFlatToll > U64_MAX) {
    return {
      ok: false,
      status: 500,
      code: 'FEE_OVERFLOW',
      error: 'Calculated fee exceeds protocol u64 maximum.',
    }
  }

  if (!params.deferAffordabilityCheck && op !== 'transfer' && basisAmount !== null && basisAmount > 0n) {
    const exceedsMaxFeeBps =
      rules.maxFeeBps !== null &&
      requiredNetUnits > (basisAmount * BigInt(rules.maxFeeBps)) / 10_000n
    const exceedsBasisAmount = requiredNetUnits >= basisAmount
    if (exceedsMaxFeeBps || exceedsBasisAmount) {
      if (cfg.feeModel === 'hybrid' && cfg.allowMicroSubsidy && !requiresWithdrawRecipientAta) {
        return {
          ok: true,
          minFlatFeeUnits,
          draft: {
            billingMode: 'sponsored',
            requiredNetUnits: 0n,
            minFlatFeeUnits,
            feeBps: 0,
            flatTollUnits: 0n,
            maxFeeBps: rules.maxFeeBps,
            subsidyKind: 'micro',
            reason: 'Small amount sponsored under micro-subsidy rate limits.',
          },
        }
      }
      return {
        ok: false,
        status: 400,
        code: 'AMOUNT_TOO_SMALL',
        error: exceedsMaxFeeBps
          ? `Amount is too small to satisfy fee floor under maxFeeBps (${rules.maxFeeBps}).`
          : 'Amount is too small to cover the minimum on-chain fee.',
      }
    }
  }

  return {
    ok: true,
    minFlatFeeUnits,
    draft: {
      billingMode: 'self_paying',
      requiredNetUnits,
      minFlatFeeUnits,
      feeBps: bps,
      flatTollUnits: scaledFlatToll,
      maxFeeBps: rules.maxFeeBps,
      subsidyKind: 'none',
      reason:
        bps > 0
          ? `Self-paying ${(bps / 100).toFixed(2)}% operator fee covers Solana transaction fees, priority fees, and rent.`
          : 'Self-paying flat fee covers Solana transaction fees, priority fees, and rent.',
    },
  }
}
