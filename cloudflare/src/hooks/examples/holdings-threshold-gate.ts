import {
  AUDREN_PROGRAM_ID,
  AudrenBalanceProofError,
  BALANCE_PROOF_HTTP_HEADER,
  decodeBalanceProofHeader,
  deriveBalanceProofRpcAccounts,
  deriveGatewayHoldingsChallenge,
  fetchMultipleAccountsRpc,
  toPubkeyBytes,
  validateVerifierDomain,
  verifyBalanceProofOnChainState,
  verifyThresholdBalanceProofCrypto,
  type ThresholdBalanceProof,
} from '@audren-xyz/sdk'
import { sha256 } from '@noble/hashes/sha2.js'
import { isAllowedRpcUrl } from '../../config'
import { normalizeClientIpForRateLimit } from '../../guard-core'
import { toHex, utf8 } from '../../solana/codec'
import type {
  CallerFeeOverride,
  GatewayHooks,
  GatewayRequestContext,
  HookDecision,
} from '../../types'

export const BALANCE_PROOF_CHALLENGE_HTTP_HEADER = 'X-Audren-Holdings-Challenge'

export interface OwnedRpcAccountEntry {
  owner: string
  data: Uint8Array
}

export { deriveGatewayHoldingsChallenge }

// Lazily initialized isolate-local salt for pre-pairing IP DoS throttling only (never used for cross-isolate rateLimitKey).
// Initialized inside request execution (Cloudflare Workers forbids crypto.getRandomValues at module scope).
let isolateThrottleSalt: Uint8Array | null = null

function getIsolateThrottleSalt(): Uint8Array {
  if (!isolateThrottleSalt) {
    isolateThrottleSalt = crypto.getRandomValues(new Uint8Array(32))
  }
  return isolateThrottleSalt
}

function hashIpForLocalThrottle(clientIp: string): string {
  const salt = getIsolateThrottleSalt()
  const ipBytes = utf8(normalizeClientIpForRateLimit(clientIp || 'unknown'))
  const preimage = new Uint8Array(salt.byteLength + ipBytes.byteLength)
  preimage.set(salt, 0)
  preimage.set(ipBytes, salt.byteLength)
  return toHex(sha256(preimage)).slice(0, 16)
}

const ZERO_NF_HEX = '00'.repeat(32)

/**
 * Derive a deterministic, cross-isolate, zero-IP-PII rate-limit key bound to the proof's sorted
 * non-zero nullifier set. Distinct holders never collide across distinct notes, while sharing a
 * single proof across arbitrary botnet IPs maps into ONE shared rate-limit bucket across all PoPs.
 */
function proofBoundRateLimitKey(tierLabel: string, proof: ThresholdBalanceProof): string {
  const nfs: string[] = []
  for (const sub of proof.proofs) {
    if (!Array.isArray(sub.nullifiersHex)) continue
    for (const raw of sub.nullifiersHex) {
      if (typeof raw !== 'string') continue
      const norm = raw.trim().replace(/^0x/i, '').toLowerCase()
      if (norm.length === 64 && norm !== ZERO_NF_HEX) {
        nfs.push(norm)
      }
    }
  }
  nfs.sort()
  const preimage = utf8(`audren-gateway/v1/holdings-rl|${tierLabel}|${nfs.join(',')}`)
  return `holdings:${tierLabel}:${toHex(sha256(preimage)).slice(0, 24)}`
}

export interface HoldingsThresholdGateOptions {
  /** Required shielded asset mint (Base58, e.g. WSOL or USDC). */
  mint: string
  /**
   * Required minimum unspent shielded holdings in atomic base units:
   *   - `1n` -> disclosed-mint ownership (*"holds non-zero balance of disclosed `mint`, exact balance hidden"*)
   *   - `20_000_000_000n` -> `>= 20 SOL`
   *   - `300_000_000n` -> `>= 300 USDC`
   */
  minThreshold: bigint
  /** Exact verifier domain bound into the proof `ctx_hash` (e.g. `"gateway.myapp.com"`). */
  verifierDomain: string
  /**
   * Policy mode:
   *   - `'sponsor_if_proven'` (default): optional proof header grants VIP benefits (`feeExempt` / `feeOverride` / tier); requests without the header fall through to the normal fee schedule.
   *   - `'require_proof'`: rejects requests missing a valid live proof with `403 HOLDINGS_PROOF_REQUIRED`.
   */
  mode?: 'sponsor_if_proven' | 'require_proof'
  /** Grant `feeExempt: true` to verified holders (default `true` for `'sponsor_if_proven'`, `false` for `'require_proof'`). */
  grantFeeExempt?: boolean
  /** Optional discounted fee schedule when `grantFeeExempt` is `false`. */
  feeOverride?: CallerFeeOverride
  /** Optional elevated per-minute rate limit per proof nullifier set (default `30` / min). */
  rateLimitPerMin?: number
  /** Maximum sub-proofs accepted per Mode 3 header before invoking BLS12-381 pairings (default `4`, max `8`). */
  maxSubProofs?: number
  /**
   * Maximum pure-JS BLS12-381 pairing verification attempts per IP per 60s window before returning
   * `429 RATE_LIMITED` (default `Math.max(60, rateLimitPerMin * 2)`; pass `0` to disable local pre-pairing throttle).
   */
  maxVerifyAttemptsPerIpPerMin?: number
  /**
   * Optional maximum allowed proof lifetime in seconds (`expiresAtUnix - nowUnix <= maxProofAgeSec`).
   * Useful with custom non-bucketed `expectedChallenge` callbacks to bound far-future expiry timestamps.
   */
  maxProofAgeSec?: number | null
  /** Metadata tier label written to `ctx.metadata.holdingsTier` (default `'verified_holder'`). */
  tierLabel?: string
  /**
   * Maximum simulated Solana cost in lamports covered when `grantFeeExempt` is enabled
   * (default `15_000_000n` = 0.015 SOL, preventing fee-exempt rent-arbitrage bursts).
   */
  maxSimulatedCostLamports?: bigint
  /**
   * Optional custom challenge resolver. When omitted, accepts stateless deterministic challenges for
   * both `currentBucket` and `currentBucket - 1n` using `deriveGatewayHoldingsChallenge`.
   */
  expectedChallenge?: (
    ctx: GatewayRequestContext,
  ) =>
    | Promise<Uint8Array | string | readonly (Uint8Array | string)[]>
    | Uint8Array
    | string
    | readonly (Uint8Array | string)[]
  /** Rotating bucket window in seconds for stateless challenges (default `3600` = 1 hour, min `60`). */
  challengeBucketSec?: number
  /** Require a non-zero `expiresAtUnix` on submitted proofs (default `true`). */
  requireExpiry?: boolean
  /** Expected Audren pool ID (default `0`). */
  poolId?: number
  /** Expected Audren program ID (defaults to `ctx.env.PROGRAM_ID ?? AUDREN_PROGRAM_ID`). */
  programId?: string
  /** RPC commitment used for `GlobalRootHistory`, `RootCheckpoint`, & `NullifierPDA` live checks (default `'finalized'` to protect against short-fork confirmation rollbacks). */
  commitment?: 'confirmed' | 'finalized'
  /** Optional maximum root age in slots (evaluated against live Solana `context.slot` when using `rpcUrl` or `fetchMultipleAccountsWithContext`). */
  maxRootAgeSlots?: bigint | number
  /** Routes evaluated by this hook (defaults to `['fee-quote', 'submit']` when pricing benefits apply, or `['submit']` otherwise). */
  protectedRoutes?: readonly GatewayRequestContext['route'][]
  /** Optional Solana RPC URL override (defaults to `ctx.env.RPC_URL`). */
  rpcUrl?: string
  /** Recommended custom `getMultipleAccounts` fetcher returning `{ contextSlot, accounts }` with strict `owner` metadata so `maxRootAgeSlots` uses live Solana chain head (`context.slot`). */
  fetchMultipleAccountsWithContext?: (
    addresses: readonly string[],
    commitment: 'confirmed' | 'finalized',
  ) => Promise<{ contextSlot: bigint | number; accounts: Array<OwnedRpcAccountEntry | null> }>
  /** Custom `getMultipleAccounts` fetcher returning `{ owner, data } | null` per address. */
  fetchMultipleAccountsWithOwner?: (
    addresses: readonly string[],
    commitment: 'confirmed' | 'finalized',
  ) => Promise<Array<OwnedRpcAccountEntry | null>>
  /** Optional low-level pre-filtered `getMultipleAccounts` batch fetcher (must filter by `owner === programId`). */
  fetchMultipleAccounts?: (
    addresses: readonly string[],
    commitment: 'confirmed' | 'finalized',
  ) => Promise<Array<Uint8Array | null>>
  /** Optional wall-clock override in Unix seconds (for deterministic testing). */
  nowUnix?: () => number
}

/**
 * Example `onRequest` + `onBeforeBroadcast` recipe: Mode 3 Live ZK Proof of Holdings & Threshold Gate.
 *
 * Verifies an Audren `audren-balance-proof/v2` proof sent in the `X-Audren-Holdings-Proof` HTTP header
 * using pure-JS `@noble/curves/bls12-381` pairing verification (ZERO WASM, ZERO proving key)
 * plus a single batched `getMultipleAccounts` RPC call confirming both `GlobalRootHistory`
 * (or optional `RootCheckpoint` / `ArchiveRoot 0x19`) membership and live `NullifierPDA` unspentness.
 *
 * Gateways registering this hook automatically include `"x-audren-holdings-proof"` in CORS
 * `Access-Control-Allow-Headers` on `OPTIONS` preflight and HTTP responses (and operators may also
 * list it explicitly in `CORS_EXTRA_ALLOW_HEADERS`).
 *
 * Privacy boundary: live unspentness verification checks each backing note's `NullifierPDA` on
 * Solana, so the Gateway learns the backing note nullifier(s) and can observe when that specific
 * note is later spent on-chain (or correlate proofs generated from the same unspent note across
 * colluding verifiers). Users who want to isolate future spends can rotate the note via a private
 * `Transact` self-transfer.
 *
 * Register in `src/hooks/index.ts`:
 * ```ts
 * export const CUSTOM_HOOKS = [
 *   createHoldingsThresholdGateHook({
 *     mint: WSOL_MINT,
 *     minThreshold: 20_000_000_000n, // >= 20 SOL shielded
 *     verifierDomain: 'gateway.myapp.com',
 *     mode: 'sponsor_if_proven',
 *   }),
 * ]
 * ```
 */
export function createHoldingsThresholdGateHook(
  options: HoldingsThresholdGateOptions,
): GatewayHooks {
  const mintTrimmed = typeof options.mint === 'string' ? options.mint.trim() : ''
  const domainTrimmed =
    typeof options.verifierDomain === 'string' ? options.verifierDomain.trim() : ''
  if (!mintTrimmed || !domainTrimmed) {
    throw new RangeError('HoldingsThresholdGateOptions requires non-empty mint and verifierDomain')
  }
  try {
    toPubkeyBytes(mintTrimmed)
  } catch {
    throw new RangeError(`HoldingsThresholdGateOptions.mint is not a valid Solana base58 pubkey: "${mintTrimmed}"`)
  }
  if (/:\/\/|\//.test(domainTrimmed)) {
    throw new RangeError(
      `HoldingsThresholdGateOptions.verifierDomain must be a bare hostname without protocol or path (e.g. "gateway.myapp.com"), got "${domainTrimmed}"`,
    )
  }
  try {
    validateVerifierDomain(domainTrimmed)
  } catch (err) {
    throw new RangeError(
      `HoldingsThresholdGateOptions.verifierDomain is invalid: ${err instanceof Error ? err.message : String(err)}`,
    )
  }
  if (
    typeof options.minThreshold !== 'bigint' ||
    options.minThreshold < 1n ||
    options.minThreshold > 0xffff_ffff_ffff_ffffn
  ) {
    throw new RangeError(
      'HoldingsThresholdGateOptions.minThreshold must be a bigint in 1n..=u64::MAX',
    )
  }

  const mode = options.mode ?? 'sponsor_if_proven'
  if (mode !== 'sponsor_if_proven' && mode !== 'require_proof') {
    throw new RangeError(
      `HoldingsThresholdGateOptions.mode must be "sponsor_if_proven" or "require_proof", got "${String(mode)}"`,
    )
  }
  const poolId = options.poolId ?? 0
  if (!Number.isInteger(poolId) || poolId < 0 || poolId > 0xffff_ffff) {
    throw new RangeError(
      `HoldingsThresholdGateOptions.poolId must be an integer u32, got ${String(options.poolId)}`,
    )
  }
  const programIdOverride = options.programId?.trim()
  if (programIdOverride !== undefined && programIdOverride.length > 0) {
    try {
      toPubkeyBytes(programIdOverride)
    } catch {
      throw new RangeError(
        `HoldingsThresholdGateOptions.programId is not a valid Solana base58 pubkey: "${programIdOverride}"`,
      )
    }
  }
  const commitment = options.commitment ?? 'finalized'
  if (commitment !== 'confirmed' && commitment !== 'finalized') {
    throw new RangeError(
      `HoldingsThresholdGateOptions.commitment must be "confirmed" or "finalized", got "${String(commitment)}"`,
    )
  }
  if (options.maxRootAgeSlots !== undefined) {
    const okAge =
      (typeof options.maxRootAgeSlots === 'bigint' &&
        options.maxRootAgeSlots >= 0n &&
        options.maxRootAgeSlots <= 0xffff_ffff_ffff_ffffn) ||
      (typeof options.maxRootAgeSlots === 'number' &&
        Number.isSafeInteger(options.maxRootAgeSlots) &&
        options.maxRootAgeSlots >= 0)
    if (!okAge) {
      throw new RangeError(
        `HoldingsThresholdGateOptions.maxRootAgeSlots must be a non-negative integer/bigint within u64::MAX`,
      )
    }
    if (
      !options.fetchMultipleAccountsWithContext &&
      (options.fetchMultipleAccountsWithOwner || options.fetchMultipleAccounts)
    ) {
      throw new RangeError(
        'HoldingsThresholdGateOptions.maxRootAgeSlots requires rpcUrl or fetchMultipleAccountsWithContext (custom fetchMultipleAccounts / fetchMultipleAccountsWithOwner lacks Solana context.slot metadata)',
      )
    }
  }
  if (
    options.maxSimulatedCostLamports !== undefined &&
    (typeof options.maxSimulatedCostLamports !== 'bigint' || options.maxSimulatedCostLamports < 0n)
  ) {
    throw new RangeError(
      'HoldingsThresholdGateOptions.maxSimulatedCostLamports must be a non-negative bigint',
    )
  }
  if (
    options.rateLimitPerMin !== undefined &&
    (!Number.isInteger(options.rateLimitPerMin) || options.rateLimitPerMin < 1)
  ) {
    throw new RangeError(
      `HoldingsThresholdGateOptions.rateLimitPerMin must be a positive integer, got ${String(options.rateLimitPerMin)}`,
    )
  }
  const maxSubProofs = options.maxSubProofs ?? 4
  if (!Number.isInteger(maxSubProofs) || maxSubProofs < 1 || maxSubProofs > 8) {
    throw new RangeError(
      `HoldingsThresholdGateOptions.maxSubProofs must be an integer in 1..=8, got ${String(options.maxSubProofs)}`,
    )
  }
  const effectiveRateLimitPerMin = options.rateLimitPerMin ?? 30
  const maxVerifyAttemptsPerIpPerMin =
    options.maxVerifyAttemptsPerIpPerMin ?? Math.max(60, effectiveRateLimitPerMin * 2)
  if (
    options.maxVerifyAttemptsPerIpPerMin !== undefined &&
    (!Number.isSafeInteger(maxVerifyAttemptsPerIpPerMin) || maxVerifyAttemptsPerIpPerMin < 0)
  ) {
    throw new RangeError(
      `HoldingsThresholdGateOptions.maxVerifyAttemptsPerIpPerMin must be a non-negative safe integer, got ${String(options.maxVerifyAttemptsPerIpPerMin)}`,
    )
  }
  if (
    options.maxProofAgeSec !== undefined &&
    options.maxProofAgeSec !== null &&
    (!Number.isSafeInteger(options.maxProofAgeSec) || options.maxProofAgeSec < 1)
  ) {
    throw new RangeError(
      `HoldingsThresholdGateOptions.maxProofAgeSec must be a positive safe integer or null, got ${String(options.maxProofAgeSec)}`,
    )
  }
  const maxProofAgeSec = options.maxProofAgeSec ?? null
  const localVerifyBuckets = new Map<string, { windowStartSec: number; count: number }>()
  const grantFeeExempt = options.grantFeeExempt ?? mode === 'sponsor_if_proven'
  const explicitProtectedRoutes = options.protectedRoutes !== undefined
  const defaultRoutes: GatewayRequestContext['route'][] =
    mode === 'sponsor_if_proven' || grantFeeExempt || options.feeOverride !== undefined
      ? ['fee-quote', 'submit']
      : ['submit']
  const routes = new Set<GatewayRequestContext['route']>(options.protectedRoutes ?? defaultRoutes)
  if (
    options.challengeBucketSec !== undefined &&
    (!Number.isSafeInteger(options.challengeBucketSec) || options.challengeBucketSec <= 0)
  ) {
    throw new RangeError(
      `HoldingsThresholdGateOptions.challengeBucketSec must be a positive safe integer, got ${String(options.challengeBucketSec)}`,
    )
  }
  const bucketSec =
    options.challengeBucketSec !== undefined ? Math.max(60, options.challengeBucketSec) : 3600
  const requireExpiry = options.requireExpiry ?? true
  const rawTierLabel = options.tierLabel ?? 'verified_holder'
  if (typeof rawTierLabel !== 'string' || rawTierLabel.trim().length === 0) {
    throw new RangeError(
      'HoldingsThresholdGateOptions.tierLabel must be a non-empty string (OpenAPI minLength: 1)',
    )
  }
  const tierLabel = rawTierLabel.trim()
  const maxCostLamports = options.maxSimulatedCostLamports ?? 15_000_000n
  const nowFn = options.nowUnix ?? (() => Math.floor(Date.now() / 1000))
  const challengeHeaderLower = BALANCE_PROOF_CHALLENGE_HTTP_HEADER.toLowerCase()
  const requirementSummary = `mint=${mintTrimmed}, minThreshold=${options.minThreshold.toString()} base units, verifierDomain="${domainTrimmed}"${requireExpiry ? ', expiry required' : ''}`

  const resolveCandidates = async (
    ctx: GatewayRequestContext,
    nowSec: number,
  ): Promise<{ primaryHex: string | null; candidates: Array<Uint8Array | string> }> => {
    if (options.expectedChallenge) {
      const raw = await options.expectedChallenge(ctx)
      const list = Array.isArray(raw) ? [...raw] : [raw as Uint8Array | string]
      const first = list[0]
      const primaryHex =
        first instanceof Uint8Array
          ? toHex(first)
          : typeof first === 'string'
            ? first.trim().replace(/^0x/i, '').toLowerCase()
            : null
      return { primaryHex, candidates: list }
    }
    const bucket = BigInt(Math.floor(Math.max(0, nowSec) / bucketSec))
    const current = deriveGatewayHoldingsChallenge(domainTrimmed, mintTrimmed, bucket)
    const candidates: Uint8Array[] = [current]
    if (bucket > 0n) {
      candidates.push(deriveGatewayHoldingsChallenge(domainTrimmed, mintTrimmed, bucket - 1n))
    }
    return { primaryHex: toHex(current), candidates }
  }

  return {
    corsAllowHeaders: [BALANCE_PROOF_HTTP_HEADER.toLowerCase()],

    holdingsGateInfo: {
      mode,
      mint: mintTrimmed,
      minThreshold: options.minThreshold.toString(),
      verifierDomain: domainTrimmed,
      poolId,
      requireExpiry,
      challengeBucketSec: options.expectedChallenge ? null : bucketSec,
      grantFeeExempt,
      tierLabel,
      maxSubProofs,
      maxProofAgeSec,
      maxRootAgeSlots:
        options.maxRootAgeSlots !== undefined ? BigInt(options.maxRootAgeSlots).toString() : null,
      commitment,
    },

    async onRequest(ctx: GatewayRequestContext): Promise<HookDecision> {
      if (!routes.has(ctx.route)) return { allow: true }

      const headerVal = ctx.request.headers.get(BALANCE_PROOF_HTTP_HEADER)?.trim() ?? ''
      const nowSec = nowFn()

      if (!headerVal) {
        // In sponsor_if_proven (or unauthenticated /v1/fee-quote discovery unless explicitly gated),
        // fall through cleanly to standard gateway pricing.
        if (
          mode === 'sponsor_if_proven' ||
          (ctx.route === 'fee-quote' && !explicitProtectedRoutes)
        ) {
          return { allow: true }
        }
        const { primaryHex } = await resolveCandidates(ctx, nowSec)
        return {
          allow: false,
          status: 403,
          code: 'HOLDINGS_PROOF_REQUIRED',
          error: `Valid ${BALANCE_PROOF_HTTP_HEADER} Mode 3 holdings proof header is required (${requirementSummary}).`,
          headers: primaryHex ? { [challengeHeaderLower]: primaryHex } : undefined,
        }
      }

      const { primaryHex, candidates } = await resolveCandidates(ctx, nowSec)

      let proof: ThresholdBalanceProof
      try {
        proof = decodeBalanceProofHeader(headerVal)
      } catch {
        return {
          allow: false,
          status: 403,
          code: 'INVALID_HOLDINGS_PROOF',
          error: 'Malformed Mode 3 holdings proof header.',
          headers: primaryHex ? { [challengeHeaderLower]: primaryHex } : undefined,
        }
      }

      const expectedProgramId =
        options.programId?.trim() || ctx.env.PROGRAM_ID?.trim() || AUDREN_PROGRAM_ID

      // Step 1: O(1) challenge window match before running Groth16 pairing or touching Solana RPC.
      const proofChallengeHex =
        typeof proof.challengeHex === 'string'
          ? proof.challengeHex.trim().replace(/^0x/i, '').toLowerCase()
          : ''
      let matchedChallenge: string | null = null
      for (const candidate of candidates) {
        const candHex =
          candidate instanceof Uint8Array
            ? toHex(candidate)
            : candidate.trim().replace(/^0x/i, '').toLowerCase()
        if (candHex.length === 64 && candHex === proofChallengeHex) {
          matchedChallenge = candHex
          break
        }
      }

      if (matchedChallenge === null) {
        return {
          allow: false,
          status: 403,
          code: 'INVALID_HOLDINGS_PROOF',
          error: 'Holdings proof challenge does not match the active gateway window.',
          headers: primaryHex ? { [challengeHeaderLower]: primaryHex } : undefined,
        }
      }

      // Enforce sub-proof ceiling and optional maxProofAgeSec BEFORE expensive BLS12-381 pairings.
      if (!Array.isArray(proof.proofs) || proof.proofs.length < 1 || proof.proofs.length > maxSubProofs) {
        return {
          allow: false,
          status: 403,
          code: 'INVALID_HOLDINGS_PROOF',
          error: `Holdings proof must contain between 1 and ${maxSubProofs} sub-proof(s).`,
          headers: primaryHex ? { [challengeHeaderLower]: primaryHex } : undefined,
        }
      }
      if (maxProofAgeSec !== null) {
        if (proof.expiresAtUnix === undefined) {
          return {
            allow: false,
            status: 403,
            code: 'INVALID_HOLDINGS_PROOF',
            error: `Holdings proof must include expiresAtUnix within ${maxProofAgeSec}s.`,
            headers: primaryHex ? { [challengeHeaderLower]: primaryHex } : undefined,
          }
        }
        const expNum = Number(proof.expiresAtUnix)
        if (!Number.isSafeInteger(expNum) || expNum <= 0 || expNum - nowSec > maxProofAgeSec) {
          return {
            allow: false,
            status: 403,
            code: 'INVALID_HOLDINGS_PROOF',
            error: `Holdings proof expiry exceeds maximum allowed lifetime (${maxProofAgeSec}s).`,
            headers: primaryHex ? { [challengeHeaderLower]: primaryHex } : undefined,
          }
        }
      }

      // Pre-pairing IP throttle to prevent pure-JS BLS12-381 pairing CPU DoS on unauthenticated endpoints.
      if (maxVerifyAttemptsPerIpPerMin > 0) {
        const ipKey = hashIpForLocalThrottle(ctx.clientIp)
        const existing = localVerifyBuckets.get(ipKey)
        if (!existing || nowSec - existing.windowStartSec >= 60) {
          if (!existing && localVerifyBuckets.size >= 4_096) {
            const oldest = localVerifyBuckets.keys().next().value
            if (oldest !== undefined) localVerifyBuckets.delete(oldest)
          }
          localVerifyBuckets.set(ipKey, { windowStartSec: nowSec, count: 1 })
        } else if (existing.count >= maxVerifyAttemptsPerIpPerMin) {
          const retryAfterSec = Math.max(1, 60 - (nowSec - existing.windowStartSec))
          return {
            allow: false,
            status: 429,
            code: 'RATE_LIMITED',
            error: 'Too many holdings proof verification attempts; retry shortly.',
            retryAfterSec,
          }
        } else {
          existing.count += 1
        }
      }

      // Step 2: Validate RPC configuration BEFORE running expensive pure-JS BLS12-381 Groth16 pairings,
      // then verify pairings (fail-fast BEFORE any RPC call) followed by 1 batched `getMultipleAccounts`
      // call for GlobalRootHistory + RootCheckpoint + NullifierPDAs.
      const rpcUrl = options.rpcUrl?.trim() || ctx.env.RPC_URL?.trim() || ''
      const hasCustomFetcher = Boolean(
        options.fetchMultipleAccountsWithContext ||
          options.fetchMultipleAccountsWithOwner ||
          options.fetchMultipleAccounts,
      )
      if (!hasCustomFetcher && (!rpcUrl || !isAllowedRpcUrl(rpcUrl, ctx.env.ENVIRONMENT))) {
        return {
          allow: false,
          status: 503,
          code: 'HOLDINGS_VERIFICATION_UNAVAILABLE',
          error: 'Holdings proof verification RPC is not configured.',
        }
      }

      const wrappedFetchImpl: typeof fetch | undefined = !hasCustomFetcher
        ? (input, init) =>
            fetch(input, {
              ...init,
              redirect: 'manual',
              signal: init?.signal ?? AbortSignal.timeout(4_000),
            })
        : undefined

      try {
        const summary = verifyThresholdBalanceProofCrypto(proof, {
          programId: expectedProgramId,
          poolId,
          mint: mintTrimmed,
          minThreshold: options.minThreshold,
          verifierDomain: domainTrimmed,
          challenge: matchedChallenge,
          nowUnix: nowSec,
          requireExpiry,
          maxSubProofs,
        })
        const rpcAccounts = deriveBalanceProofRpcAccounts(summary)
        const addrs = [
          rpcAccounts.rootsPda,
          ...rpcAccounts.checkpointPdas.map((c) => c.pda),
          ...rpcAccounts.nullifierPdas.map((n) => n.pda),
        ]

        let contextSlot: bigint | null = null
        let rootsRaw: Uint8Array | null = null
        let checkpointsRaw: Array<Uint8Array | null> = []
        let nullifiersOwnedByProgram: boolean[] = []
        const cpCount = rpcAccounts.checkpointPdas.length

        if (options.fetchMultipleAccountsWithContext) {
          const fetched = await options.fetchMultipleAccountsWithContext(addrs, commitment)
          contextSlot = BigInt(fetched.contextSlot)
          const rootsAcc = fetched.accounts[0] ?? null
          rootsRaw = rootsAcc && rootsAcc.owner === summary.programId ? rootsAcc.data : null
          checkpointsRaw = fetched.accounts
            .slice(1, 1 + cpCount)
            .map((a) => (a && a.owner === summary.programId ? a.data : null))
          nullifiersOwnedByProgram = fetched.accounts
            .slice(1 + cpCount)
            .map((a) => a !== null && a.owner === summary.programId)
        } else if (options.fetchMultipleAccountsWithOwner) {
          const accounts = await options.fetchMultipleAccountsWithOwner(addrs, commitment)
          const rootsAcc = accounts[0] ?? null
          rootsRaw = rootsAcc && rootsAcc.owner === summary.programId ? rootsAcc.data : null
          checkpointsRaw = accounts
            .slice(1, 1 + cpCount)
            .map((a) => (a && a.owner === summary.programId ? a.data : null))
          nullifiersOwnedByProgram = accounts
            .slice(1 + cpCount)
            .map((a) => a !== null && a.owner === summary.programId)
        } else if (options.fetchMultipleAccounts) {
          const accounts = await options.fetchMultipleAccounts(addrs, commitment)
          rootsRaw = accounts[0] ?? null
          checkpointsRaw = accounts.slice(1, 1 + cpCount).map((a) => a ?? null)
          nullifiersOwnedByProgram = accounts.slice(1 + cpCount).map((a) => a !== null)
        } else {
          const fetched = await fetchMultipleAccountsRpc(rpcUrl, addrs, {
            commitment,
            fetchImpl: wrappedFetchImpl,
          })
          contextSlot = fetched.contextSlot
          const rootsAcc = fetched.accounts[0] ?? null
          rootsRaw = rootsAcc && rootsAcc.owner === summary.programId ? rootsAcc.data : null
          checkpointsRaw = fetched.accounts
            .slice(1, 1 + cpCount)
            .map((a) => (a && a.owner === summary.programId ? a.data : null))
          nullifiersOwnedByProgram = fetched.accounts
            .slice(1 + cpCount)
            .map((a) => a !== null && a.owner === summary.programId)
        }

        if (!rootsRaw) {
          throw new AudrenBalanceProofError('RPC_ERROR', 'GlobalRootHistory account missing on-chain')
        }

        const onChain = verifyBalanceProofOnChainState({
          summary,
          rootsRaw,
          checkpointsRaw,
          nullifiersOwnedByProgram,
          verifiedAtSlot: contextSlot,
        })

        if (options.maxRootAgeSlots !== undefined) {
          if (contextSlot === null) {
            throw new AudrenBalanceProofError(
              'RPC_ERROR',
              'Solana RPC omitted context.slot required for maxRootAgeSlots check',
            )
          }
          const maxAge = BigInt(options.maxRootAgeSlots)
          for (const r of onChain.roots) {
            if (contextSlot < r.rootSlot) {
              throw new AudrenBalanceProofError(
                'ROOT_NOT_FOUND',
                `Solana RPC context.slot (${contextSlot}) precedes proof rootSlot (${r.rootSlot})`,
              )
            }
            if (contextSlot - r.rootSlot > maxAge) {
              throw new AudrenBalanceProofError(
                'ROOT_NOT_FOUND',
                `Proof rootSlot (${r.rootSlot}) exceeds maxRootAgeSlots (${maxAge}) at slot ${contextSlot}`,
              )
            }
          }
        }
      } catch (err) {
        if (err instanceof AudrenBalanceProofError) {
          if (err.code === 'RPC_ERROR') {
            return {
              allow: false,
              status: 503,
              code: 'HOLDINGS_VERIFICATION_UNAVAILABLE',
              error: 'Unable to verify holdings proof against Solana RPC.',
            }
          }
          const detailedError =
            err.code === 'EXPIRED'
              ? 'Holdings proof has expired or lacks a required expiry timestamp. Generate a fresh proof and retry.'
              : err.code === 'NOTE_SPENT'
                ? 'One or more notes backing this holdings proof are already spent on-chain. Re-sync your wallet and generate a fresh proof.'
                : err.code === 'ROOT_NOT_FOUND'
                  ? /maxRootAgeSlots/i.test(err.message)
                    ? "Holdings proof accumulator root is older than this gateway's maxRootAgeSlots freshness window. Generate a fresher proof and retry."
                    : /precedes proof rootSlot/i.test(err.message)
                      ? 'Solana RPC context slot lags behind the holdings proof root slot. Retry shortly.'
                      : 'Holdings proof accumulator root was not found in GlobalRootHistory or an archived RootCheckpoint (ArchiveRoot, 0x19) on this gateway cluster. Verify cluster parity, archive the historical root if needed, or regenerate from a settled note.'
                  : `Holdings proof failed verification (${requirementSummary}).`
          return {
            allow: false,
            status: 403,
            code: 'INVALID_HOLDINGS_PROOF',
            error: detailedError,
            headers: primaryHex ? { [challengeHeaderLower]: primaryHex } : undefined,
          }
        }
        return {
          allow: false,
          status: 503,
          code: 'HOLDINGS_VERIFICATION_UNAVAILABLE',
          error: 'Unable to verify holdings proof against Solana RPC.',
        }
      }

      const grantedFeeExempt = !ctx.feeExempt && grantFeeExempt
      return {
        allow: true,
        // Keep anonymous Mode 3 rate-limiting deterministic across isolates & PoPs via proof-bound
        // nullifier hash (zero IP PII, stops multi-IP sharing of one proof) and mark anonymousIdentity
        // so zero-PII audit logs never persist callerId or country alongside on-chain signatures.
        rateLimitKey:
          ctx.rateLimitKey ?? ctx.callerId ?? proofBoundRateLimitKey(tierLabel, proof),
        anonymousIdentity: ctx.callerId === null,
        feeExempt: ctx.feeExempt || grantFeeExempt,
        rateLimitPerMin: effectiveRateLimitPerMin,
        feeOverride: grantFeeExempt ? undefined : options.feeOverride,
        metadata: {
          holdingsVerified: 'true',
          holdingsTier: tierLabel,
          holdingsMint: mintTrimmed,
          ...(grantedFeeExempt ? { holdingsGrantedFeeExempt: 'true' } : {}),
        },
      }
    },

    onBeforeBroadcast(ctx, tx): HookDecision {
      if (grantFeeExempt && ctx.metadata.holdingsGrantedFeeExempt === 'true') {
        if (tx.simulatedCostLamports > maxCostLamports) {
          return {
            allow: false,
            status: 403,
            code: 'POLICY_DENIED',
            error: 'Simulated transaction cost exceeds holdings-exempt allowance.',
          }
        }
      }
      return { allow: true }
    },
  }
}
