import {
  AUDREN_PROGRAM_ID,
  AudrenBalanceProofError,
  BALANCE_PROOF_CHALLENGE_HTTP_HEADER,
  BALANCE_PROOF_HTTP_HEADER,
  decodeBalanceProofHeader,
  deriveGatewayHoldingsChallenge,
  toPubkeyBytes,
  validateVerifierDomain,
  verifyThresholdBalanceProofOnChain,
  type OwnedRpcAccountEntry,
  type ThresholdBalanceProof,
} from '@audren-xyz/sdk'
import { sha256 } from '@noble/hashes/sha2.js'
import { isSafePublicHttpsUrl } from '../../config'
import { toHex, utf8 } from '../../solana/codec'
import type {
  CallerFeeOverride,
  GatewayHooks,
  GatewayRequestContext,
  HookDecision,
} from '../../types'

export { deriveGatewayHoldingsChallenge }

// Lazily initialized isolate-local salt for per-IP rate-limit callerId isolation.
// Initialized inside request execution (Cloudflare Workers forbids crypto.getRandomValues at module scope).
let isolateCallerSalt: Uint8Array | null = null

function getIsolateCallerSalt(): Uint8Array {
  if (!isolateCallerSalt) {
    isolateCallerSalt = crypto.getRandomValues(new Uint8Array(32))
  }
  return isolateCallerSalt
}

function isolatedHolderCallerId(tierLabel: string, clientIp: string): string {
  const salt = getIsolateCallerSalt()
  const ipBytes = utf8(clientIp)
  const preimage = new Uint8Array(salt.byteLength + ipBytes.byteLength)
  preimage.set(salt, 0)
  preimage.set(ipBytes, salt.byteLength)
  return `holdings:${tierLabel}:${toHex(sha256(preimage)).slice(0, 16)}`
}

function isAllowedRpcUrl(url: string, environment: string | undefined): boolean {
  if (isSafePublicHttpsUrl(url)) return true
  if (environment?.trim().toLowerCase() === 'local') {
    try {
      const u = new URL(url)
      return (
        u.protocol === 'http:' &&
        (u.hostname === '127.0.0.1' || u.hostname === 'localhost' || u.hostname === '[::1]')
      )
    } catch {
      return false
    }
  }
  return false
}

export interface HoldingsThresholdGateOptions {
  /** Required shielded asset mint (Base58, e.g. WSOL or USDC). */
  mint: string
  /**
   * Required minimum unspent shielded holdings in atomic base units:
   *   - `1n` -> hidden-asset ownership (*"holds non-zero balance of `mint`, amount hidden"*)
   *   - `20_000_000_000n` -> `>= 20 SOL`
   *   - `300_000_000n` -> `>= 300 USDC`
   */
  minThreshold: bigint
  /** Exact verifier domain bound into the proof `ctx_hash` (e.g. `"relay.myapp.com"`). */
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
  /** Optional elevated per-minute rate limit for verified holders. */
  rateLimitPerMin?: number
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
  /** RPC commitment used for `GlobalRootHistory` & `NullifierPDA` live checks (default `'confirmed'`). */
  commitment?: 'confirmed' | 'finalized'
  /** Optional maximum `GlobalRootHistory` snapshot age in slots. */
  maxRootAgeSlots?: bigint | number
  /** Routes evaluated by this hook (defaults to `['fee-quote', 'submit']` when pricing benefits apply, or `['submit']` otherwise). */
  protectedRoutes?: readonly GatewayRequestContext['route'][]
  /** Optional Solana RPC URL override (defaults to `ctx.env.RPC_URL`). */
  rpcUrl?: string
  /** Recommended custom `getMultipleAccounts` fetcher returning `{ owner, data } | null` per address. */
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
 * Verifies an Audren `audren-balance-proof/v1` proof sent in the `X-Audren-Holdings-Proof` HTTP header
 * using pure-JS `@noble/curves/bn254` pairing verification (ZERO WASM, ZERO 3.93 MB proving key)
 * plus a single batched `getMultipleAccounts` RPC call confirming both `GlobalRootHistory` membership
 * and live `NullifierPDA` unspentness.
 *
 * Operators enabling this recipe for browser wallets MUST add `"x-audren-holdings-proof"` to
 * `CORS_EXTRA_ALLOW_HEADERS` in `wrangler.jsonc`.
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
 *     verifierDomain: 'relay.myapp.com',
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
      `HoldingsThresholdGateOptions.verifierDomain must be a bare hostname without protocol or path (e.g. "relay.myapp.com"), got "${domainTrimmed}"`,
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
  const commitment = options.commitment ?? 'confirmed'
  if (commitment !== 'confirmed' && commitment !== 'finalized') {
    throw new RangeError(
      `HoldingsThresholdGateOptions.commitment must be "confirmed" or "finalized", got "${String(commitment)}"`,
    )
  }
  if (options.maxRootAgeSlots !== undefined) {
    const okAge =
      (typeof options.maxRootAgeSlots === 'bigint' && options.maxRootAgeSlots >= 0n) ||
      (typeof options.maxRootAgeSlots === 'number' &&
        Number.isSafeInteger(options.maxRootAgeSlots) &&
        options.maxRootAgeSlots >= 0)
    if (!okAge) {
      throw new RangeError(
        `HoldingsThresholdGateOptions.maxRootAgeSlots must be a non-negative integer/bigint`,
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
  const grantFeeExempt = options.grantFeeExempt ?? mode === 'sponsor_if_proven'
  const explicitProtectedRoutes = options.protectedRoutes !== undefined
  const defaultRoutes: GatewayRequestContext['route'][] =
    mode === 'sponsor_if_proven' || grantFeeExempt || options.feeOverride !== undefined
      ? ['fee-quote', 'submit']
      : ['submit']
  const routes = new Set<GatewayRequestContext['route']>(options.protectedRoutes ?? defaultRoutes)
  const rawBucket = options.challengeBucketSec ?? 3600
  const bucketSec = Number.isFinite(rawBucket) ? Math.max(60, Math.trunc(rawBucket)) : 3600
  const requireExpiry = options.requireExpiry ?? true
  const tierLabel = options.tierLabel ?? 'verified_holder'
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

      // Step 2: Single-pass Groth16 pairing verification (fail-fast BEFORE any RPC call)
      // followed by 1 batched `getMultipleAccounts` call for GlobalRootHistory + NullifierPDAs.
      const rpcUrl = options.rpcUrl?.trim() || ctx.env.RPC_URL?.trim() || ''
      const hasCustomFetcher = Boolean(
        options.fetchMultipleAccountsWithOwner || options.fetchMultipleAccounts,
      )
      let rpcConfigError = false
      const wrappedFetchImpl: typeof fetch | undefined = !hasCustomFetcher
        ? (input, init) => {
            if (!rpcUrl || !isAllowedRpcUrl(rpcUrl, ctx.env.ENVIRONMENT)) {
              rpcConfigError = true
              return Promise.reject(
                new Error('Gateway RPC_URL is missing or not an allowed Solana RPC URL'),
              )
            }
            return fetch(input, {
              ...init,
              redirect: 'manual',
              signal: init?.signal ?? AbortSignal.timeout(4_000),
            })
          }
        : undefined

      try {
        await verifyThresholdBalanceProofOnChain(
          proof,
          {
            programId: expectedProgramId,
            poolId,
            mint: mintTrimmed,
            minThreshold: options.minThreshold,
            verifierDomain: domainTrimmed,
            challenge: matchedChallenge,
            nowUnix: nowSec,
            requireExpiry,
          },
          {
            rpcUrl: hasCustomFetcher ? undefined : rpcUrl || 'https://unconfigured.invalid',
            fetchMultipleAccountsWithOwner: options.fetchMultipleAccountsWithOwner,
            fetchMultipleAccounts: options.fetchMultipleAccounts,
            fetchImpl: wrappedFetchImpl,
            timeoutMs: 4_000,
            commitment,
            maxRootAgeSlots: options.maxRootAgeSlots,
          },
        )
      } catch (err) {
        if (rpcConfigError) {
          return {
            allow: false,
            status: 503,
            code: 'HOLDINGS_VERIFICATION_UNAVAILABLE',
            error: 'Holdings proof verification RPC is not configured.',
          }
        }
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
                : err.code === 'ROOT_MISMATCH'
                  ? /maxRootAgeSlots/i.test(err.message)
                    ? 'Holdings proof Merkle root is older than this gateway’s maxRootAgeSlots freshness window. Generate a fresher proof and retry.'
                    : 'Holdings proof Merkle root was not found on this gateway cluster. Verify cluster parity or regenerate from a settled note.'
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

      return {
        allow: true,
        // Keep anonymous Mode 3 rate-limiting isolated via `rateLimitKey` (never setting IP-derived
        // `callerId`, which would cause zero-PII audit logs to persist IP hashes and country codes).
        rateLimitKey:
          ctx.rateLimitKey ?? ctx.callerId ?? isolatedHolderCallerId(tierLabel, ctx.clientIp),
        feeExempt: ctx.feeExempt || grantFeeExempt,
        rateLimitPerMin: options.rateLimitPerMin,
        feeOverride: grantFeeExempt ? undefined : options.feeOverride,
        metadata: {
          holdingsVerified: 'true',
          holdingsTier: tierLabel,
          holdingsMint: mintTrimmed,
        },
      }
    },

    onBeforeBroadcast(ctx, tx): HookDecision {
      if (grantFeeExempt && ctx.metadata.holdingsVerified === 'true') {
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
