import {
  AUDREN_PROGRAM_ID,
  BALANCE_PROOF_HTTP_HEADER,
  decodeBalanceProofHeader,
  verifyThresholdBalanceProofOnChain,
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

const GATEWAY_HOLDINGS_CHALLENGE_DOMAIN = utf8('audren/v1/gateway_holdings_challenge')
// Ephemeral isolate-local salt for per-IP rate-limit callerId isolation (never stored on disk,
// prevents cross-holder rate-limit exhaustion AND avoids unsalted IP hashes in audit logs).
const ISOLATE_CALLER_SALT = crypto.getRandomValues(new Uint8Array(32))

function isolatedHolderCallerId(tierLabel: string, clientIp: string): string {
  const ipBytes = utf8(clientIp)
  const preimage = new Uint8Array(ISOLATE_CALLER_SALT.byteLength + ipBytes.byteLength)
  preimage.set(ISOLATE_CALLER_SALT, 0)
  preimage.set(ipBytes, ISOLATE_CALLER_SALT.byteLength)
  return `holdings:${tierLabel}:${toHex(sha256(preimage)).slice(0, 16)}`
}

/**
 * Derive a deterministic stateless 32-byte Mode 3 challenge for a Gateway `(verifierDomain, mint, bucketIndex)`.
 *
 * Clients and wallets can compute the exact same 32-byte challenge locally (or read the hex value
 * from the `X-Audren-Holdings-Challenge` response header on a `403 HOLDINGS_PROOF_REQUIRED` reply)
 * with zero server-side nonce database required.
 */
export function deriveGatewayHoldingsChallenge(
  verifierDomain: string,
  mint: string,
  bucketIndex: bigint,
): Uint8Array {
  if (bucketIndex < 0n) {
    throw new RangeError('bucketIndex must be non-negative')
  }
  const domainBytes = utf8(verifierDomain)
  const mintBytes = utf8(mint)
  const preimage = new Uint8Array(
    GATEWAY_HOLDINGS_CHALLENGE_DOMAIN.byteLength +
      1 +
      domainBytes.byteLength +
      1 +
      mintBytes.byteLength +
      8,
  )
  let off = 0
  preimage.set(GATEWAY_HOLDINGS_CHALLENGE_DOMAIN, off)
  off += GATEWAY_HOLDINGS_CHALLENGE_DOMAIN.byteLength
  preimage[off++] = 0
  preimage.set(domainBytes, off)
  off += domainBytes.byteLength
  preimage[off++] = 0
  preimage.set(mintBytes, off)
  off += mintBytes.byteLength
  const dv = new DataView(preimage.buffer, preimage.byteOffset + off, 8)
  dv.setBigUint64(0, bucketIndex, true)
  return sha256(preimage)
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
  /** Routes protected/evaluated by this hook (`['submit']` by default; may also include `'fee-quote'`). */
  protectedRoutes?: readonly GatewayRequestContext['route'][]
  /** Optional Solana RPC URL override (defaults to `ctx.env.RPC_URL`). */
  rpcUrl?: string
  /** Optional custom `getMultipleAccounts` batch fetcher (for tests or custom RPC adapters). */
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
  if (!options.mint || !options.verifierDomain.trim()) {
    throw new RangeError('HoldingsThresholdGateOptions requires non-empty mint and verifierDomain')
  }
  if (typeof options.minThreshold !== 'bigint' || options.minThreshold < 1n) {
    throw new RangeError('HoldingsThresholdGateOptions.minThreshold must be a bigint >= 1n')
  }

  const mode = options.mode ?? 'sponsor_if_proven'
  const grantFeeExempt = options.grantFeeExempt ?? mode === 'sponsor_if_proven'
  const routes = new Set<GatewayRequestContext['route']>(options.protectedRoutes ?? ['submit'])
  const rawBucket = options.challengeBucketSec ?? 3600
  const bucketSec = Number.isFinite(rawBucket) ? Math.max(60, Math.trunc(rawBucket)) : 3600
  const requireExpiry = options.requireExpiry ?? true
  const poolId = options.poolId ?? 0
  const commitment = options.commitment ?? 'confirmed'
  const tierLabel = options.tierLabel ?? 'verified_holder'
  const maxCostLamports = options.maxSimulatedCostLamports ?? 15_000_000n
  const nowFn = options.nowUnix ?? (() => Math.floor(Date.now() / 1000))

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
            ? first.replace(/^0x/i, '').toLowerCase()
            : null
      return { primaryHex, candidates: list }
    }
    const bucket = BigInt(Math.floor(Math.max(0, nowSec) / bucketSec))
    const current = deriveGatewayHoldingsChallenge(options.verifierDomain, options.mint, bucket)
    const candidates: Uint8Array[] = [current]
    if (bucket > 0n) {
      candidates.push(
        deriveGatewayHoldingsChallenge(options.verifierDomain, options.mint, bucket - 1n),
      )
    }
    return { primaryHex: toHex(current), candidates }
  }

  return {
    async onRequest(ctx: GatewayRequestContext): Promise<HookDecision> {
      if (!routes.has(ctx.route)) return { allow: true }

      const headerVal = ctx.request.headers.get(BALANCE_PROOF_HTTP_HEADER)?.trim() ?? ''
      const nowSec = nowFn()

      if (!headerVal) {
        if (mode === 'sponsor_if_proven') {
          return { allow: true }
        }
        const { primaryHex } = await resolveCandidates(ctx, nowSec)
        return {
          allow: false,
          status: 403,
          code: 'HOLDINGS_PROOF_REQUIRED',
          error: `Valid ${BALANCE_PROOF_HTTP_HEADER} Mode 3 holdings proof header is required.`,
          headers: primaryHex ? { 'x-audren-holdings-challenge': primaryHex } : undefined,
        }
      }

      let proof: ThresholdBalanceProof
      try {
        proof = decodeBalanceProofHeader(headerVal)
      } catch {
        return {
          allow: false,
          status: 403,
          code: 'INVALID_HOLDINGS_PROOF',
          error: 'Malformed Mode 3 holdings proof header.',
        }
      }

      const expectedProgramId = options.programId ?? ctx.env.PROGRAM_ID ?? AUDREN_PROGRAM_ID
      const { primaryHex, candidates } = await resolveCandidates(ctx, nowSec)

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
          headers: primaryHex ? { 'x-audren-holdings-challenge': primaryHex } : undefined,
        }
      }

      // Step 2: Single-pass Groth16 pairing verification (fail-fast BEFORE any RPC call)
      // followed by 1 batched `getMultipleAccounts` call for GlobalRootHistory + NullifierPDAs.
      const rpcUrl = options.rpcUrl ?? ctx.env.RPC_URL?.trim() ?? ''
      let rpcAttempted = false
      let rpcConfigError = false
      const wrappedFetcher = options.fetchMultipleAccounts
        ? async (
            addresses: readonly string[],
            comm: 'confirmed' | 'finalized',
          ): Promise<Array<Uint8Array | null>> => {
            rpcAttempted = true
            return options.fetchMultipleAccounts!(addresses, comm)
          }
        : undefined
      const wrappedFetchImpl: typeof fetch | undefined = !wrappedFetcher
        ? (input, init) => {
            if (!rpcUrl || !isSafePublicHttpsUrl(rpcUrl)) {
              rpcConfigError = true
              return Promise.reject(new Error('Gateway RPC_URL is missing or not a safe public HTTPS URL'))
            }
            rpcAttempted = true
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
            mint: options.mint,
            minThreshold: options.minThreshold,
            verifierDomain: options.verifierDomain,
            challenge: matchedChallenge,
            nowUnix: nowSec,
            requireExpiry,
          },
          {
            rpcUrl: wrappedFetcher ? undefined : rpcUrl || 'https://unconfigured.invalid',
            fetchMultipleAccounts: wrappedFetcher,
            fetchImpl: wrappedFetchImpl,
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
        const msg = err instanceof Error ? err.message : String(err)
        const isOnChainRejection =
          msg.includes('already spent') ||
          msg.includes('superRoot not found') ||
          msg.includes('maxRootAgeSlots') ||
          msg.includes('GlobalRootHistory poolId mismatch')
        if (!rpcAttempted || isOnChainRejection) {
          return {
            allow: false,
            status: 403,
            code: 'INVALID_HOLDINGS_PROOF',
            error: !rpcAttempted
              ? 'Holdings proof failed cryptographic, domain, threshold, or expiry verification.'
              : 'Holdings proof failed live on-chain solvency or unspentness verification.',
            headers: primaryHex ? { 'x-audren-holdings-challenge': primaryHex } : undefined,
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
        callerId: ctx.callerId ?? isolatedHolderCallerId(tierLabel, ctx.clientIp),
        feeExempt: ctx.feeExempt || grantFeeExempt,
        rateLimitPerMin: options.rateLimitPerMin,
        feeOverride: grantFeeExempt ? undefined : options.feeOverride,
        metadata: {
          holdingsVerified: 'true',
          holdingsTier: tierLabel,
          holdingsMint: options.mint,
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
