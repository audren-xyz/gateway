import type {
  GatewayHooks,
  GatewayRequestContext,
  HookDecision,
  PreBroadcastTxSummary,
} from '../../types'

export interface KycAttestationOptions {
  /** Minimum allowed tier string in `ctx.metadata.tier` (set by JWT/API-key auth hook). */
  allowedTiers: readonly string[]
  /**
   * Optional per-tier maximum public output / withdraw amount in base units.
   * Applies to `withdraw` (`publicAmountOut`) when specified; `null` means unlimited.
   */
  maxPublicAmountByTier?: Readonly<Record<string, bigint | null>>
  /** Whether private `transfer` (amount-hidden) requires an allowed KYC tier as well. */
  requireKycForPrivateTransfers?: boolean
}

/**
 * Example `onBeforeBroadcast` recipe: KYC Tier Gate & Tiered Withdrawal Caps.
 *
 * Pair this hook with `AUTH_MODE="jwt"` (so your identity provider issues signed JWTs containing
 * `tier` claims like `"kyc_l1"` / `"kyc_l2"`). Core normalizes any `onBeforeBroadcast` 403 rejection
 * into opaque `403 POLICY_DENIED` to prevent oracle leakage.
 */
export function createKycAttestationHook(options: KycAttestationOptions): GatewayHooks {
  const allowed = new Set(options.allowedTiers)

  return {
    onBeforeBroadcast(ctx: GatewayRequestContext, tx: PreBroadcastTxSummary): HookDecision {
      if (tx.op === 'transfer' && !options.requireKycForPrivateTransfers) {
        return { allow: true }
      }

      const tier = ctx.metadata.tier ?? ''
      if (!tier || !allowed.has(tier)) {
        return {
          allow: false,
          status: 403,
          code: 'POLICY_DENIED',
          error: 'Request denied by operator policy.',
        }
      }

      const cap =
        options.maxPublicAmountByTier && Object.hasOwn(options.maxPublicAmountByTier, tier)
          ? options.maxPublicAmountByTier[tier]
          : undefined
      if (cap !== undefined && cap !== null && tx.publicAmountOut !== null && tx.publicAmountOut > cap) {
        return {
          allow: false,
          status: 403,
          code: 'POLICY_DENIED',
          error: 'Request denied by operator policy.',
        }
      }

      return { allow: true }
    },
  }
}
