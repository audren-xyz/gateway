import type {
  FeeQuoteDraft,
  GatewayFeeQuoteContext,
  GatewayHooks,
} from '../../types'

export interface TieredTollOptions {
  /** Target DeFi router program IDs that receive a 0 bps partner discount on `exec_escrow`. */
  partnerRouterProgramIds: readonly string[]
  /** Optional caller tier -> override bps (e.g. `{ pro: 5, enterprise: 0 }`). */
  tierBpsOverrides?: Readonly<Record<string, number>>
  /** Optional caller tier -> flat toll in base units (e.g. `{ enterprise: 0n }`). */
  tierFlatTollOverrides?: Readonly<Record<string, bigint>>
}

/**
 * Example `onQuoteFee` recipe: Partner Router Discounts & Tiered Caller Tolls.
 *
 * Demonstrates how an operator can:
 *   1. Waive percentage bps on specific partner swap routers (while preserving cost floors).
 *   2. Discount bps or flat tolls by authenticated caller tier (`ctx.metadata.tier`).
 *
 * Register in `src/hooks/index.ts`:
 * ```ts
 * export const CUSTOM_HOOKS = [
 *   createTieredTollHook({
 *     partnerRouterProgramIds: ['JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4'],
 *     tierBpsOverrides: { pro: 5, enterprise: 0 },
 *   }),
 * ]
 * ```
 */
export function createTieredTollHook(options: TieredTollOptions): GatewayHooks {
  const partnerRouters = new Set(options.partnerRouterProgramIds)

  return {
    onQuoteFee(ctx: GatewayFeeQuoteContext, draft: FeeQuoteDraft): FeeQuoteDraft {
      if (draft.billingMode !== 'self_paying') return draft

      let feeBps = draft.feeBps
      let flatTollUnits = draft.flatTollUnits
      let reason = draft.reason

      if (ctx.op === 'exec_escrow' && ctx.targetProgramId && partnerRouters.has(ctx.targetProgramId)) {
        feeBps = 0
        reason = 'Partner router discount: 0 bps percentage fee (covers Solana transaction fees and rent).'
      }

      const tier = ctx.metadata.tier
      if (
        tier &&
        options.tierBpsOverrides &&
        Object.prototype.hasOwnProperty.call(options.tierBpsOverrides, tier)
      ) {
        const overrideBps = Math.max(0, Math.min(2_000, Math.trunc(options.tierBpsOverrides[tier]!)))
        if (overrideBps < feeBps) {
          feeBps = overrideBps
          reason = `Caller tier "${tier}" fee schedule applied.`
        }
      }
      if (
        tier &&
        options.tierFlatTollOverrides &&
        Object.prototype.hasOwnProperty.call(options.tierFlatTollOverrides, tier)
      ) {
        const overrideToll = options.tierFlatTollOverrides[tier]!
        if (overrideToll >= 0n && overrideToll < flatTollUnits) {
          flatTollUnits = overrideToll
        }
      }

      if (feeBps === draft.feeBps && flatTollUnits === draft.flatTollUnits) {
        return draft
      }

      const prevToll = draft.flatTollUnits
      // Use the exact underlying cost/flat floor from `draft.minFlatFeeUnits` (never drops to 0n on large swaps)
      const baseFloor = draft.minFlatFeeUnits > prevToll ? draft.minFlatFeeUnits - prevToll : 0n
      // Match base pricing (`pricing.ts:536`) floor bps division so discounted tiers never cost more.
      const newBpsUnits =
        ctx.op !== 'transfer' && ctx.amount && ctx.amount > 0n && feeBps > 0
          ? (ctx.amount * BigInt(feeBps)) / 10_000n
          : 0n
      const adjustedCore = newBpsUnits > baseFloor ? newBpsUnits : baseFloor
      const requiredNetUnits = adjustedCore + flatTollUnits

      return {
        ...draft,
        feeBps,
        flatTollUnits,
        minFlatFeeUnits: baseFloor + flatTollUnits,
        requiredNetUnits,
        reason,
      }
    },
  }
}
