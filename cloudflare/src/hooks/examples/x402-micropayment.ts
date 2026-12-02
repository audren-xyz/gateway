import { isSafePublicHttpsUrl } from '../../config'
import type { GatewayHooks, GatewayRequestContext, HookDecision } from '../../types'

export interface X402MicropaymentOptions {
  /** Facilitator verify endpoint (must be public HTTPS). */
  facilitatorVerifyUrl: string
  /** Optional facilitator settle endpoint called in `onBeforeBroadcast` to prevent payment replay. */
  facilitatorSettleUrl?: string
  /** Optional bearer token for the facilitator API. */
  facilitatorAuthHeader?: string
  /** Asset mint accepted by the x402 payment requirement (e.g. USDC mint). */
  assetMint: string
  /** Pay-to recipient address displayed in the HTTP 402 `PAYMENT-REQUIRED` challenge. */
  payToAddress: string
  /** Required payment amount in atomic base units (e.g. `"10000"` = 0.01 USDC). */
  amountBaseUnits: string
  /** Network identifier in CAIP-2 / x402 notation (e.g. `"solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"`). */
  network: string
  /** Maximum simulated Solana cost in lamports covered by one x402 micropayment (default `15_000_000n` = 0.015 SOL). */
  maxSimulatedCostLamports?: bigint
  /** Routes that require x402 payment (`['submit']` by default). */
  protectedRoutes?: readonly GatewayRequestContext['route'][]
}

/**
 * Example `onRequest` recipe: HTTP 402 x402 Per-Request Micropayment Gate.
 *
 * When a request lacks a valid `PAYMENT-SIGNATURE` header on a protected route:
 *   - Returns HTTP `402` with `code: "PAYMENT_REQUIRED"` and a base64 JSON `PAYMENT-REQUIRED` header.
 *   - Operators MUST add `"payment-signature"` to `CORS_EXTRA_ALLOW_HEADERS` so browser wallets can
 *     send the header cross-origin.
 * When a `PAYMENT-SIGNATURE` header is present:
 *   - Verifies it against the configured x402 facilitator and marks the caller `feeExempt: true`
 *     so the Gateway covers Solana transaction fees, priority fees, and rent without extra on-chain fees.
 */
export function createX402MicropaymentHook(options: X402MicropaymentOptions): GatewayHooks {
  const routes = new Set<GatewayRequestContext['route']>(options.protectedRoutes ?? ['submit'])
  const maxCostLamports = options.maxSimulatedCostLamports ?? 15_000_000n
  // Isolate-level replay + in-flight TOCTOU guard; production operators should additionally pass
  // `facilitatorSettleUrl` so the x402 facilitator atomically settles and invalidates the payment nonce across isolates.
  const seenPaymentSigs = new Set<string>()
  const inFlightPaymentSigs = new Set<string>()

  const challengePayload = btoa(
    JSON.stringify({
      x402Version: 2,
      scheme: 'exact',
      network: options.network,
      asset: options.assetMint,
      payTo: options.payToAddress,
      maxAmountRequired: options.amountBaseUnits,
      description: 'Audren Gateway per-transaction submission fee',
    }),
  )

  return {
    async onRequest(ctx: GatewayRequestContext): Promise<HookDecision> {
      if (!routes.has(ctx.route)) return { allow: true }
      if (ctx.feeExempt) return { allow: true }

      const paymentSig = ctx.request.headers.get('payment-signature')?.trim() ?? ''
      if (!paymentSig) {
        return {
          allow: false,
          status: 402,
          code: 'PAYMENT_REQUIRED',
          error: 'Valid PAYMENT-SIGNATURE header is required for this endpoint.',
          headers: {
            'payment-required': challengePayload,
          },
        }
      }
      if (seenPaymentSigs.has(paymentSig) || inFlightPaymentSigs.has(paymentSig)) {
        return {
          allow: false,
          status: 402,
          code: 'PAYMENT_REQUIRED',
          error: 'Payment signature has already been redeemed or is currently in flight.',
          headers: { 'payment-required': challengePayload },
        }
      }

      if (!isSafePublicHttpsUrl(options.facilitatorVerifyUrl)) {
        return {
          allow: false,
          status: 503,
          code: 'POLICY_ERROR',
          error: 'Payment verification service is misconfigured.',
        }
      }

      try {
        const res = await fetch(options.facilitatorVerifyUrl, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            ...(options.facilitatorAuthHeader
              ? { authorization: options.facilitatorAuthHeader }
              : {}),
          },
          body: JSON.stringify({
            paymentSignature: paymentSig,
            network: options.network,
            asset: options.assetMint,
            payTo: options.payToAddress,
            amount: options.amountBaseUnits,
          }),
          redirect: 'manual',
          signal: AbortSignal.timeout(4_000),
        })
        if (!res.ok) {
          await res.body?.cancel?.().catch(() => {})
          if (res.status >= 500) {
            return {
              allow: false,
              status: 503,
              code: 'POLICY_ERROR',
              error: 'Payment verification service unavailable.',
            }
          }
          return {
            allow: false,
            status: 402,
            code: 'PAYMENT_REQUIRED',
            error: 'Payment signature rejected by facilitator.',
            headers: { 'payment-required': challengePayload },
          }
        }
        const body = (await res.json()) as { valid?: unknown; payer?: unknown } | null
        if (!body || typeof body !== 'object' || body.valid !== true) {
          return {
            allow: false,
            status: 402,
            code: 'PAYMENT_REQUIRED',
            error: 'Payment signature is invalid or insufficient.',
            headers: { 'payment-required': challengePayload },
          }
        }
        const payerStr = typeof body.payer === 'string' && body.payer.trim() ? body.payer.trim() : null
        return {
          allow: true,
          callerId: ctx.callerId ?? (payerStr ? `x402:${payerStr}` : 'x402-payer'),
          feeExempt: true,
          metadata: { paymentRail: 'x402', paymentSig },
        }
      } catch {
        return {
          allow: false,
          status: 503,
          code: 'POLICY_ERROR',
          error: 'Payment verification service unavailable.',
        }
      }
    },

    async onBeforeBroadcast(ctx, tx): Promise<HookDecision> {
      if (ctx.metadata.paymentRail !== 'x402') return { allow: true }
      // Prevent micropayment-vs-rent arbitrage (e.g. $0.01 covering a 0.05 SOL batch/ATA burst)
      if (tx.simulatedCostLamports > maxCostLamports) {
        return {
          allow: false,
          status: 403,
          code: 'POLICY_DENIED',
          error: 'Simulated transaction cost exceeds x402 micropayment allowance.',
        }
      }
      const paymentSig = ctx.metadata.paymentSig ?? ''
      if (!paymentSig || seenPaymentSigs.has(paymentSig) || inFlightPaymentSigs.has(paymentSig)) {
        return { allow: false, status: 403, code: 'POLICY_DENIED' }
      }
      // Reserve synchronously BEFORE awaiting `/settle` so concurrent duplicate submissions
      // in the same isolate cannot race past the replay check.
      inFlightPaymentSigs.add(paymentSig)
      try {
        if (options.facilitatorSettleUrl) {
          if (!isSafePublicHttpsUrl(options.facilitatorSettleUrl)) {
            return { allow: false, status: 503, code: 'POLICY_ERROR' }
          }
          try {
            const settleRes = await fetch(options.facilitatorSettleUrl, {
              method: 'POST',
              headers: {
                'content-type': 'application/json',
                ...(options.facilitatorAuthHeader
                  ? { authorization: options.facilitatorAuthHeader }
                  : {}),
              },
              body: JSON.stringify({
                paymentSignature: paymentSig,
                network: options.network,
                asset: options.assetMint,
                payTo: options.payToAddress,
                amount: options.amountBaseUnits,
              }),
              redirect: 'manual',
              signal: AbortSignal.timeout(4_000),
            })
            if (!settleRes.ok) {
              await settleRes.body?.cancel?.().catch(() => {})
              if (settleRes.status >= 500) {
                return { allow: false, status: 503, code: 'POLICY_ERROR' }
              }
              return { allow: false, status: 403, code: 'POLICY_DENIED' }
            }
            const settleBody = (await settleRes.json().catch(() => null)) as {
              success?: unknown
              settled?: unknown
            } | null
            if (
              !settleBody ||
              typeof settleBody !== 'object' ||
              (settleBody.success !== true && settleBody.settled !== true)
            ) {
              return { allow: false, status: 403, code: 'POLICY_DENIED' }
            }
          } catch {
            return { allow: false, status: 503, code: 'POLICY_ERROR' }
          }
        }
        // Single-entry FIFO eviction instead of wiping all redeemed signatures at once
        if (seenPaymentSigs.size >= 4_096) {
          const oldest = seenPaymentSigs.values().next().value
          if (oldest !== undefined) seenPaymentSigs.delete(oldest)
        }
        seenPaymentSigs.add(paymentSig)
        return { allow: true }
      } finally {
        inFlightPaymentSigs.delete(paymentSig)
      }
    },
  }
}
