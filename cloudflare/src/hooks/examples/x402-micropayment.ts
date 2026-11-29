import { isSafePublicHttpsUrl } from '../../config'
import type { GatewayHooks, GatewayRequestContext, HookDecision } from '../../types'

export interface X402MicropaymentOptions {
  /** Facilitator verify endpoint (must be public HTTPS). */
  facilitatorVerifyUrl: string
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
          redirect: 'error',
          signal: AbortSignal.timeout(4_000),
        })
        if (!res.ok) {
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
          metadata: { paymentRail: 'x402' },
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
  }
}
