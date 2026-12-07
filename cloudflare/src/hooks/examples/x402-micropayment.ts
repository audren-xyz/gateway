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
 *   - Automatically registers `"payment-signature"` in `corsAllowHeaders` so browser wallets can
 *     send the header cross-origin without extra `CORS_EXTRA_ALLOW_HEADERS` configuration.
 * When a `PAYMENT-SIGNATURE` header is present:
 *   - Verifies it against the configured x402 facilitator and marks the caller `feeExempt: true`
 *     so the Gateway covers Solana transaction fees, priority fees, and rent without extra on-chain fees.
 */
export function createX402MicropaymentHook(options: X402MicropaymentOptions): GatewayHooks {
  const routes = new Set<GatewayRequestContext['route']>(options.protectedRoutes ?? ['submit'])
  const maxCostLamports = options.maxSimulatedCostLamports ?? 15_000_000n
  const IN_FLIGHT_TTL_MS = 60_000
  const MAX_IN_FLIGHT_PAYMENT_SIGS = 4_096
  // Isolate-level replay + in-flight TOCTOU guard; production operators should additionally pass
  // `facilitatorSettleUrl` so the x402 facilitator atomically settles and invalidates the payment nonce across isolates.
  const seenPaymentSigs = new Set<string>()
  const inFlightPaymentSigs = new Map<string, { requestId: string; expiresAtMs: number }>()

  const pruneInFlight = (nowMs: number) => {
    for (const [sig, entry] of inFlightPaymentSigs.entries()) {
      if (entry.expiresAtMs <= nowMs) inFlightPaymentSigs.delete(sig)
    }
  }

  const recordRedeemed = (paymentSig: string) => {
    // Single-entry FIFO eviction instead of wiping all redeemed signatures at once
    if (seenPaymentSigs.size >= 4_096) {
      const oldest = seenPaymentSigs.values().next().value
      if (oldest !== undefined) seenPaymentSigs.delete(oldest)
    }
    seenPaymentSigs.add(paymentSig)
  }

  const settleWithFacilitator = async (
    paymentSig: string,
    rejectStatus: 402 | 403,
    rejectCode: 'PAYMENT_REQUIRED' | 'POLICY_DENIED',
  ): Promise<HookDecision | null> => {
    if (!options.facilitatorSettleUrl) return null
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
        return {
          allow: false,
          status: rejectStatus,
          code: rejectCode,
          ...(rejectStatus === 402 ? { headers: { 'payment-required': challengePayload } } : {}),
        }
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
        return {
          allow: false,
          status: rejectStatus,
          code: rejectCode,
          ...(rejectStatus === 402 ? { headers: { 'payment-required': challengePayload } } : {}),
        }
      }
      return null
    } catch {
      return { allow: false, status: 503, code: 'POLICY_ERROR' }
    }
  }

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
    corsAllowHeaders: ['payment-signature'],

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
      const nowMs = Date.now()
      pruneInFlight(nowMs)
      const existingInFlight = inFlightPaymentSigs.get(paymentSig)
      if (seenPaymentSigs.has(paymentSig) || (existingInFlight && existingInFlight.expiresAtMs > nowMs)) {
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

      if (inFlightPaymentSigs.size >= MAX_IN_FLIGHT_PAYMENT_SIGS) {
        return {
          allow: false,
          status: 503,
          code: 'POLICY_ERROR',
          error: 'Payment verification queue full; retry shortly.',
        }
      }

      // Reserve synchronously BEFORE awaiting `/verify` so concurrent duplicate requests
      // in the same isolate cannot race past the replay check.
      inFlightPaymentSigs.set(paymentSig, {
        requestId: ctx.requestId,
        expiresAtMs: nowMs + IN_FLIGHT_TTL_MS,
      })
      let keepReservedForSubmit = false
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

        // Non-submit protected routes (e.g. `info`, `fee-quote`) never execute `onBeforeBroadcast`,
        // so settle and mark redeemed right here to prevent infinite replay.
        if (ctx.route !== 'submit') {
          const settleDenied = await settleWithFacilitator(paymentSig, 402, 'PAYMENT_REQUIRED')
          if (settleDenied) return settleDenied
          recordRedeemed(paymentSig)
        } else {
          // Keep reserved for this submit request until `onBeforeBroadcast` settles or `onAfterSubmit` cleans up.
          keepReservedForSubmit = true
        }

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
      } finally {
        if (!keepReservedForSubmit) {
          const cur = inFlightPaymentSigs.get(paymentSig)
          if (cur?.requestId === ctx.requestId) inFlightPaymentSigs.delete(paymentSig)
        }
      }
    },

    async onBeforeBroadcast(ctx, tx): Promise<HookDecision> {
      if (ctx.metadata.paymentRail !== 'x402') return { allow: true }
      const paymentSig = ctx.metadata.paymentSig ?? ''
      const nowMs = Date.now()
      pruneInFlight(nowMs)

      // Prevent micropayment-vs-rent arbitrage (e.g. $0.01 covering a 0.05 SOL batch/ATA burst)
      if (tx.simulatedCostLamports > maxCostLamports) {
        const cur = inFlightPaymentSigs.get(paymentSig)
        if (cur?.requestId === ctx.requestId) inFlightPaymentSigs.delete(paymentSig)
        return {
          allow: false,
          status: 403,
          code: 'POLICY_DENIED',
          error: 'Simulated transaction cost exceeds x402 micropayment allowance.',
        }
      }

      const existingInFlight = inFlightPaymentSigs.get(paymentSig)
      if (
        !paymentSig ||
        seenPaymentSigs.has(paymentSig) ||
        (existingInFlight &&
          existingInFlight.expiresAtMs > nowMs &&
          existingInFlight.requestId !== ctx.requestId)
      ) {
        return { allow: false, status: 403, code: 'POLICY_DENIED' }
      }

      if (
        !inFlightPaymentSigs.has(paymentSig) &&
        inFlightPaymentSigs.size >= MAX_IN_FLIGHT_PAYMENT_SIGS
      ) {
        return {
          allow: false,
          status: 503,
          code: 'POLICY_ERROR',
          error: 'Payment verification queue full; retry shortly.',
        }
      }

      // Reserve/refresh synchronously BEFORE awaiting `/settle` so concurrent duplicate submissions
      // in the same isolate cannot race past the replay check.
      inFlightPaymentSigs.set(paymentSig, {
        requestId: ctx.requestId,
        expiresAtMs: nowMs + IN_FLIGHT_TTL_MS,
      })
      try {
        const settleDenied = await settleWithFacilitator(paymentSig, 403, 'POLICY_DENIED')
        if (settleDenied) return settleDenied
        recordRedeemed(paymentSig)
        return { allow: true }
      } finally {
        const cur = inFlightPaymentSigs.get(paymentSig)
        if (cur?.requestId === ctx.requestId) inFlightPaymentSigs.delete(paymentSig)
      }
    },

    onAfterSubmit(ctx): void {
      if (ctx.metadata.paymentRail !== 'x402') return
      const paymentSig = ctx.metadata.paymentSig ?? ''
      if (!paymentSig) return
      const cur = inFlightPaymentSigs.get(paymentSig)
      if (cur?.requestId === ctx.requestId) {
        inFlightPaymentSigs.delete(paymentSig)
      }
    },

    onIdempotentReplay(ctx): void {
      if (ctx.metadata.paymentRail !== 'x402') return
      const paymentSig = ctx.metadata.paymentSig ?? ''
      if (!paymentSig) return
      const cur = inFlightPaymentSigs.get(paymentSig)
      if (cur?.requestId === ctx.requestId) {
        inFlightPaymentSigs.delete(paymentSig)
      }
    },
  }
}
