import { isSafePublicHttpsUrl } from '../../config'
import type { GatewayHooks, GatewayRequestContext, HookDecision } from '../../types'

export interface X402MicropaymentOptions {
  /** Facilitator verify endpoint (must be public HTTPS). */
  facilitatorVerifyUrl: string
  /**
   * Required facilitator settle endpoint (must be public HTTPS) called in `onSettleBeforeBroadcast`
   * (after all veto hooks pass and the Gateway has durably persisted the prepared WAL, immediately
   * before `sendTransaction`) to collect payment. Note: the in-memory maps in this example recipe
   * provide single-isolate replay/retry tracking only; production multi-isolate deployments MUST
   * back replay protection and settle-timeout recovery with durable KV/D1/DO storage.
   */
  facilitatorSettleUrl: string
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
  /** Canonical x402 v2 resource URL advertised in the HTTP 402 challenge (defaults to `https://gateway.audren.xyz/v1/relay/submit`). */
  resourceUrl?: string
  /** Optional Solana `exact` scheme facilitator feePayer pubkey advertised in `paymentRequirements.extra.feePayer`. */
  feePayer?: string
  /**
   * When `false` (default), sets `anonymousIdentity: true` and omits raw x402 payer wallets from
   * `callerId` so optional audit exports cannot link public payer wallets to shielded relay signatures.
   * Set `true` only if you explicitly require payer-wallet attribution in off-chain audit logs.
   */
  exposePayerWalletInAudit?: boolean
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
let nextX402HookSeq = 0

export function createX402MicropaymentHook(options: X402MicropaymentOptions): GatewayHooks {
  const routes = new Set<GatewayRequestContext['route']>(options.protectedRoutes ?? ['submit'])
  const maxCostLamports = options.maxSimulatedCostLamports ?? 15_000_000n
  const IN_FLIGHT_TTL_MS = 60_000
  const MAX_IN_FLIGHT_PAYMENT_SIGS = 4_096
  // Isolate-level replay + in-flight TOCTOU guard mapping `paymentSig -> submitPayloadSha256`
  // so an exact payload retry after a lost HTTP response can recover its idempotent receipt
  // without ever permitting a second broadcast or cross-payload replay.
  const seenPaymentSigs = new Map<string, string>()
  // One-shot retry credit granted ONLY by `onBroadcastAborted` when `/settle` succeeded
  // immediately before a definite RPC preflight 422 (e.g., blockhash expired during settle).
  // Carries the original `paymentResponseB64` receipt so the credited retry still returns `PAYMENT-RESPONSE`.
  const abortedRetryCredits = new Map<string, { payloadDigest: string; paymentResponseB64: string }>()
  const seenPaymentResponses = new Map<string, string>()
  const inFlightPaymentSigs = new Map<string, { requestId: string; expiresAtMs: number }>()

  const pruneInFlight = (nowMs: number) => {
    for (const [sig, entry] of inFlightPaymentSigs.entries()) {
      if (entry.expiresAtMs <= nowMs) inFlightPaymentSigs.delete(sig)
    }
  }

  const recordRedeemed = (paymentSig: string, payloadDigest: string, paymentResponseB64?: string) => {
    // Single-entry FIFO eviction instead of wiping all redeemed signatures at once
    if (seenPaymentSigs.size >= 4_096) {
      const oldest = seenPaymentSigs.keys().next().value
      if (oldest !== undefined) {
        seenPaymentSigs.delete(oldest)
        seenPaymentResponses.delete(oldest)
      }
    }
    seenPaymentSigs.set(paymentSig, payloadDigest)
    if (paymentResponseB64 !== undefined) {
      seenPaymentResponses.set(paymentSig, paymentResponseB64)
    }
  }

  const recordAbortedRetryCredit = (
    paymentSig: string,
    payloadDigest: string,
    paymentResponseB64: string,
  ) => {
    if (abortedRetryCredits.size >= 4_096) {
      const oldest = abortedRetryCredits.keys().next().value
      if (oldest !== undefined) abortedRetryCredits.delete(oldest)
    }
    abortedRetryCredits.set(paymentSig, { payloadDigest, paymentResponseB64 })
  }

  // Canonical x402 v2 PaymentRequirements object shared by PAYMENT-REQUIRED challenge,
  // `/verify`, and `/settle` envelopes (https://github.com/x402-foundation/x402/blob/main/specs/x402-specification-v2.md).
  const paymentRequirements = {
    scheme: 'exact',
    network: options.network,
    amount: options.amountBaseUnits,
    asset: options.assetMint,
    payTo: options.payToAddress,
    maxTimeoutSeconds: 60,
    extra: {
      ...(options.feePayer ? { feePayer: options.feePayer } : {}),
      description: 'Audren Gateway per-transaction submission fee',
    },
  }

  const encodeJsonBase64 = (value: unknown): string => {
    const bytes = new TextEncoder().encode(JSON.stringify(value))
    let bin = ''
    for (let i = 0; i < bytes.length; i += 0x8000) {
      bin += String.fromCharCode(...bytes.subarray(i, Math.min(bytes.length, i + 0x8000)))
    }
    return btoa(bin)
  }

  const decodeJsonBase64 = (b64: string): unknown => {
    const bin = atob(b64)
    const bytes = new Uint8Array(bin.length)
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i) & 0xff
    }
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
    return JSON.parse(text) as unknown
  }

  const challengePayload = encodeJsonBase64({
    x402Version: 2,
    resource: {
      url: options.resourceUrl ?? 'https://gateway.audren.xyz/v1/relay/submit',
      description: 'Audren Gateway shielded transaction relay',
      mimeType: 'application/json',
    },
    accepts: [paymentRequirements],
  })

  const decodePaymentPayload = (paymentSig: string): Record<string, unknown> => {
    try {
      const decoded = decodeJsonBase64(paymentSig)
      if (decoded && typeof decoded === 'object' && !Array.isArray(decoded)) {
        return decoded as Record<string, unknown>
      }
    } catch {
      // Fall back to wrapping raw/opaque signature token inside a v2 envelope
    }
    return {
      x402Version: 2,
      accepted: paymentRequirements,
      payload: { signature: paymentSig },
    }
  }

  const settleWithFacilitator = async (
    paymentSig: string,
    rejectStatus: 402 | 403,
    rejectCode: 'PAYMENT_REQUIRED' | 'POLICY_DENIED',
  ): Promise<{ ok: true; paymentResponseB64: string } | { ok: false; denied: HookDecision }> => {
    if (!options.facilitatorSettleUrl || !isSafePublicHttpsUrl(options.facilitatorSettleUrl)) {
      return {
        ok: false,
        denied: {
          allow: false,
          status: 503,
          code: 'POLICY_ERROR',
          error: 'Payment settlement service is misconfigured.',
        },
      }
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
          x402Version: 2,
          paymentPayload: decodePaymentPayload(paymentSig),
          paymentRequirements,
        }),
        redirect: 'manual',
        signal: AbortSignal.timeout(4_000),
      })
      if (!settleRes.ok) {
        await settleRes.body?.cancel?.().catch(() => {})
        if (settleRes.status >= 500) {
          return { ok: false, denied: { allow: false, status: 503, code: 'POLICY_ERROR' } }
        }
        return {
          ok: false,
          denied: {
            allow: false,
            status: rejectStatus,
            code: rejectCode,
            ...(rejectStatus === 402 ? { headers: { 'payment-required': challengePayload } } : {}),
          },
        }
      }
      const settleBody = (await settleRes.json().catch(() => null)) as {
        success?: unknown
      } | null
      if (!settleBody || typeof settleBody !== 'object' || settleBody.success !== true) {
        return {
          ok: false,
          denied: {
            allow: false,
            status: rejectStatus,
            code: rejectCode,
            ...(rejectStatus === 402 ? { headers: { 'payment-required': challengePayload } } : {}),
          },
        }
      }
      return { ok: true, paymentResponseB64: encodeJsonBase64(settleBody) }
    } catch {
      return { ok: false, denied: { allow: false, status: 503, code: 'POLICY_ERROR' } }
    }
  }

  const hookInstanceId = `x402:${++nextX402HookSeq}`
  const isOwnedByThisHook = (ctx: GatewayRequestContext): boolean =>
    routes.has(ctx.route) &&
    ctx.metadata.paymentRail === 'x402' &&
    ctx.metadata.x402HookId === hookInstanceId

  return {
    corsAllowHeaders: ['payment-signature'],
    settleRoutes: Array.from(routes),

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
      const payloadDigest = ctx.metadata.submitPayloadSha256 ?? ''
      const existingInFlight = inFlightPaymentSigs.get(paymentSig)
      if (existingInFlight && existingInFlight.expiresAtMs > nowMs) {
        return {
          allow: false,
          status: 402,
          code: 'PAYMENT_REQUIRED',
          error: 'Payment signature is currently in flight.',
          headers: { 'payment-required': challengePayload },
        }
      }

      // One-shot retry credit after a definite RPC preflight 422 (already settled, never broadcast):
      // allow exactly one fresh broadcast for this exact `(paymentSig, submitPayloadSha256)` without re-settling.
      const credited = abortedRetryCredits.get(paymentSig)
      if (
        ctx.route === 'submit' &&
        credited !== undefined &&
        payloadDigest.length > 0 &&
        credited.payloadDigest === payloadDigest
      ) {
        inFlightPaymentSigs.set(paymentSig, {
          requestId: ctx.requestId,
          expiresAtMs: nowMs + IN_FLIGHT_TTL_MS,
        })
        const exposePayer = options.exposePayerWalletInAudit === true
        return {
          allow: true,
          ...(exposePayer
            ? { callerId: ctx.callerId ?? 'x402-payer' }
            : { anonymousIdentity: true }),
          feeExempt: true,
          metadata: { paymentRail: 'x402', x402HookId: hookInstanceId, paymentSig, x402AbortedRetryCredit: '1' },
        }
      }

      const redeemedDigest = seenPaymentSigs.get(paymentSig)
      if (
        ctx.route === 'submit' &&
        redeemedDigest !== undefined &&
        payloadDigest.length > 0 &&
        redeemedDigest === payloadDigest
      ) {
        // Exact same payload + paymentSig retried after a lost response: allow through strictly so
        // `guard.begin` can return the cached `idempotentReplay` receipt; `onBeforeBroadcast` refuses
        // any fresh broadcast under `x402ReceiptRecoveryOnly`.
        const exposePayer = options.exposePayerWalletInAudit === true
        const storedPaymentResponse = seenPaymentResponses.get(paymentSig)
        return {
          allow: true,
          ...(exposePayer
            ? { callerId: ctx.callerId ?? 'x402-payer' }
            : { anonymousIdentity: true }),
          feeExempt: true,
          metadata: {
            paymentRail: 'x402',
            x402HookId: hookInstanceId,
            paymentSig,
            x402ReceiptRecoveryOnly: '1',
            ...(storedPaymentResponse ? { paymentResponseHeader: storedPaymentResponse } : {}),
          },
        }
      }
      if (redeemedDigest !== undefined) {
        return {
          allow: false,
          status: 402,
          code: 'PAYMENT_REQUIRED',
          error: 'Payment signature has already been redeemed.',
          headers: { 'payment-required': challengePayload },
        }
      }

      if (
        !isSafePublicHttpsUrl(options.facilitatorVerifyUrl) ||
        !options.facilitatorSettleUrl ||
        !isSafePublicHttpsUrl(options.facilitatorSettleUrl)
      ) {
        return {
          allow: false,
          status: 503,
          code: 'POLICY_ERROR',
          error: 'Payment verification/settlement service is misconfigured.',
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
            x402Version: 2,
            paymentPayload: decodePaymentPayload(paymentSig),
            paymentRequirements,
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
        const body = (await res.json().catch(() => null)) as {
          isValid?: unknown
          payer?: unknown
        } | null
        if (!body || typeof body !== 'object' || body.isValid !== true) {
          return {
            allow: false,
            status: 402,
            code: 'PAYMENT_REQUIRED',
            error: 'Payment signature is invalid or insufficient.',
            headers: { 'payment-required': challengePayload },
          }
        }
        const payerStr = typeof body.payer === 'string' && body.payer.trim() ? body.payer.trim() : null

        // Defer settlement for BOTH submit (via `onSettleBeforeBroadcast`) and non-submit routes
        // like `info` / `fee-quote` (via `onSettleBeforeResponse`), keeping the payment reserved
        // in `inFlightPaymentSigs` until the route succeeds with a 2xx response or cleans up in
        // `onAfterResponse` / `onAfterSubmit` on error (e.g. `503 LOW_BALANCE`).
        keepReservedForSubmit = true

        const exposePayer = options.exposePayerWalletInAudit === true
        return {
          allow: true,
          ...(exposePayer
            ? { callerId: ctx.callerId ?? (payerStr ? `x402:${payerStr}` : 'x402-payer') }
            : { anonymousIdentity: true }),
          feeExempt: true,
          metadata: { paymentRail: 'x402', x402HookId: hookInstanceId, paymentSig },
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

    // Phase 1 (veto-only, zero settlement): enforce receipt-recovery guard and cost ceiling
    // alongside all other operator policy hooks (screening, KYC, PoI, risk).
    async onBeforeBroadcast(ctx, tx): Promise<HookDecision> {
      if (!isOwnedByThisHook(ctx)) return { allow: true }
      if (ctx.metadata.x402ReceiptRecoveryOnly === '1') {
        return {
          allow: false,
          status: 402,
          code: 'PAYMENT_REQUIRED',
          error: 'Payment signature was already redeemed and no matching in-flight receipt remains.',
          headers: { 'payment-required': challengePayload },
        }
      }
      const paymentSig = ctx.metadata.paymentSig ?? ''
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
      return { allow: true }
    },

    // Phase 2 (post-veto settlement): runs strictly AFTER every `onBeforeBroadcast` policy hook
    // allowed the submission and the durable WAL entry is prepared.
    async onSettleBeforeBroadcast(ctx): Promise<HookDecision> {
      if (!isOwnedByThisHook(ctx)) return { allow: true }
      const paymentSig = ctx.metadata.paymentSig ?? ''
      const payloadDigest = ctx.metadata.submitPayloadSha256 ?? '*'
      const nowMs = Date.now()
      pruneInFlight(nowMs)

      if (ctx.metadata.x402AbortedRetryCredit === '1') {
        const credited = abortedRetryCredits.get(paymentSig)
        if (!paymentSig || credited === undefined || credited.payloadDigest !== payloadDigest) {
          const cur = inFlightPaymentSigs.get(paymentSig)
          if (cur?.requestId === ctx.requestId) inFlightPaymentSigs.delete(paymentSig)
          return { allow: false, status: 403, code: 'POLICY_DENIED' }
        }
        // Consume one-shot credit right before broadcast (re-credited only if 422 recurs)
        abortedRetryCredits.delete(paymentSig)
        recordRedeemed(paymentSig, payloadDigest, credited.paymentResponseB64)
        const cur = inFlightPaymentSigs.get(paymentSig)
        if (cur?.requestId === ctx.requestId) inFlightPaymentSigs.delete(paymentSig)
        return {
          allow: true,
          ...(credited.paymentResponseB64
            ? { headers: { 'payment-response': credited.paymentResponseB64 } }
            : {}),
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

      inFlightPaymentSigs.set(paymentSig, {
        requestId: ctx.requestId,
        expiresAtMs: nowMs + IN_FLIGHT_TTL_MS,
      })
      try {
        const settleRes = await settleWithFacilitator(paymentSig, 403, 'POLICY_DENIED')
        if (!settleRes.ok) return settleRes.denied
        recordRedeemed(paymentSig, payloadDigest, settleRes.paymentResponseB64)
        return {
          allow: true,
          headers: { 'payment-response': settleRes.paymentResponseB64 },
        }
      } finally {
        const cur = inFlightPaymentSigs.get(paymentSig)
        if (cur?.requestId === ctx.requestId) inFlightPaymentSigs.delete(paymentSig)
      }
    },

    onBroadcastAborted(ctx): void {
      if (!isOwnedByThisHook(ctx)) return
      const paymentSig = ctx.metadata.paymentSig ?? ''
      const payloadDigest = ctx.metadata.submitPayloadSha256 ?? ''
      if (!paymentSig || !payloadDigest) return
      // Payment was just settled for this payload, but RPC rejected preflight (422) before broadcast:
      // grant a one-shot retry credit bound to this exact `(paymentSig, submitPayloadSha256)`.
      if (seenPaymentSigs.get(paymentSig) === payloadDigest) {
        recordAbortedRetryCredit(
          paymentSig,
          payloadDigest,
          seenPaymentResponses.get(paymentSig) ?? '',
        )
      }
    },

    onAfterSubmit(ctx): void {
      if (!isOwnedByThisHook(ctx)) return
      const paymentSig = ctx.metadata.paymentSig ?? ''
      if (!paymentSig) return
      const cur = inFlightPaymentSigs.get(paymentSig)
      if (cur?.requestId === ctx.requestId) {
        inFlightPaymentSigs.delete(paymentSig)
      }
    },

    onIdempotentReplay(ctx): void {
      if (!isOwnedByThisHook(ctx)) return
      const paymentSig = ctx.metadata.paymentSig ?? ''
      if (!paymentSig) return
      const cur = inFlightPaymentSigs.get(paymentSig)
      if (cur?.requestId === ctx.requestId) {
        inFlightPaymentSigs.delete(paymentSig)
      }
    },

    async onSettleBeforeResponse(ctx, response): Promise<HookDecision> {
      if (!isOwnedByThisHook(ctx) || ctx.route === 'submit') return { allow: true }
      if (response.status < 200 || response.status >= 300) return { allow: true }
      const paymentSig = ctx.metadata.paymentSig ?? ''
      if (!paymentSig) return { allow: true }
      try {
        const settleRes = await settleWithFacilitator(paymentSig, 402, 'PAYMENT_REQUIRED')
        if (!settleRes.ok) return settleRes.denied
        recordRedeemed(paymentSig, '*', settleRes.paymentResponseB64)
        return {
          allow: true,
          headers: { 'payment-response': settleRes.paymentResponseB64 },
        }
      } finally {
        const cur = inFlightPaymentSigs.get(paymentSig)
        if (cur?.requestId === ctx.requestId) {
          inFlightPaymentSigs.delete(paymentSig)
        }
      }
    },

    onAfterResponse(ctx): void {
      if (!isOwnedByThisHook(ctx)) return
      const paymentSig = ctx.metadata.paymentSig ?? ''
      if (!paymentSig) return
      const cur = inFlightPaymentSigs.get(paymentSig)
      if (cur?.requestId === ctx.requestId) {
        inFlightPaymentSigs.delete(paymentSig)
      }
    },
  }
}
