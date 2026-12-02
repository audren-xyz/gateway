import { isSafePublicHttpsUrl } from '../../config'
import type {
  GatewayHooks,
  GatewayRequestContext,
  HookDecision,
  PreBroadcastTxSummary,
} from '../../types'

export interface RealtimeRiskApiOptions {
  /** Public HTTPS endpoint accepting `{ chain: "solana", addresses: string[] }`. */
  endpointUrl: string
  /** Optional API key sent as `x-api-key` header. */
  apiKey?: string
  /** Maximum acceptable risk score (0-100); scores above this deny the submission. */
  maxAllowedRiskScore?: number
  /** Request timeout in milliseconds (default 2,500 ms). */
  timeoutMs?: number
}

/**
 * Example `onBeforeBroadcast` recipe: Fail-Closed Real-Time Risk / Sanctions API Screening.
 *
 * Screens every address in `tx.involvedAddresses` (which already includes decoded SPL/Token-2022
 * `owner`, `delegate`, and `closeAuthority` pubkeys from post-simulation state).
 *
 * Privacy & security behavior:
 *   - Fails CLOSED (`503 SCREENING_UNAVAILABLE`) on timeout or upstream error.
 *   - Returns opaque `403 POLICY_DENIED` on risk match (never leaking which address triggered).
 */
export function createRealtimeRiskApiHook(options: RealtimeRiskApiOptions): GatewayHooks {
  const threshold = options.maxAllowedRiskScore ?? 70
  const timeoutMs = Math.max(500, Math.min(5_000, Math.trunc(options.timeoutMs ?? 2_500)))

  return {
    async onBeforeBroadcast(
      _ctx: GatewayRequestContext,
      tx: PreBroadcastTxSummary,
    ): Promise<HookDecision> {
      if (tx.involvedAddresses.length === 0) return { allow: true }
      if (!isSafePublicHttpsUrl(options.endpointUrl)) {
        return {
          allow: false,
          status: 503,
          code: 'SCREENING_UNAVAILABLE',
          error: 'Screening service unavailable.',
        }
      }

      try {
        const res = await fetch(options.endpointUrl, {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            ...(options.apiKey ? { 'x-api-key': options.apiKey } : {}),
          },
          body: JSON.stringify({
            chain: 'solana',
            addresses: tx.involvedAddresses,
          }),
          redirect: 'manual',
          signal: AbortSignal.timeout(timeoutMs),
        })
        if (!res.ok) {
          await res.body?.cancel?.().catch(() => {})
          return {
            allow: false,
            status: 503,
            code: 'SCREENING_UNAVAILABLE',
            error: 'Screening service unavailable.',
          }
        }
        const body = (await res.json()) as unknown
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          return {
            allow: false,
            status: 503,
            code: 'SCREENING_UNAVAILABLE',
            error: 'Screening service returned an invalid payload.',
          }
        }
        const rec = body as { blocked?: unknown; maxRiskScore?: unknown }
        const hasValidBlocked = typeof rec.blocked === 'boolean'
        const hasValidScore =
          typeof rec.maxRiskScore === 'number' && Number.isFinite(rec.maxRiskScore)
        const hasBadBlocked = rec.blocked !== undefined && rec.blocked !== null && !hasValidBlocked
        const hasBadScore =
          rec.maxRiskScore !== undefined && rec.maxRiskScore !== null && !hasValidScore
        if ((!hasValidBlocked && !hasValidScore) || hasBadBlocked || hasBadScore) {
          return {
            allow: false,
            status: 503,
            code: 'SCREENING_UNAVAILABLE',
            error: 'Screening service returned an incomplete verdict.',
          }
        }
        if (rec.blocked === true || (hasValidScore && (rec.maxRiskScore as number) > threshold)) {
          return {
            allow: false,
            status: 403,
            code: 'POLICY_DENIED',
            error: 'Request denied by operator policy.',
          }
        }
        return { allow: true }
      } catch {
        return {
          allow: false,
          status: 503,
          code: 'SCREENING_UNAVAILABLE',
          error: 'Screening service unavailable.',
        }
      }
    },
  }
}
