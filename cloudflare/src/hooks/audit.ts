import { isSafePublicHttpsUrl } from '../config'
import type { GatewayRequestContext, SubmitOutcome } from '../types'

export interface ZeroPiiAuditRecord {
  schema: 'audren-gateway-audit-v1'
  timestamp: string
  requestId: string
  cluster: string
  callerId: string | null
  country: string | null
  op: SubmitOutcome['op']
  status: SubmitOutcome['status']
  httpStatus: number
  signature: string | null
  relayerPubkey: string | null
  feeMode: SubmitOutcome['feeMode']
  feeMint: string | null
  feePaidUnits: string | null
  simulatedCostLamports: string | null
  openedPagesCount: number
  errorCode: string | null
}

/**
 * Construct a strictly zero-PII audit/metering record:
 *   - NEVER includes raw client IP, IP hash, or nullifier hashes.
 */
export function buildZeroPiiAuditRecord(
  ctx: GatewayRequestContext,
  outcome: SubmitOutcome,
): ZeroPiiAuditRecord {
  // Defense-in-depth: never persist synthetic anonymous ZK rate-limit keys (or country) alongside signatures.
  const auditCallerId =
    ctx.callerId && !ctx.callerId.startsWith('holdings:') ? ctx.callerId : null
  return {
    schema: 'audren-gateway-audit-v1',
    timestamp: new Date().toISOString(),
    requestId: ctx.requestId,
    cluster: ctx.cluster,
    callerId: auditCallerId,
    // Omit country on unauthenticated / anonymous ZK requests to avoid correlating geo + on-chain signature
    country: auditCallerId ? ctx.country : null,
    op: outcome.op,
    status: outcome.status,
    httpStatus: outcome.httpStatus,
    signature: outcome.signature,
    relayerPubkey: outcome.relayerPubkey,
    feeMode: outcome.feeMode,
    feeMint: outcome.feeMint,
    feePaidUnits: outcome.feePaidUnits,
    simulatedCostLamports: outcome.simulatedCostLamports,
    openedPagesCount: outcome.openedPagesCount,
    errorCode: outcome.errorCode,
  }
}

/**
 * Opt-in async zero-PII audit & billing archival middleware (`onAfterSubmit`).
 * Executed via `Promise.allSettled()` inside `ctx.waitUntil()` — adds zero latency to HTTP response.
 */
export async function onAuditAfterSubmit(
  ctx: GatewayRequestContext,
  outcome: SubmitOutcome,
): Promise<void> {
  const hasBucket = Boolean(ctx.env.AUDIT_BUCKET)
  const webhookUrl = ctx.env.AUDIT_WEBHOOK_URL?.trim() || ''
  const hasWebhook = Boolean(webhookUrl && isSafePublicHttpsUrl(webhookUrl))
  if (!hasBucket && !hasWebhook) return

  const record = buildZeroPiiAuditRecord(ctx, outcome)
  const serialized = JSON.stringify(record)
  const tasks: Promise<unknown>[] = []

  if (hasBucket && ctx.env.AUDIT_BUCKET) {
    const [yyyy, mm, dd] = record.timestamp.slice(0, 10).split('-')
    const key = `audit/${yyyy}/${mm}/${dd}/${ctx.requestId}.json`
    tasks.push(ctx.env.AUDIT_BUCKET.put(key, serialized))
  }

  if (hasWebhook) {
    const headers: Record<string, string> = { 'content-type': 'application/json' }
    const authHeader = ctx.env.AUDIT_WEBHOOK_AUTH?.trim()
    if (authHeader) headers.authorization = authHeader
    tasks.push(
      fetch(webhookUrl, {
        method: 'POST',
        headers,
        body: serialized,
        redirect: 'manual',
        signal: AbortSignal.timeout(5_000),
      }).then((res) => res.body?.cancel?.().catch(() => {})),
    )
  }

  await Promise.allSettled(tasks)
}
