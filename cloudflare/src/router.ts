import {
  MAX_VAULT_GUARD_WINDOW_SLOTS,
  decodeAudrenProgramError,
  decodeSiblingPage,
} from '@audren-xyz/sdk'
import { sha256 } from '@noble/hashes/sha2.js'
import {
  GATEWAY_SPEC_VERSION,
  INFO_BALANCE_CACHE_TTL_MS,
  LOW_BALANCE_LAMPORTS,
  MAX_POST_BODY_BYTES,
  MAX_PRIORITY_FEE_LAMPORTS,
  MAX_SELF_PAY_OPEN_PAGE_OUTFLOW_LAMPORTS,
  MAX_TX_OUTFLOW_LAMPORTS,
  MAX_UNTRUSTED_CPI_PRIORITY_FEE_LAMPORTS,
  OPEN_PAGE_GRACE_TTL_MS,
  RFC7230_TOKEN_RE,
  loadGatewayConfig,
  loadRelayerFvk,
  loadRelayerSigners,
  type GatewayConfig,
  type RelayerFvkBundle,
  type RelayerSigner,
} from './config'
import { runOpenPageLookahead } from './cron/open-page-lookahead'
import { reconcilePendingBroadcasts } from './cron/reconcile'
import { runWsolRefill } from './cron/refill'
import {
  CU_LIMIT_SETUP_ATA_CLASSIC,
  CU_LIMIT_SETUP_ATA_TOKEN_2022,
  FirewallError,
  MAX_CU_TX_CEILING,
  computeCalibratedAudrenCu,
  resolveShieldedCm2Fees,
  validateGatewaySubmission,
  validateTargetProgramAdmission,
  type FirewallVerdict,
  type ValidatedSetupAta,
} from './firewall'
import { OPEN_PAGE_LOCK_TTL_MS, type RelayGuardRpc } from './guard-core'
import { resolveGatewayHooks } from './hooks'
import {
  QUOTE_TTL_SEC,
  computeFeeQuoteDraft,
  estimateAtaRentLamports,
  estimateTxCostLamports,
  fetchOptInMintPricesUsd,
  grossUpToken2022Amount,
  isMintSelfPayEligibleForOp,
} from './pricing'
import {
  ASSET_MODE_PUBLIC,
  BUNDLES_PER_PAGE,
  KEMS_PER_PAGE,
  MEMO_NOTES_PER_PAGE,
  NF_PER_PAGE,
  PAUSE_HARD_FREEZE,
  PAUSE_OPEN,
  PAUSE_SOFT,
  PROTOCOL_VERSION,
  SIBLINGS_PER_PAGE,
  SUBROOTS_PER_PAGE,
  SUBROOT_CHUNK_BUNDLES,
  TAG_EXEC_VIA_ESCROW,
  TAG_TRANSACT,
  VK_ID_DEFAULT,
  computeOpenPageIxCuLimit,
  computeToken2022AtaByteLen,
  decodePoolState,
  decodeVaultGuard,
  deriveGuardianPda,
  derivePoolPda,
  deriveRentVaultPda,
  deriveRootsPda,
  deriveTreePda,
  deriveVaultAuthPda,
  deriveVaultGuardPda,
  evaluateVaultGuardOutflow,
  listReferencedPageSlots,
} from './solana/audren'
import {
  CLASSIC_TOKEN_PROGRAM_ID_STR,
  SOLANA_TX_V1_MAX_ACCOUNTS,
  SOLANA_TX_V1_MAX_SIZE,
  SYSTEM_PROGRAM_ID_STR,
  TOKEN_2022_PROGRAM_ID_STR,
  WSOL_MINT_STR,
  base58Decode,
  base58Encode,
  buildAndSignV1Transaction,
  buildUnsignedV1TransactionForSimulation,
  buildCreateAtaIdempotentIx,
  deriveAta,
  estimateV1TxWireLen,
  isValidPubkey,
  readSplTokenAccountAmount,
  timingSafeEqualStr,
  toHex,
  utf8,
} from './solana/codec'
import {
  PROACTIVE_OPEN_PAGE_WIRE_BYTES,
  computeOpenPageDeficits,
  planBatchMissingOpenPageIxs,
  planRolloverOpenPages,
  withOpenPageMaxPayerDeficit,
  type FetchedAccountMeta,
  type RentFloors,
} from './solana/open-page'
import {
  RpcClusterMismatchError,
  SolanaRpcJsonError,
  applyPoolStateToRentSchedule,
  applyToken2022FeeHaircut,
  confirmSignature,
  fetchCurrentEpoch,
  fetchLiveRentSchedule,
  clearGenesisHashCacheForTests,
  clearRentCache,
  fetchMintMetasWithData,
  fetchMultipleAccounts,
  fetchMultipleAccountsWithContext,
  getCachedLiveRentSchedule,
  hasVerifiedRpcGenesis,
  isDefiniteSendPreflightRejection,
  isSendBlockhashNotFoundError,
  parseWorstCaseToken2022TransferFee,
  rpcCall,
  sendSignedTransaction,
  simulateV1Transaction,
  verifyRpcGenesisHash,
  type LiveRentSchedule,
  type RpcAccountInfo,
  type SimulationResult,
} from './solana/rpc'
import { buildInvolvedAddresses, filterSplAccountsForScreening } from './solana/spl-decode'
import type {
  AudrenOpKind,
  CallerFeeOverride,
  FeeQuoteDraft,
  GatewayEnv,
  GatewayFeeQuoteContext,
  GatewayHooks,
  GatewayRequestContext,
  GatewayRoute,
  HookDecision,
  InnocenceProofPayload,
  PreBroadcastTxSummary,
  RelaySubmitRequest,
  SolanaInstruction,
  SubmitOutcome,
} from './types'


interface BalanceCacheEntry {
  lamports: bigint
  fetchedAtMs: number
}

const PAYER_BALANCE_CACHE = new Map<string, BalanceCacheEntry>()
const PAYER_BALANCE_INFLIGHT = new Map<string, Promise<Map<string, bigint>>>()

export function computeExecSimGrossOutBasisFromBalances(params: {
  preVaultOut: bigint
  postVaultOut: bigint
  vaultIn: string
  vaultOut: string
  amountIn: bigint
  relayerFeeAmount: bigint
  feeOnOutput: boolean
  minAmountOut: bigint
  simFeeDelta: bigint
  /**
   * Exact on-chain `net_refund` stamped into `SiblingRecord::ExecViaEscrow` when
   * `vaultOut === vaultIn` and `EXEC_FLAG_REFUND_LEFTOVER` is active (mixed-mode WSOL SPL/native-SOL
   * partial fills return unused principal to the same vault as swap proceeds).
   */
  simNetRefund?: bigint
}): bigint {
  // On same-mint ExecViaEscrow (vaultOut === vaultIn), on-chain funding transfers `amountIn`
  // (plus `relayerFeeAmount` when fee is paid on the input leg) out of the vault BEFORE the
  // external CPI returns settlement proceeds (program/src/lib.rs:2429-2455, 2743).
  // Rebase `preVaultOut` by `-totalInOutflow` and deduct any refunded principal (`simNetRefund`)
  // so whole-tx simulation matches on-chain grossOut exactly.
  const sameVault = params.vaultOut === params.vaultIn
  const totalInOutflow = params.amountIn + (params.feeOnOutput ? 0n : params.relayerFeeAmount)
  const effectivePreVaultOut =
    sameVault && params.preVaultOut >= totalInOutflow
      ? params.preVaultOut - totalInOutflow
      : params.preVaultOut
  const rawVaultOutDelta =
    params.postVaultOut > effectivePreVaultOut ? params.postVaultOut - effectivePreVaultOut : 0n
  const refundDeduct = sameVault && params.simNetRefund && params.simNetRefund > 0n ? params.simNetRefund : 0n
  const vaultOutDelta = rawVaultOutDelta > refundDeduct ? rawVaultOutDelta - refundDeduct : 0n
  // Only add `simFeeDelta` to output-mint grossOut when the fee was actually deducted from the output leg.
  const outputFeeDelta = params.feeOnOutput ? params.simFeeDelta : 0n
  const simGrossOut = vaultOutDelta + outputFeeDelta
  return simGrossOut > params.minAmountOut ? simGrossOut : params.minAmountOut
}

export function extractSimExecNetRefundFromSiblingPages(
  nf0Bytes: Uint8Array,
  siblingPages: readonly (Uint8Array | undefined)[],
): bigint {
  for (const raw of siblingPages) {
    if (!raw || raw.byteLength === 0) continue
    try {
      const page = decodeSiblingPage(raw)
      for (let i = page.records.length - 1; i >= 0; i--) {
        const rec = page.records[i]!
        if (
          rec.kind === 'exec' &&
          rec.nf0.length === nf0Bytes.length &&
          rec.nf0.every((b, idx) => b === nf0Bytes[idx])
        ) {
          return rec.netRefund
        }
      }
    } catch {
      // Ignore uninitialized or unrelated page bytes; caller fails closed if sibling watch was missing.
    }
  }
  return 0n
}

export function clearGatewayRuntimeCaches(): void {
  PAYER_BALANCE_CACHE.clear()
  PAYER_BALANCE_INFLIGHT.clear()
  clearRentCache()
  clearGenesisHashCacheForTests()
}

export interface GatewayGeoInfo {
  country: string | null
  regionCode: string | null
}

export interface HandleGatewayOptions {
  extraHooks?: readonly GatewayHooks[]
  guardOverride?: RelayGuardRpc
  /** Alias for `guardOverride` used by runtime-agnostic `@audren-xyz/gateway-core` embedders. */
  guard?: RelayGuardRpc
  /**
   * Optional client IP extractor for non-Cloudflare runtimes (Node.js, Bun, Deno, reverse proxies).
   * In Cloudflare Workers (`request.cf` present), defaults to `cf-connecting-ip`; outside
   * Cloudflare without an explicit trusted resolver, defaults to `'unknown'` so untrusted clients
   * cannot spoof `cf-connecting-ip` to multiply per-IP quotas.
   */
  getClientIp?: (request: Request) => string
  /**
   * Optional GeoIP extractor for non-Cloudflare runtimes (Node.js, Bun, Deno, reverse proxies).
   * Defaults to Cloudflare's `request.cf?.country` and `request.cf?.regionCode`.
   */
  getGeo?: (request: Request) => GatewayGeoInfo
}

export interface ExecutionCtxLike {
  waitUntil(promise: Promise<unknown>): void
}

function getCorsHeaders(request: Request, cfg: GatewayConfig): Record<string, string> {
  const allowHeaders = Array.from(
    new Set(['content-type', 'authorization', 'x-api-key', ...cfg.corsExtraAllowHeaders]),
  ).join(', ')
  const base: Record<string, string> = {
    'access-control-allow-methods': 'GET, POST, OPTIONS',
    'access-control-allow-headers': allowHeaders,
    'access-control-expose-headers':
      'retry-after, www-authenticate, payment-required, payment-response, x-audren-holdings-challenge',
    'access-control-max-age': '86400',
    'x-content-type-options': 'nosniff',
    'cache-control': 'no-store',
    'referrer-policy': 'no-referrer',
  }
  if (cfg.corsOrigins === '*') {
    base['access-control-allow-origin'] = '*'
  } else {
    const origin = request.headers.get('origin')?.trim().replace(/\/+$/, '') ?? ''
    if (origin && cfg.corsOrigins.includes(origin)) {
      base['access-control-allow-origin'] = origin
      base.vary = 'Origin'
    }
  }
  return base
}

function jsonResponse(
  request: Request,
  cfg: GatewayConfig,
  body: unknown,
  status = 200,
  extraHeaders?: Readonly<Record<string, string>>,
): Response {
  const headers: Record<string, string> = {
    ...getCorsHeaders(request, cfg),
    'content-type': 'application/json; charset=utf-8',
    ...(extraHeaders ?? {}),
  }
  return new Response(JSON.stringify(body), { status, headers })
}

function errorResponse(
  request: Request,
  cfg: GatewayConfig,
  status: number,
  code: string,
  error: string,
  extra?: {
    retryAfterSec?: number
    signature?: string
    headers?: Readonly<Record<string, string>>
  },
): Response {
  const headers: Record<string, string> = { ...(extra?.headers ?? {}) }
  if (extra?.retryAfterSec && extra.retryAfterSec > 0) {
    headers['retry-after'] = String(Math.trunc(extra.retryAfterSec))
  }
  return jsonResponse(
    request,
    cfg,
    {
      error,
      code,
      ...(extra?.retryAfterSec ? { retryAfterSec: Math.trunc(extra.retryAfterSec) } : {}),
      ...(extra?.signature ? { signature: extra.signature } : {}),
    },
    status,
    headers,
  )
}

function getGuardStub(env: GatewayEnv, opts?: HandleGatewayOptions): RelayGuardRpc {
  const injected = opts?.guardOverride ?? opts?.guard
  if (injected) return injected
  if (!env.RELAY_GUARD) {
    throw new Error(
      'Gateway requires either env.RELAY_GUARD (Cloudflare DO) or opts.guard (RelayGuardRpc).',
    )
  }
  const id = env.RELAY_GUARD.idFromName('global')
  return env.RELAY_GUARD.get(id) as unknown as RelayGuardRpc
}

function buildInitialRequestContext(
  request: Request,
  env: GatewayEnv,
  cfg: GatewayConfig,
  route: GatewayRoute,
  opts?: HandleGatewayOptions,
): GatewayRequestContext {
  const cf = (request as Request & { cf?: { country?: string; regionCode?: string } }).cf
  let country: string | null = typeof cf?.country === 'string' ? cf.country : null
  let regionCode: string | null = typeof cf?.regionCode === 'string' ? cf.regionCode : null
  if (opts?.getGeo) {
    const geo = opts.getGeo(request)
    country = typeof geo?.country === 'string' && geo.country.trim() ? geo.country.trim() : null
    regionCode =
      typeof geo?.regionCode === 'string' && geo.regionCode.trim() ? geo.regionCode.trim() : null
  }
  const rawIp = opts?.getClientIp
    ? opts.getClientIp(request)
    : cf !== undefined
      ? request.headers.get('cf-connecting-ip')
      : null
  const clientIp = typeof rawIp === 'string' && rawIp.trim() ? rawIp.trim() : 'unknown'
  return {
    requestId: crypto.randomUUID(),
    route,
    cluster: cfg.cluster,
    request,
    env,
    country,
    regionCode,
    clientIp,
    callerId: null,
    rateLimitKey: null,
    anonymousIdentity: false,
    feeExempt: false,
    rateLimitPerMin: null,
    feeOverride: null,
    metadata: Object.freeze({}),
  }
}

const ALLOWED_HOOK_DENY_STATUSES = new Set<401 | 402 | 403 | 429 | 503>([401, 402, 403, 429, 503])

function sanitizeHookDenyDecision(
  decision: Extract<HookDecision, { allow: false }>,
): Extract<HookDecision, { allow: false }> {
  const status: 401 | 402 | 403 | 429 | 503 = ALLOWED_HOOK_DENY_STATUSES.has(decision.status)
    ? decision.status
    : 403
  const code =
    typeof decision.code === 'string' && /^[A-Z0-9_]{2,64}$/.test(decision.code)
      ? decision.code
      : status === 503
        ? 'POLICY_ERROR'
        : 'POLICY_DENIED'
  return { ...decision, status, code }
}

async function runOnRequestHooks(
  hooks: readonly GatewayHooks[],
  initialCtx: GatewayRequestContext,
  execCtx?: ExecutionCtxLike,
): Promise<{ ok: true; ctx: GatewayRequestContext } | { ok: false; decision: Extract<HookDecision, { allow: false }> }> {
  let ctx = initialCtx
  const ranHooks: GatewayHooks[] = []
  const emitPartialRejection = (decision: Extract<HookDecision, { allow: false }>) => {
    if (ranHooks.length === 0) return
    if (ctx.route === 'submit' && execCtx) {
      scheduleAfterSubmitHooks(
        hooks,
        ctx,
        {
          op: 'transfer',
          status: 'rejected',
          httpStatus: decision.status,
          signature: null,
          relayerPubkey: null,
          feeMode: ctx.feeExempt ? 'exempt' : 'sponsored',
          feeMint: null,
          feePaidUnits: null,
          simulatedCostLamports: null,
          openedPagesCount: 0,
          errorCode: decision.code,
        },
        execCtx,
      )
    } else if (ctx.route !== 'submit') {
      // Codex L09: ensure earlier GET hooks (e.g., x402 inFlightPaymentSigs) always release on later hook denial
      runOnAfterResponseHooks(ranHooks, ctx, decision.status)
    }
  }
  for (const hook of hooks) {
    if (!hook.onRequest) continue
    let decision: HookDecision
    try {
      decision = await hook.onRequest(ctx)
    } catch {
      const failDecision: Extract<HookDecision, { allow: false }> = {
        allow: false,
        status: 503,
        code: 'POLICY_ERROR',
        error: 'Policy hook failed.',
      }
      emitPartialRejection(failDecision)
      return {
        ok: false,
        decision: failDecision,
      }
    }
    if (!decision.allow) {
      const safeDecision = sanitizeHookDenyDecision(decision)
      emitPartialRejection(safeDecision)
      return { ok: false, decision: safeDecision }
    }
    ranHooks.push(hook)
    const mergedMetadata = decision.metadata
      ? Object.freeze({ ...ctx.metadata, ...decision.metadata })
      : ctx.metadata
    const mergedOverride: CallerFeeOverride | null = decision.feeOverride
      ? { ...(ctx.feeOverride ?? {}), ...decision.feeOverride }
      : ctx.feeOverride
    const nextCallerId = decision.callerId ?? ctx.callerId
    const nextAnonymousIdentity =
      decision.callerId && !decision.anonymousIdentity
        ? false
        : decision.anonymousIdentity
          ? true
          : ctx.anonymousIdentity
    const nextRateLimitPerMin =
      decision.rateLimitPerMin !== undefined
        ? ctx.rateLimitPerMin !== null
          ? Math.max(ctx.rateLimitPerMin, decision.rateLimitPerMin)
          : decision.rateLimitPerMin
        : ctx.rateLimitPerMin
    ctx = {
      ...ctx,
      callerId: nextCallerId,
      rateLimitKey: decision.rateLimitKey ?? ctx.rateLimitKey,
      anonymousIdentity: nextAnonymousIdentity,
      feeExempt: decision.feeExempt !== undefined ? decision.feeExempt : ctx.feeExempt,
      rateLimitPerMin: nextRateLimitPerMin,
      feeOverride: mergedOverride,
      metadata: mergedMetadata,
    }
  }
  return { ok: true, ctx }
}

async function runOnQuoteFeeHooks(
  hooks: readonly GatewayHooks[],
  quoteCtx: GatewayFeeQuoteContext,
  initialDraft: FeeQuoteDraft,
): Promise<{ ok: true; draft: FeeQuoteDraft } | { ok: false; decision: Extract<HookDecision, { allow: false }> }> {
  let draft = initialDraft
  for (const hook of hooks) {
    if (!hook.onQuoteFee) continue
    let result: FeeQuoteDraft | HookDecision
    try {
      result = await hook.onQuoteFee(quoteCtx, draft)
    } catch {
      return {
        ok: false,
        decision: {
          allow: false,
          status: 503,
          code: 'POLICY_ERROR',
          error: 'Fee quote hook failed.',
        },
      }
    }
    if ('allow' in result) {
      if (!result.allow) return { ok: false, decision: sanitizeHookDenyDecision(result) }
    } else {
      draft = result
    }
  }
  return { ok: true, draft }
}

async function runOnSettleBeforeResponseHooks(
  hooks: readonly GatewayHooks[],
  ctx: GatewayRequestContext,
  response: Response,
): Promise<
  | { ok: true; headers: Record<string, string> }
  | { ok: false; decision: Extract<HookDecision, { allow: false }> }
> {
  // Codex M07 & R4 M9: allow at most ONE irreversible GET settlement hook applicable to THIS route
  // so hooks protecting disjoint routes (e.g. one x402 hook on submit and another on fee-quote)
  // never disable unrelated GETs like /v1/info, while conflicting hooks on the same route fail closed.
  const settleHooks = hooks.filter(
    (h) => Boolean(h.onSettleBeforeResponse) && (!h.settleRoutes || h.settleRoutes.includes(ctx.route)),
  )
  if (settleHooks.length > 1) {
    return {
      ok: false,
      decision: {
        allow: false,
        status: 503,
        code: 'POLICY_ERROR',
        error: 'At most one onSettleBeforeResponse hook may be configured per GET route.',
      },
    }
  }
  const mergedHeaders: Record<string, string> = {}
  for (const hook of settleHooks) {
    let decision: HookDecision
    try {
      decision = await hook.onSettleBeforeResponse!(ctx, response)
    } catch {
      return {
        ok: false,
        decision: {
          allow: false,
          status: 503,
          code: 'POLICY_ERROR',
          error: 'Payment settlement hook failed.',
        },
      }
    }
    if (!decision.allow) {
      return { ok: false, decision: sanitizeHookDenyDecision(decision) }
    }
    if (decision.headers) {
      for (const [k, v] of Object.entries(decision.headers)) {
        mergedHeaders[k] = v
      }
    }
  }
  return { ok: true, headers: mergedHeaders }
}

function runOnAfterResponseHooks(
  hooks: readonly GatewayHooks[],
  ctx: GatewayRequestContext,
  status: number,
): void {
  for (const hook of hooks) {
    if (!hook.onAfterResponse) continue
    try {
      hook.onAfterResponse(ctx, status)
    } catch {
      // Best-effort cleanup only
    }
  }
}

function mergeResponseHeaders(res: Response, extraHeaders: Record<string, string>): Response {
  const entries = Object.entries(extraHeaders)
  if (entries.length === 0) return res
  const headers = new Headers(res.headers)
  for (const [k, v] of entries) {
    headers.set(k, v)
  }
  return new Response(res.body, {
    status: res.status,
    statusText: res.statusText,
    headers,
  })
}

/**
 * Run `onBeforeBroadcast` hooks with mandatory core anti-oracle normalization:
 *   - Any non-503 denial is force-normalized to opaque `403 POLICY_DENIED`.
 *   - Any 503 / thrown error fails closed with `503 SCREENING_UNAVAILABLE` or `503 POLICY_ERROR`.
 */
async function runOnBeforeBroadcastHooks(
  hooks: readonly GatewayHooks[],
  ctx: GatewayRequestContext,
  tx: PreBroadcastTxSummary,
): Promise<
  | { ok: true }
  | {
      ok: false
      status: 402 | 403 | 503
      code: 'PAYMENT_REQUIRED' | 'POLICY_DENIED' | 'SCREENING_UNAVAILABLE' | 'POLICY_ERROR'
      error: string
      headers?: Readonly<Record<string, string>>
    }
> {
  for (const hook of hooks) {
    if (!hook.onBeforeBroadcast) continue
    let decision: HookDecision
    try {
      decision = await hook.onBeforeBroadcast(ctx, tx)
    } catch {
      return {
        ok: false,
        status: 503,
        code: 'POLICY_ERROR',
        error: 'Policy evaluation failed.',
      }
    }
    if (!decision.allow) {
      if (decision.status === 503) {
        const isScreening = decision.code === 'SCREENING_UNAVAILABLE'
        return {
          ok: false,
          status: 503,
          code: isScreening ? 'SCREENING_UNAVAILABLE' : 'POLICY_ERROR',
          error: isScreening ? 'Screening service unavailable.' : 'Policy evaluation unavailable.',
        }
      }
      if (decision.status === 402 && decision.code === 'PAYMENT_REQUIRED') {
        return {
          ok: false,
          status: 402,
          code: 'PAYMENT_REQUIRED',
          error: decision.error ?? 'Payment is required for this request.',
          ...(decision.headers ? { headers: decision.headers } : {}),
        }
      }
      return {
        ok: false,
        status: 403,
        code: 'POLICY_DENIED',
        error: 'Request denied by operator policy.',
      }
    }
  }
  return { ok: true }
}

/**
 * Run post-veto `onSettleBeforeBroadcast` hooks strictly AFTER all veto-capable `onBeforeBroadcast`
 * hooks have allowed the submission and the durable WAL entry is prepared.
 */
async function runOnSettleBeforeBroadcastHooks(
  hooks: readonly GatewayHooks[],
  ctx: GatewayRequestContext,
  tx: PreBroadcastTxSummary,
): Promise<
  | { ok: true; settledHooks: GatewayHooks[]; headers: Record<string, string> }
  | {
      ok: false
      status: 403 | 503
      code: 'POLICY_DENIED' | 'POLICY_ERROR'
      error: string
      settledHooks: GatewayHooks[]
    }
> {
  const settledHooks: GatewayHooks[] = []
  const headers: Record<string, string> = {}
  for (const hook of hooks) {
    if (!hook.onSettleBeforeBroadcast) continue
    let decision: HookDecision
    try {
      decision = await hook.onSettleBeforeBroadcast(ctx, tx)
    } catch {
      return {
        ok: false,
        status: 503,
        code: 'POLICY_ERROR',
        error: 'Payment settlement failed.',
        settledHooks,
      }
    }
    if (!decision.allow) {
      if (decision.status === 503) {
        return {
          ok: false,
          status: 503,
          code: 'POLICY_ERROR',
          error: 'Payment settlement unavailable.',
          settledHooks,
        }
      }
      return {
        ok: false,
        status: 403,
        code: 'POLICY_DENIED',
        error: 'Request denied by operator policy.',
        settledHooks,
      }
    }
    settledHooks.push(hook)
    if (decision.headers) {
      for (const [k, v] of Object.entries(decision.headers)) {
        if (typeof v === 'string' && v.length > 0) headers[k] = v
      }
    }
  }
  return { ok: true, settledHooks, headers }
}

async function runOnBroadcastAbortedHooks(
  hooks: readonly GatewayHooks[],
  ctx: GatewayRequestContext,
  tx: PreBroadcastTxSummary,
): Promise<void> {
  for (const hook of hooks) {
    if (!hook.onBroadcastAborted) continue
    try {
      await hook.onBroadcastAborted(ctx, tx)
    } catch {
      // Best-effort compensation hook; never obscure the 422 response
    }
  }
}

function scheduleAfterSubmitHooks(
  hooks: readonly GatewayHooks[],
  ctx: GatewayRequestContext,
  outcome: SubmitOutcome,
  execCtx: ExecutionCtxLike,
): void {
  const afterHooks = hooks.filter((h) => typeof h.onAfterSubmit === 'function')
  if (afterHooks.length === 0) return
  execCtx.waitUntil(
    Promise.allSettled(
      afterHooks.map((h) => {
        try {
          return Promise.resolve(h.onAfterSubmit!(ctx, outcome))
        } catch (err) {
          return Promise.reject(err)
        }
      }),
    ),
  )
}

function getCachedPayerBalances(
  rpcUrl: string,
  signers: readonly RelayerSigner[],
): Map<string, bigint> {
  const nowMs = Date.now()
  const out = new Map<string, bigint>()
  for (const s of signers) {
    const cached = PAYER_BALANCE_CACHE.get(`${rpcUrl}|${s.pubkeyB58}`)
    if (cached && nowMs - cached.fetchedAtMs < INFO_BALANCE_CACHE_TTL_MS) {
      out.set(s.pubkeyB58, cached.lamports)
    }
  }
  return out
}

async function fetchPayerBalancesCached(
  rpcUrl: string,
  signers: readonly RelayerSigner[],
): Promise<Map<string, bigint>> {
  const nowMs = Date.now()
  const out = new Map<string, bigint>()
  const missing: string[] = []
  for (const s of signers) {
    const key = `${rpcUrl}|${s.pubkeyB58}`
    const cached = PAYER_BALANCE_CACHE.get(key)
    if (cached && nowMs - cached.fetchedAtMs < INFO_BALANCE_CACHE_TTL_MS) {
      out.set(s.pubkeyB58, cached.lamports)
    } else {
      missing.push(s.pubkeyB58)
    }
  }
  if (missing.length === 0) return out

  const inflightKey = `${rpcUrl}|${missing.join(',')}`
  let inflight = PAYER_BALANCE_INFLIGHT.get(inflightKey)
  if (!inflight) {
    inflight = (async () => {
      const fetched = new Map<string, bigint>()
      try {
        const infos = await fetchMultipleAccounts(rpcUrl, missing, {
          dataSlice: { offset: 0, length: 0 },
        })
        const ts = Date.now()
        missing.forEach((pk, idx) => {
          const lamports = BigInt(infos[idx]?.lamports ?? 0)
          fetched.set(pk, lamports)
          PAYER_BALANCE_CACHE.set(`${rpcUrl}|${pk}`, { lamports, fetchedAtMs: ts })
        })
      } catch {
        // Leave unknown on transient RPC error
      } finally {
        PAYER_BALANCE_INFLIGHT.delete(inflightKey)
      }
      return fetched
    })()
    PAYER_BALANCE_INFLIGHT.set(inflightKey, inflight)
  }
  const fresh = await inflight
  for (const [k, v] of fresh.entries()) out.set(k, v)
  return out
}

async function readLimitedJsonBody(
  request: Request,
): Promise<{ ok: true; body: unknown } | { ok: false; status: 400 | 413; code: string; error: string }> {
  const declaredLen = request.headers.get('content-length')
  if (declaredLen !== null) {
    const n = Number(declaredLen)
    if (Number.isFinite(n) && n > MAX_POST_BODY_BYTES) {
      return {
        ok: false,
        status: 413,
        code: 'PAYLOAD_TOO_LARGE',
        error: `Request body exceeds ${MAX_POST_BODY_BYTES} bytes.`,
      }
    }
  }

  let rawBytes: Uint8Array
  if (request.body) {
    const reader = request.body.getReader()
    const chunks: Uint8Array[] = []
    let total = 0
    try {
      while (true) {
        const { done, value } = await reader.read()
        if (done) break
        if (!value) continue
        total += value.byteLength
        if (total > MAX_POST_BODY_BYTES) {
          await reader.cancel().catch(() => {})
          return {
            ok: false,
            status: 413,
            code: 'PAYLOAD_TOO_LARGE',
            error: `Request body exceeds ${MAX_POST_BODY_BYTES} bytes.`,
          }
        }
        chunks.push(value)
      }
    } catch {
      return {
        ok: false,
        status: 400,
        code: 'INVALID_REQUEST',
        error: 'Failed to read request body.',
      }
    }
    rawBytes = new Uint8Array(total)
    let off = 0
    for (const c of chunks) {
      rawBytes.set(c, off)
      off += c.byteLength
    }
  } else {
    const ab = await request.arrayBuffer()
    if (ab.byteLength > MAX_POST_BODY_BYTES) {
      return {
        ok: false,
        status: 413,
        code: 'PAYLOAD_TOO_LARGE',
        error: `Request body exceeds ${MAX_POST_BODY_BYTES} bytes.`,
      }
    }
    rawBytes = new Uint8Array(ab)
  }

  let text: string
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(rawBytes)
  } catch {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_REQUEST',
      error: 'Request body must be valid UTF-8 JSON.',
    }
  }
  try {
    return { ok: true, body: JSON.parse(text) }
  } catch {
    return {
      ok: false,
      status: 400,
      code: 'INVALID_REQUEST',
      error: 'Request body must be valid JSON.',
    }
  }
}

function parseOptionalInnocenceProof(
  raw: unknown,
): { ok: true; value: InnocenceProofPayload | null } | { ok: false; error: string } {
  if (raw === undefined || raw === null) return { ok: true, value: null }
  if (typeof raw !== 'object' || Array.isArray(raw)) {
    return {
      ok: false,
      error: 'innocenceProof must be a JSON object with aspId, 64-hex aspRootHex, and proofB64.',
    }
  }
  const obj = raw as Record<string, unknown>
  const aspId = typeof obj.aspId === 'string' ? obj.aspId.trim() : ''
  const aspRootHex = typeof obj.aspRootHex === 'string' ? obj.aspRootHex.trim() : ''
  const proofB64 = typeof obj.proofB64 === 'string' ? obj.proofB64.trim() : ''
  if (
    aspId.length === 0 ||
    aspId.length > 128 ||
    !/^[0-9a-fA-F]{64}$/.test(aspRootHex) ||
    proofB64.length === 0
  ) {
    return {
      ok: false,
      error: 'innocenceProof requires non-empty aspId (<= 128 chars), 64-hex aspRootHex, and non-empty proofB64.',
    }
  }
  return {
    ok: true,
    value: {
      aspId,
      aspRootHex: aspRootHex.toLowerCase(),
      proofB64,
    },
  }
}

const U64_MAX = (1n << 64n) - 1n

function parseOptionalPriorityFeeLamports(
  raw: unknown,
): { ok: true; value?: bigint } | { ok: false; error: string } {
  if (raw === undefined) return { ok: true }
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 0) {
      return {
        ok: false,
        error: 'priorityFeeLamports must be a non-negative integer or unsigned decimal string (<= u64::MAX).',
      }
    }
    return { ok: true, value: BigInt(raw) }
  }
  if (typeof raw === 'string') {
    const trimmed = raw.trim()
    if (!/^\d{1,20}$/.test(trimmed)) {
      return {
        ok: false,
        error: 'priorityFeeLamports must be a non-negative integer or unsigned decimal string (<= u64::MAX).',
      }
    }
    const v = BigInt(trimmed)
    if (v > U64_MAX) {
      return {
        ok: false,
        error: 'priorityFeeLamports exceeds u64::MAX.',
      }
    }
    return { ok: true, value: v }
  }
  return {
    ok: false,
    error: 'priorityFeeLamports must be a non-negative integer or unsigned decimal string (<= u64::MAX).',
  }
}

function clampPriorityFeeLamports(requested: bigint | undefined, maxCap: bigint): bigint {
  const v = requested ?? 1_000n
  return v > maxCap ? maxCap : v
}

function parseOptionalHeapSize(
  raw: unknown,
): { ok: true; heapSize?: number } | { ok: false; error: string } {
  if (raw === undefined || raw === null) return { ok: true }
  if (
    typeof raw !== 'number' ||
    !Number.isInteger(raw) ||
    raw < 32_768 ||
    raw > 262_144 ||
    raw % 1_024 !== 0
  ) {
    return {
      ok: false,
      error: 'heapSize must be an integer multiple of 1024 between 32768 and 262144.',
    }
  }
  return raw > 32_768 ? { ok: true, heapSize: raw } : { ok: true }
}

function parseOptionalMaxValidBlockHeight(
  raw: unknown,
): { ok: true; value?: number } | { ok: false; error: string } {
  if (raw === undefined || raw === null) return { ok: true }
  if (typeof raw !== 'number' || !Number.isSafeInteger(raw) || raw <= 0) {
    return {
      ok: false,
      error: 'maxValidBlockHeight must be a positive safe integer.',
    }
  }
  return { ok: true, value: raw }
}

function parseOptionalComputeUnitLimit(
  raw: unknown,
): { ok: true; value?: number } | { ok: false; error: string } {
  if (raw === undefined || raw === null) return { ok: true }
  if (typeof raw !== 'number' || !Number.isInteger(raw) || raw < 1 || raw > MAX_CU_TX_CEILING) {
    return {
      ok: false,
      error: `computeUnitLimit must be an integer in 1..=${MAX_CU_TX_CEILING}.`,
    }
  }
  return { ok: true, value: raw }
}

/**
 * Compute a deterministic, prefix-free SHA-256 hex digest over ONLY client-supplied canonical
 * submission inputs (explicitly excluding `accounts[0].pubkey` fee payer so multi-payer server
 * selection or payer rotation on immediate client retry still produces an identical hash).
 */
export function computeSubmitPayloadHash(
  verdict: FirewallVerdict,
  opts: {
    computeUnitLimit?: number
    heapSize?: number
    priorityFeeLamports?: bigint
    maxValidBlockHeight?: number
  },
): string {
  const chunks: Uint8Array[] = []
  const pushBytes = (b: Uint8Array) => {
    const len = new Uint8Array(4)
    new DataView(len.buffer).setUint32(0, b.length, true)
    chunks.push(len, b)
  }
  const pushU32 = (n: number) => {
    const b = new Uint8Array(4)
    new DataView(b.buffer).setUint32(0, n >>> 0, true)
    chunks.push(b)
  }
  const pushOptU64 = (v: bigint | undefined) => {
    if (v === undefined) {
      chunks.push(new Uint8Array([0]))
      return
    }
    const b = new Uint8Array(9)
    b[0] = 1
    new DataView(b.buffer).setBigUint64(1, v, true)
    chunks.push(b)
  }

  pushBytes(utf8('audren-gateway/v1/submit-idem'))
  pushU32(verdict.audrenInstructions.length)
  for (const ix of verdict.audrenInstructions) {
    pushBytes(ix.ixData)
    pushU32(ix.decodedAccounts.length)
    for (let i = 0; i < ix.decodedAccounts.length; i++) {
      const a = ix.decodedAccounts[i]!
      // Omit accounts[0].pubkey (server-side relayer fee payer) so retries across a multi-payer
      // pool match deterministically; bind accounts[0] flags and all accounts[1..] pubkeys+flags.
      if (i > 0) {
        pushBytes(a.pubkey)
      }
      chunks.push(new Uint8Array([(a.isSigner ? 1 : 0) | (a.isWritable ? 2 : 0)]))
    }
  }

  pushU32(verdict.setupAtas.length)
  for (const s of verdict.setupAtas) {
    pushBytes(s.ata)
    pushBytes(s.owner)
    pushBytes(s.mint)
    pushBytes(s.tokenProgram)
  }

  pushU32(verdict.preInstructions.length)
  for (const pre of verdict.preInstructions) {
    pushBytes(pre.programId)
    pushU32(pre.accounts.length)
    for (const a of pre.accounts) {
      pushBytes(a.pubkey)
      chunks.push(new Uint8Array([(a.isSigner ? 1 : 0) | (a.isWritable ? 2 : 0)]))
    }
    pushBytes(pre.data)
  }

  pushOptU64(
    typeof opts.computeUnitLimit === 'number' && Number.isSafeInteger(opts.computeUnitLimit)
      ? BigInt(opts.computeUnitLimit)
      : undefined,
  )
  pushOptU64(opts.heapSize !== undefined ? BigInt(opts.heapSize) : undefined)
  pushOptU64(opts.priorityFeeLamports)
  pushOptU64(opts.maxValidBlockHeight !== undefined ? BigInt(opts.maxValidBlockHeight) : undefined)

  let totalLen = 0
  for (const c of chunks) totalLen += c.length
  const buf = new Uint8Array(totalLen)
  let off = 0
  for (const c of chunks) {
    buf.set(c, off)
    off += c.length
  }
  return toHex(sha256(buf))
}

function verifyBearerSecret(request: Request, secret: string | null): boolean {
  const raw = request.headers.get('authorization')?.trim() ?? ''
  const m = raw.match(/^Bearer\s+(.+)$/i)
  const presented = m?.[1]?.trim() ?? ''
  // Evaluate fixed-length digest comparison unconditionally so callers cannot distinguish
  // whether a secret is configured or matched via early-return timing.
  const eq = timingSafeEqualStr(presented, secret ?? '')
  return Boolean(secret && presented && eq)
}

function verifyAdminBearer(request: Request, cfg: GatewayConfig): boolean {
  return verifyBearerSecret(request, cfg.adminToken)
}

function verifyStatsBearer(request: Request, cfg: GatewayConfig): boolean {
  const statsMatch = verifyBearerSecret(request, cfg.statsToken)
  const adminMatch = verifyBearerSecret(request, cfg.adminToken)
  return (Number(statsMatch) | Number(adminMatch)) === 1
}

async function handleHealth(
  request: Request,
  env: GatewayEnv,
  cfg: GatewayConfig,
): Promise<Response> {
  const rootsPda = base58Encode(deriveRootsPda(cfg.allowedPoolIdList[0] ?? 0, cfg.programId).address)
  const healthy = cfg.configErrors.length === 0
  const signers = healthy ? loadRelayerSigners(env) : []
  const quotableSigners = signers.filter((s) => !cfg.drainingRelayerPubkeys.has(s.pubkeyB58))
  return jsonResponse(
    request,
    cfg,
    {
      ok: healthy,
      configured: Boolean(healthy && cfg.rpcUrl && quotableSigners.length > 0),
      spec: GATEWAY_SPEC_VERSION,
      cluster: cfg.cluster,
      programId: cfg.programId,
      rootsPda,
    },
    healthy ? 200 : 503,
  )
}

function selectHealthySignersFromBalances(
  signers: readonly RelayerSigner[],
  balances: ReadonlyMap<string, bigint>,
): { healthySigners: readonly RelayerSigner[]; allKnownLow: boolean } {
  if (signers.length === 0) return { healthySigners: [], allKnownLow: true }
  const aboveFloor = signers.filter((s) => {
    const bal = balances.get(s.pubkeyB58)
    return bal === undefined || bal >= LOW_BALANCE_LAMPORTS
  })
  if (aboveFloor.length > 0) {
    return { healthySigners: aboveFloor, allKnownLow: false }
  }
  return { healthySigners: signers, allKnownLow: true }
}

async function handleInfo(
  request: Request,
  env: GatewayEnv,
  cfg: GatewayConfig,
  signers: readonly RelayerSigner[],
  fvkBundle: RelayerFvkBundle | null,
  hooks: readonly GatewayHooks[],
  opts?: HandleGatewayOptions,
): Promise<Response> {
  const url = new URL(request.url)
  const reqCluster = url.searchParams.get('cluster')?.trim().toLowerCase()
  if (reqCluster && reqCluster !== cfg.cluster) {
    return errorResponse(
      request,
      cfg,
      400,
      'CLUSTER_MISMATCH',
      `This gateway serves cluster "${cfg.cluster}", not "${reqCluster}".`,
    )
  }

  const hookRes = await runOnRequestHooks(
    hooks,
    buildInitialRequestContext(request, env, cfg, 'info', opts),
  )
  if (!hookRes.ok) {
    return errorResponse(
      request,
      cfg,
      hookRes.decision.status,
      hookRes.decision.code,
      hookRes.decision.error ?? 'Request denied.',
      { retryAfterSec: hookRes.decision.retryAfterSec, headers: hookRes.decision.headers },
    )
  }

  const reqCtx = hookRes.ctx
  let responseStatus = 500
  try {
    const quotableSigners = signers.filter((s) => !cfg.drainingRelayerPubkeys.has(s.pubkeyB58))
    let healthySigners: readonly RelayerSigner[] = quotableSigners
    let lowBalance = quotableSigners.length === 0
    let rentSchedule: LiveRentSchedule | null = null
    if (cfg.rpcUrl && quotableSigners.length > 0) {
      // Codex R10 #20: Verify upstream RPC cluster genesis BEFORE reading live PoolState /
      // `vkId` / signer balances so a misconfigured RPC (e.g. Devnet RPC on a Mainnet Gateway)
      // never serves wrong-cluster discovery metadata labeled as the gateway's declared cluster.
      let genesisVerified = false
      try {
        await verifyRpcGenesisHash(cfg.rpcUrl, cfg.cluster)
        genesisVerified = true
      } catch (genesisErr) {
        if (genesisErr instanceof RpcClusterMismatchError) {
          const mismatchRes = errorResponse(
            request,
            cfg,
            503,
            'RPC_CLUSTER_MISMATCH',
            'Configured Solana RPC cluster genesis does not match gateway cluster.',
          )
          responseStatus = mismatchRes.status
          return mismatchRes
        }
        // Transient RPC failure: fail closed on unverified live RPC queries (never serve
        // cached PoolState/vkId unless this RPC's cluster genesis is currently verified),
        // while STILL applying unexpired cached signer balances (every writer to
        // `PAYER_BALANCE_CACHE` — `/v1/info`, `/v1/fee-quote`, `/v1/relay/submit` — verifies
        // RPC genesis before populating it) so `/v1/info` never fails open with `lowBalance = false`.
        rentSchedule = hasVerifiedRpcGenesis(cfg.rpcUrl, cfg.cluster)
          ? getCachedLiveRentSchedule(cfg.rpcUrl, cfg.programId, cfg.allowedPoolIdList[0] ?? 0)
          : null
        const cachedBalances = getCachedPayerBalances(cfg.rpcUrl, quotableSigners)
        if (cachedBalances.size > 0) {
          const selected = selectHealthySignersFromBalances(quotableSigners, cachedBalances)
          healthySigners = selected.healthySigners
          lowBalance = selected.allKnownLow
        }
      }
      if (genesisVerified) {
        const [balances, liveRent] = await Promise.all([
          fetchPayerBalancesCached(cfg.rpcUrl, quotableSigners),
          fetchLiveRentSchedule(cfg.rpcUrl, cfg.programId, cfg.allowedPoolIdList[0] ?? 0).catch(
            () => getCachedLiveRentSchedule(cfg.rpcUrl!, cfg.programId, cfg.allowedPoolIdList[0] ?? 0),
          ),
        ])
        rentSchedule = liveRent
        const selected = selectHealthySignersFromBalances(quotableSigners, balances)
        healthySigners = selected.healthySigners
        lowBalance = selected.allKnownLow
      }
    }

    const activePubkey = healthySigners[0]?.pubkeyB58 ?? quotableSigners[0]?.pubkeyB58 ?? null
    const feeOwner = cfg.feeOwnerPubkey ?? activePubkey
    const primaryPoolId = cfg.allowedPoolIdList[0] ?? 0
    const rootsPda = base58Encode(deriveRootsPda(primaryPoolId, cfg.programId).address)
    const holdingsGateInfo = hooks.find((h) => h.holdingsGateInfo !== undefined)?.holdingsGateInfo ?? null
    const capabilities = [
      'fee-quote',
      'batch-private',
      'auto-open-page',
      'v1-tx',
      'idempotent-retry',
      'deadline-block-height',
    ]
    if (fvkBundle) capabilities.push('shielded-cm2-fee')
    if (holdingsGateInfo) capabilities.push('holdings-gate')

    const okRes = jsonResponse(request, cfg, {
      spec: GATEWAY_SPEC_VERSION,
      configured: Boolean(cfg.rpcUrl && quotableSigners.length > 0),
      protocolVersion: PROTOCOL_VERSION,
      cluster: cfg.cluster,
      programId: cfg.programId,
      allowedPoolIds: cfg.allowedPoolIdList,
      escrowShards: cfg.allowedEscrowShardList,
      rootsPda,
      rootHistory: {
        poolId: primaryPoolId,
        pda: rootsPda,
        rootsPda,
        vkId: rentSchedule ? rentSchedule.vkId : null,
      },
      relayerPubkey: activePubkey,
      relayerPubkeys: healthySigners.map((s) => s.pubkeyB58),
      feeOwner,
      relayerShieldedAddress: fvkBundle?.shieldedAddress ?? null,
      feeModel: cfg.feeModel,
      acceptedFeeMints: Array.from(cfg.acceptedFeeMints),
      balanceSol: null,
      lowBalance,
      auth: {
        mode: cfg.authMode,
        required: cfg.authRequired,
        infoRequiresAuth: cfg.requireAuthOnInfo,
      },
      limits: {
        maxBodyBytes: MAX_POST_BODY_BYTES,
        maxTxOutflowLamports: MAX_TX_OUTFLOW_LAMPORTS.toString(),
        maxPriorityFeeLamports: MAX_PRIORITY_FEE_LAMPORTS.toString(),
        sponsoredPerIpPerHour: cfg.sponsoredPerIpPerHour,
        sponsoredPerIpPerDay: cfg.sponsoredPerIpPerDay,
        sponsoredCooldownSec: cfg.sponsoredCooldownSec,
        selfPayPerIpPer10m: cfg.selfPayPerIpPer10m,
      },
      policy: {
        geoRestricted:
          cfg.blockedCountries.size > 0 || cfg.blockedUsStates.size > 0 || cfg.blockTorExit,
        screeningEnabled: cfg.screeningEnabled,
        allowPublicOnboardingSubsidy: cfg.allowPublicOnboardingSubsidy,
        allowMicroSubsidy: cfg.allowMicroSubsidy,
        allowedTargetPrograms: cfg.allowedTargetPrograms
          ? Array.from(cfg.allowedTargetPrograms)
          : null,
        allowedPreIxRules: cfg.allowedPreIxRules.map((r) => ({
          programId: r.programId,
          discriminatorPrefixHex: r.discriminatorPrefixHex,
          maxDataLen: r.maxDataLen,
        })),
        ...(holdingsGateInfo ? { holdingsGate: holdingsGateInfo } : {}),
      },
      capabilities,
      rentSchedule: rentSchedule
        ? {
            nullifierRentLamports: rentSchedule.nullifierRentLamports.toString(),
            nfPageRentPerNfLamports: rentSchedule.nfPageRentPerNfLamports.toString(),
            noteRentPerLeafLamports: rentSchedule.noteRentPerLeafLamports.toString(),
            kemRentPerCapsuleLamports: rentSchedule.kemRentPerCapsuleLamports.toString(),
            ataRentLamports: rentSchedule.ataRentLamports.toString(),
            swapBaselineLamports: rentSchedule.swapBaselineLamports.toString(),
          }
        : null,
      termsUrl: cfg.termsUrl,
      policyUrl: cfg.policyUrl,
    })
    const settleRes = await runOnSettleBeforeResponseHooks(hooks, reqCtx, okRes)
    if (!settleRes.ok) {
      responseStatus = settleRes.decision.status
      return errorResponse(
        request,
        cfg,
        settleRes.decision.status,
        settleRes.decision.code,
        settleRes.decision.error ?? 'Payment settlement failed.',
        { retryAfterSec: settleRes.decision.retryAfterSec, headers: settleRes.decision.headers },
      )
    }
    responseStatus = okRes.status
    return mergeResponseHeaders(okRes, settleRes.headers)
  } finally {
    runOnAfterResponseHooks(hooks, reqCtx, responseStatus)
  }
}

async function handleFeeQuote(
  request: Request,
  env: GatewayEnv,
  cfg: GatewayConfig,
  signers: readonly RelayerSigner[],
  fvkBundle: RelayerFvkBundle | null,
  hooks: readonly GatewayHooks[],
  opts?: HandleGatewayOptions,
): Promise<Response> {
  const url = new URL(request.url)
  const reqCluster = url.searchParams.get('cluster')?.trim().toLowerCase()
  if (reqCluster && reqCluster !== cfg.cluster) {
    return errorResponse(
      request,
      cfg,
      400,
      'CLUSTER_MISMATCH',
      `This gateway serves cluster "${cfg.cluster}", not "${reqCluster}".`,
    )
  }

  const hookRes = await runOnRequestHooks(
    hooks,
    buildInitialRequestContext(request, env, cfg, 'fee-quote', opts),
  )
  if (!hookRes.ok) {
    return errorResponse(
      request,
      cfg,
      hookRes.decision.status,
      hookRes.decision.code,
      hookRes.decision.error ?? 'Request denied.',
      { retryAfterSec: hookRes.decision.retryAfterSec, headers: hookRes.decision.headers },
    )
  }
  const reqCtx = hookRes.ctx
  let quoteResponseStatus = 500
  const respondQuote = (res: Response): Response => {
    quoteResponseStatus = res.status
    return res
  }
  try {
  const rawOp = (url.searchParams.get('op') ?? 'transfer').trim().toLowerCase()
  if (rawOp !== 'transfer' && rawOp !== 'withdraw' && rawOp !== 'exec_escrow') {
    return respondQuote(
      errorResponse(
        request,
        cfg,
        400,
        'INVALID_REQUEST',
        'Query param op must be transfer, withdraw, or exec_escrow.',
      ),
    )
  }
  const op: AudrenOpKind = rawOp

  const rawMint = url.searchParams.get('mint')?.trim() || WSOL_MINT_STR
  if (!isValidPubkey(rawMint)) {
    return respondQuote(errorResponse(request, cfg, 400, 'INVALID_REQUEST', 'Invalid mint pubkey.'))
  }

  // Enforce private transfer amount privacy: ignore `amount` on `transfer`
  const rawAmount = url.searchParams.get('amount')?.trim()
  let basisAmount: bigint | null = null
  if (op !== 'transfer' && rawAmount !== undefined && rawAmount !== '') {
    if (!/^\d{1,20}$/.test(rawAmount)) {
      return respondQuote(errorResponse(request, cfg, 400, 'INVALID_REQUEST', 'Invalid integer amount.'))
    }
    const parsedAmt = BigInt(rawAmount)
    if (parsedAmt <= 0n) {
      return respondQuote(
        errorResponse(
          request,
          cfg,
          400,
          'INVALID_REQUEST',
          'Amount must be a positive integer (> 0) for withdraw and exec_escrow fee quotes.',
        ),
      )
    }
    if (parsedAmt > 0xffff_ffff_ffff_ffffn) {
      return respondQuote(errorResponse(request, cfg, 400, 'INVALID_REQUEST', 'Amount exceeds u64::MAX.'))
    }
    basisAmount = parsedAmt
  }

  const unwrapWsol = url.searchParams.get('unwrapWsol') === 'true'
  if (op === 'withdraw' && unwrapWsol && rawMint !== WSOL_MINT_STR) {
    return respondQuote(
      errorResponse(
        request,
        cfg,
        400,
        'INVALID_REQUEST',
        'unwrapWsol=true is only valid when mint is WSOL.',
      ),
    )
  }
  const feeOnOutput = url.searchParams.get('feeOnOutput') === 'true'
  const omitNf1 = url.searchParams.get('omitNf1') === 'true'
  const maxOutputs = op === 'exec_escrow' ? 4 : 3
  const rawOutputCount = url.searchParams.get('outputCount')?.trim()
  let outputCount = op === 'withdraw' ? 1 : 2
  if (rawOutputCount !== undefined && rawOutputCount !== '') {
    if (!/^\d{1,2}$/.test(rawOutputCount)) {
      return respondQuote(errorResponse(request, cfg, 400, 'INVALID_REQUEST', 'Invalid outputCount.'))
    }
    const parsedOut = Number(rawOutputCount)
    if (parsedOut > maxOutputs) {
      return respondQuote(
        errorResponse(
          request,
          cfg,
          400,
          'INVALID_REQUEST',
          `outputCount must be in 0..=${maxOutputs} for ${op}.`,
        ),
      )
    }
    outputCount = parsedOut
  }

  const rawPoolId = url.searchParams.get('poolId')?.trim()
  let quotePoolId = cfg.allowedPoolIdList[0] ?? 0
  if (rawPoolId !== undefined && rawPoolId !== '') {
    if (!/^\d{1,10}$/.test(rawPoolId)) {
      return respondQuote(errorResponse(request, cfg, 400, 'INVALID_REQUEST', 'Invalid poolId.'))
    }
    const parsedPoolId = Number(rawPoolId)
    if (!Number.isSafeInteger(parsedPoolId) || !cfg.allowedPoolIds.has(parsedPoolId)) {
      return respondQuote(
        errorResponse(
          request,
          cfg,
          400,
          'INVALID_REQUEST',
          `poolId ${rawPoolId} is not permitted on this gateway (allowed: ${cfg.allowedPoolIdList.join(', ')}).`,
        ),
      )
    }
    quotePoolId = parsedPoolId
  }

  const maxKems =
    op === 'transfer' || op === 'withdraw' ? Math.min(2, outputCount) : op === 'exec_escrow' ? 1 : 0
  const rawKemCount = url.searchParams.get('kemCount')?.trim()
  let kemCount =
    op === 'transfer' && outputCount > 0
      ? Math.min(
          maxKems,
          fvkBundle && cfg.feeModel !== 'free' && cfg.feeModel !== 'offchain' ? 2 : 1,
        )
      : 0
  if (rawKemCount !== undefined && rawKemCount !== '') {
    if (!/^\d{1,2}$/.test(rawKemCount)) {
      return respondQuote(errorResponse(request, cfg, 400, 'INVALID_REQUEST', 'Invalid kemCount.'))
    }
    const parsedKem = Number(rawKemCount)
    if (parsedKem > maxKems) {
      return respondQuote(
        errorResponse(
          request,
          cfg,
          400,
          'INVALID_REQUEST',
          `kemCount must be in 0..=${maxKems} for ${op}.`,
        ),
      )
    }
    kemCount = parsedKem
  }

  const allowExtraAtas = op === 'exec_escrow' || (op === 'withdraw' && !unwrapWsol)
  const rawMissingAta = url.searchParams.get('missingAtaCount')?.trim()
  let missingAtaCount = 0
  if (rawMissingAta !== undefined && rawMissingAta !== '') {
    if (!/^\d{1,2}$/.test(rawMissingAta) || Number(rawMissingAta) > 5) {
      return respondQuote(
        errorResponse(request, cfg, 400, 'INVALID_REQUEST', 'missingAtaCount must be an integer in 0..=5.'),
      )
    }
    missingAtaCount = allowExtraAtas ? Number(rawMissingAta) : 0
  }
  const rawTargetProgram = url.searchParams.get('targetProgramId')?.trim() || null
  if (rawTargetProgram) {
    if (!isValidPubkey(rawTargetProgram)) {
      return respondQuote(
        errorResponse(request, cfg, 400, 'INVALID_REQUEST', 'Invalid targetProgramId pubkey.'),
      )
    }
    const targetAdmission = validateTargetProgramAdmission(cfg, rawTargetProgram)
    if (!targetAdmission.ok) {
      return respondQuote(
        errorResponse(request, cfg, 403, 'POLICY_DENIED', targetAdmission.reason),
      )
    }
  }

  const rawExtraAtaMints = url.searchParams.get('extraAtaMints')?.trim() ?? ''
  let extraAtaMints: string[] = []
  if (rawExtraAtaMints !== '') {
    const parts = rawExtraAtaMints
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean)
    if (parts.length > 5 || parts.some((p) => !isValidPubkey(p))) {
      return respondQuote(
        errorResponse(
          request,
          cfg,
          400,
          'INVALID_REQUEST',
          'extraAtaMints must contain at most 5 valid Solana mint pubkeys.',
        ),
      )
    }
    extraAtaMints = allowExtraAtas ? parts : []
  }

  const preferredRelayer = url.searchParams.get('relayerPubkey')?.trim()
  const quotableSigners = signers.filter((s) => !cfg.drainingRelayerPubkeys.has(s.pubkeyB58))
  if (!cfg.rpcUrl || quotableSigners.length === 0) {
    return respondQuote(
      errorResponse(request, cfg, 503, 'LOW_BALANCE', 'Gateway fee payer is not configured.'),
    )
  }

  // Codex R9 #3: Verify RPC cluster genesis BEFORE reading signer balances, on-chain state, or
  // running quote/settlement hooks so a misconfigured RPC serving Devnet on a Mainnet Gateway
  // never issues a wrong-cluster quote or reads balances from the wrong cluster.
  try {
    await verifyRpcGenesisHash(cfg.rpcUrl, cfg.cluster)
  } catch (genesisErr) {
    const isMismatch = genesisErr instanceof RpcClusterMismatchError
    return respondQuote(
      errorResponse(
        request,
        cfg,
        503,
        isMismatch ? 'RPC_CLUSTER_MISMATCH' : 'RPC_UNAVAILABLE',
        isMismatch
          ? 'Configured Solana RPC cluster genesis does not match gateway cluster.'
          : 'Unable to verify Solana RPC cluster identity; retry.',
      ),
    )
  }

  const payerBalances = await fetchPayerBalancesCached(cfg.rpcUrl, quotableSigners)
  let activeSigner: RelayerSigner | null = null
  if (preferredRelayer) {
    // Never issue new quotes for a signer marked draining in DRAINING_RELAYER_PUBKEYS.
    const matched = quotableSigners.find((s) => s.pubkeyB58 === preferredRelayer) ?? null
    if (matched) {
      const matchedBal = payerBalances.get(matched.pubkeyB58)
      if (matchedBal !== undefined && matchedBal < LOW_BALANCE_LAMPORTS) {
        return respondQuote(
          errorResponse(
            request,
            cfg,
            503,
            'LOW_BALANCE',
            'Requested gateway fee payer balance is below operational threshold.',
          ),
        )
      }
      activeSigner = matched
    }
  }
  if (!activeSigner) {
    const selected = selectHealthySignersFromBalances(quotableSigners, payerBalances)
    if (selected.allKnownLow) {
      return respondQuote(
        errorResponse(
          request,
          cfg,
          503,
          'LOW_BALANCE',
          'All configured gateway fee payers are below operational threshold.',
        ),
      )
    }
    activeSigner = selected.healthySigners[0] ?? null
  }
  const relayerPubkey = activeSigner?.pubkeyB58 ?? null
  const feeOwner = cfg.feeOwnerPubkey ?? relayerPubkey

  if (!activeSigner || !feeOwner) {
    return respondQuote(errorResponse(request, cfg, 503, 'LOW_BALANCE', 'Gateway fee payer is not configured.'))
  }

  const quotePoolPdaB58 = base58Encode(derivePoolPda(quotePoolId, cfg.programId).address)
  const mintsToFetch = Array.from(new Set([rawMint, ...extraAtaMints]))
  let rentSchedule: Awaited<ReturnType<typeof fetchLiveRentSchedule>>
  let freshPoolAccs: Awaited<ReturnType<typeof fetchMultipleAccounts>>
  let mintMetas: Awaited<ReturnType<typeof fetchMintMetasWithData>>
  let pricesUsd: Awaited<ReturnType<typeof fetchOptInMintPricesUsd>>
  let currentEpoch: bigint | null
  try {
    ;[rentSchedule, freshPoolAccs, mintMetas, pricesUsd, currentEpoch] = await Promise.all([
      fetchLiveRentSchedule(cfg.rpcUrl, cfg.programId, quotePoolId),
      fetchMultipleAccounts(cfg.rpcUrl, [quotePoolPdaB58]),
      fetchMintMetasWithData(cfg.rpcUrl, mintsToFetch, cfg.cluster),
      fetchOptInMintPricesUsd(
        cfg,
        rawMint === WSOL_MINT_STR ? [WSOL_MINT_STR] : [WSOL_MINT_STR, rawMint],
      ),
      fetchCurrentEpoch(cfg.rpcUrl).catch(() => null),
    ])
  } catch {
    return respondQuote(
      errorResponse(request, cfg, 503, 'RPC_UNAVAILABLE', 'Upstream Solana RPC unavailable; retry.'),
    )
  }

  // Claude M2, Codex M10 & Codex R4 M1: Validate fresh PoolState directly (never rely on 5-min rent
  // cache for pause eligibility OR rent fees), distinguish POOL_HARD_FROZEN vs POOL_PAUSED, and
  // recompute rentSchedule from the fresh PoolState so pause transitions never quote stale rent.
  const freshPoolAcc = freshPoolAccs[0]
  let freshPool: ReturnType<typeof decodePoolState>
  if (!freshPoolAcc || freshPoolAcc.owner !== cfg.programId || freshPoolAcc.bytes.length === 0) {
    return respondQuote(
      errorResponse(
        request,
        cfg,
        503,
        'RPC_UNAVAILABLE',
        'PoolState account is missing or unreadable; retry shortly.',
      ),
    )
  }
  try {
    freshPool = decodePoolState(freshPoolAcc.bytes)
  } catch {
    return respondQuote(
      errorResponse(
        request,
        cfg,
        503,
        'RPC_UNAVAILABLE',
        'PoolState account data is malformed; retry shortly.',
      ),
    )
  }
  const freshPoolPaused = freshPool.paused
  rentSchedule = applyPoolStateToRentSchedule(rentSchedule, freshPool)
  if (freshPoolPaused >= PAUSE_HARD_FREEZE) {
    return respondQuote(
      errorResponse(
        request,
        cfg,
        503,
        'POOL_HARD_FROZEN',
        'Pool is cryptographically hard-frozen; all spends and withdrawals are disabled.',
      ),
    )
  }
  if (freshPoolPaused === PAUSE_SOFT && !(op === 'withdraw' && outputCount === 0)) {
    return respondQuote(
      errorResponse(
        request,
        cfg,
        503,
        'POOL_PAUSED',
        'Pool is soft-paused; only full exits (withdraw with outputCount=0) are permitted.',
      ),
    )
  }

  const feeMintEntry = mintMetas[rawMint]
  const feeDecimals = rawMint === WSOL_MINT_STR ? 9 : (feeMintEntry?.meta.decimals ?? 6)
  const feeTokenProg =
    rawMint === WSOL_MINT_STR
      ? CLASSIC_TOKEN_PROGRAM_ID_STR
      : (feeMintEntry?.meta.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID_STR)
  const mintSafeForSelfPay =
    rawMint === WSOL_MINT_STR || Boolean(feeMintEntry?.meta.isValidMint && !feeMintEntry.meta.hasUnsafeSelfPayExt)

  const feeSide: 'in' | 'out' | 'shielded_cm2' =
    op === 'transfer' ? 'shielded_cm2' : op === 'exec_escrow' && feeOnOutput ? 'out' : 'in'

  let feeRecipient: string | null = null
  let feeRecipientExists = true
  let needsFeeAtaSetup = false

  if (op === 'withdraw' && unwrapWsol) {
    feeRecipient = feeOwner
    feeRecipientExists = true
    needsFeeAtaSetup = false
  } else if (op !== 'transfer') {
    feeRecipient = base58Encode(
      deriveAta(base58Decode(feeOwner), base58Decode(feeTokenProg), base58Decode(rawMint)),
    )
    let ataInfos: Awaited<ReturnType<typeof fetchMultipleAccounts>>
    try {
      ataInfos = await fetchMultipleAccounts(cfg.rpcUrl, [feeRecipient], {
        dataSlice: { offset: 0, length: 1 },
      })
    } catch {
      return respondQuote(
        errorResponse(request, cfg, 503, 'RPC_UNAVAILABLE', 'Upstream Solana RPC unavailable; retry.'),
      )
    }
    const feeAcc = ataInfos[0]
    feeRecipientExists = Boolean(feeAcc && feeAcc.owner === feeTokenProg && feeAcc.bytes.length > 0)
    needsFeeAtaSetup = !feeRecipientExists
  }

  // Codex R5 M05: Reconcile `missingAtaCount` and `extraAtaMints` ONCE so both representations
  // of missing ATAs produce identical rent, commercial surcharges, and anti-siphon admission.
  const effectiveMissingAtaCount = Math.min(5, Math.max(missingAtaCount, extraAtaMints.length))
  const extraAtaRentLamports =
    extraAtaMints.length > 0
      ? extraAtaMints.reduce((sum, m) => {
          const entry = mintMetas[m]
          return (
            sum +
            estimateAtaRentLamports(
              rentSchedule.ataRentLamports,
              entry?.meta.tokenProgram,
              entry?.meta.safety.ataByteLen ?? 165,
            )
          )
        }, 0n) +
        BigInt(Math.max(0, effectiveMissingAtaCount - extraAtaMints.length)) *
          rentSchedule.ataRentLamports
      : undefined
  const feeAtaRentLamports = estimateAtaRentLamports(
    rentSchedule.ataRentLamports,
    feeTokenProg,
    feeMintEntry?.meta.safety.ataByteLen ?? 165,
  )

  const estimatedCostLamportsSelfPay = estimateTxCostLamports({
    rentSchedule,
    op,
    omitNf1,
    outputCount,
    kemCount,
    missingAtaCount: effectiveMissingAtaCount,
    extraAtaRentLamports,
    feeAtaRentLamports,
    needsFeeAtaSetup,
  })
  // Codex R6 M4: Sponsored transactions carry `relayerFee = 0` and NEVER create the operator's
  // fee-recipient ATA, so sponsored budget checks & sponsored quotes exclude `feeAtaRentLamports`.
  const estimatedCostLamportsSponsored = needsFeeAtaSetup
    ? estimateTxCostLamports({
        rentSchedule,
        op,
        omitNf1,
        outputCount,
        kemCount,
        missingAtaCount: effectiveMissingAtaCount,
        extraAtaRentLamports,
        feeAtaRentLamports,
        needsFeeAtaSetup: false,
      })
    : estimatedCostLamportsSelfPay
  const estimatedCostLamports = estimatedCostLamportsSelfPay

  // Codex M08: Include the missing fee-recipient ATA in the commercial per-missing-ATA surcharge count
  // to match submit-time pricing (`activeSetupAtas.length`), so paying the exact quote never 402s.
  const tariffMissingAtaCount = Math.min(5, effectiveMissingAtaCount + (needsFeeAtaSetup ? 1 : 0))

  // Codex R4 M2 + R5 M05: Mirror submit-time unconditional anti-siphon admission rule (router.ts):
  // creating a withdraw recipient ATA requires verified on-chain self-pay across ALL fee models.
  const requiresWithdrawRecipientAta = op === 'withdraw' && !unwrapWsol && effectiveMissingAtaCount > 0

  const hasCustomQuoteFeeHook = hooks.some((h) => Boolean(h.onQuoteFee))
  const draftRes = computeFeeQuoteDraft({
    cfg,
    op,
    feeMint: rawMint,
    feeDecimals,
    basisAmount,
    estimatedCostLamports,
    missingAtaCount: tariffMissingAtaCount,
    feeExempt: reqCtx.feeExempt,
    mintSafeForSelfPay,
    hasShieldedFvk: Boolean(fvkBundle),
    callerOverride: reqCtx.feeOverride,
    solPriceUsd: pricesUsd[WSOL_MINT_STR] ?? null,
    feeTokenPriceUsd: pricesUsd[rawMint] ?? null,
    requiresWithdrawRecipientAta,
    deferAffordabilityCheck: hasCustomQuoteFeeHook,
  })
  if (!draftRes.ok) {
    return respondQuote(errorResponse(request, cfg, draftRes.status, draftRes.code, draftRes.error))
  }

  const quoteCtx: GatewayFeeQuoteContext = {
    ...reqCtx,
    op,
    feeMint: rawMint,
    amount: basisAmount,
    feeOnOutput,
    unwrapWsol,
    targetProgramId: rawTargetProgram,
    outputCount,
    instructionCount: 1,
    missingAtaCount: tariffMissingAtaCount,
  }
  const hookDraftRes = await runOnQuoteFeeHooks(hooks, quoteCtx, draftRes.draft)
  if (!hookDraftRes.ok) {
    return respondQuote(
      errorResponse(
        request,
        cfg,
        hookDraftRes.decision.status,
        hookDraftRes.decision.code,
        hookDraftRes.decision.error ?? 'Fee quote denied.',
        { retryAfterSec: hookDraftRes.decision.retryAfterSec, headers: hookDraftRes.decision.headers },
      ),
    )
  }
  const finalDraft = hookDraftRes.draft
  if (requiresWithdrawRecipientAta && finalDraft.billingMode !== 'self_paying') {
    return respondQuote(
      errorResponse(
        request,
        cfg,
        402,
        'FEE_REQUIRED',
        'Creating a withdraw recipient ATA requires verified on-chain self-pay fee coverage.',
      ),
    )
  }

  let effectiveBillingMode = finalDraft.billingMode
  // Claude R19 #13: Validate hook-mutated feeBps/maxFeeBps bounds before emitting a quote so
  // an operator hook cannot emit out-of-spec values (> 10,000 bps or negative/non-integer).
  if (
    typeof finalDraft.feeBps !== 'number' ||
    !Number.isInteger(finalDraft.feeBps) ||
    finalDraft.feeBps < 0 ||
    finalDraft.feeBps > 10_000 ||
    (finalDraft.maxFeeBps !== null &&
      (typeof finalDraft.maxFeeBps !== 'number' ||
        !Number.isInteger(finalDraft.maxFeeBps) ||
        finalDraft.maxFeeBps < 0 ||
        finalDraft.maxFeeBps > 10_000))
  ) {
    return respondQuote(
      errorResponse(
        request,
        cfg,
        500,
        'POLICY_ERROR',
        'Gateway fee hook returned out-of-range feeBps or maxFeeBps (must be integer in 0..=10000).',
      ),
    )
  }
  let effectiveMaxFeeBps: number | null = finalDraft.maxFeeBps
  let effectiveFeeBps =
    finalDraft.maxFeeBps !== null
      ? Math.min(finalDraft.feeBps, finalDraft.maxFeeBps)
      : finalDraft.feeBps
  let effectiveReason = finalDraft.reason
  let relayerFee = effectiveBillingMode === 'sponsored' ? 0n : finalDraft.requiredNetUnits
  const rawMinFlatFeeUnits = finalDraft.minFlatFeeUnits
  let minFlatFeeUnits = rawMinFlatFeeUnits
  const activeFeeMintTransferFee =
    feeTokenProg === TOKEN_2022_PROGRAM_ID_STR && feeMintEntry?.rawBytes
      ? parseWorstCaseToken2022TransferFee(feeMintEntry.rawBytes, currentEpoch)
      : null
  if (effectiveBillingMode === 'self_paying' && activeFeeMintTransferFee && activeFeeMintTransferFee.bps > 0n) {
    if (relayerFee > 0n) {
      relayerFee = grossUpToken2022Amount(relayerFee, activeFeeMintTransferFee, 2)
    }
    if (minFlatFeeUnits > 0n) {
      minFlatFeeUnits = grossUpToken2022Amount(minFlatFeeUnits, activeFeeMintTransferFee, 2)
    }
  }

  const U64_MAX = 0xffff_ffff_ffff_ffffn
  if (
    relayerFee < 0n ||
    relayerFee > U64_MAX ||
    minFlatFeeUnits < 0n ||
    minFlatFeeUnits > U64_MAX ||
    finalDraft.requiredNetUnits < 0n ||
    finalDraft.requiredNetUnits > U64_MAX ||
    finalDraft.flatTollUnits < 0n ||
    finalDraft.flatTollUnits > U64_MAX
  ) {
    return respondQuote(
      errorResponse(
        request,
        cfg,
        500,
        'FEE_OVERFLOW',
        'Calculated fee exceeds protocol u64 maximum.',
      ),
    )
  }

  // Re-validate grossed-up fee (including Token-2022 transfer-fee gross-up and hook adjustments)
  // against basisAmount and maxFeeBps so we never quote a fee >= amount or above maxFeeBps.
  if (
    effectiveBillingMode === 'self_paying' &&
    op !== 'transfer' &&
    basisAmount !== null &&
    basisAmount > 0n
  ) {
    const exceedsMaxFeeBps =
      finalDraft.maxFeeBps !== null &&
      relayerFee > (basisAmount * BigInt(finalDraft.maxFeeBps)) / 10_000n
    const exceedsBasisAmount = relayerFee >= basisAmount
    if (exceedsMaxFeeBps || exceedsBasisAmount) {
      if (cfg.feeModel === 'hybrid' && cfg.allowMicroSubsidy && !requiresWithdrawRecipientAta) {
        effectiveBillingMode = 'sponsored'
        relayerFee = 0n
        effectiveFeeBps = 0
        effectiveReason = 'Small amount sponsored under micro-subsidy rate limits.'
      } else {
        return respondQuote(
          errorResponse(
            request,
            cfg,
            400,
            'AMOUNT_TOO_SMALL',
            exceedsMaxFeeBps
              ? `Amount is too small to satisfy grossed-up fee floor under maxFeeBps (${finalDraft.maxFeeBps}).`
              : 'Amount is too small to cover the grossed-up on-chain fee.',
          ),
        )
      }
    }
  }

  // Quote-time sponsorship eligibility check for ALL non-exempt sponsored quotes
  // (excluding `FEE_MODEL=offchain`, where authenticated callers settle via off-chain billing
  // and are accounted under `maxDailyExemptLamports` rather than unauthenticated sponsored quotas):
  // - If the daily or per-IP sponsored quota is already exhausted AND a valid self-paying flat
  //   floor exists (`hybrid` + accepted safe mint + coverable floor), seamlessly fall back to
  //   `billingMode: "self_paying"` so callers do not waste proving a zero-fee proof that would 429.
  // - If no self-paying fallback exists (e.g., `free` mode or starter `hybrid` private transfer
  //   without `RELAYER_FVK_JSON`), fail fast with `429 RATE_LIMITED` + `Retry-After` at quote time.
  if (effectiveBillingMode === 'sponsored' && !reqCtx.feeExempt && cfg.feeModel !== 'offchain') {
    let guardStub: RelayGuardRpc | null = null
    try {
      guardStub = getGuardStub(env, opts)
    } catch {
      guardStub = null
    }
    let sponsorCheck:
      | { status: 'ok'; eligible: boolean; retryAfterSec?: number }
      | { status: 'unavailable' } = { status: 'unavailable' }
    if (guardStub?.checkSponsorEligibility) {
      try {
        const res = await guardStub.checkSponsorEligibility({
          clientIp: reqCtx.clientIp,
          sponsoredLamports: Number(estimatedCostLamportsSponsored),
          limits: {
            maxDailySponsoredLamports: Number(cfg.maxDailySponsoredLamports),
            ipMaxSponsoredPerHour: cfg.sponsoredPerIpPerHour,
            ipMaxSponsoredPerDay: cfg.sponsoredPerIpPerDay,
            ipCooldownSec: cfg.sponsoredCooldownSec,
          },
        })
        sponsorCheck = { status: 'ok', eligible: res.eligible, retryAfterSec: res.retryAfterSec }
      } catch {
        sponsorCheck = { status: 'unavailable' }
      }
    }
    if (sponsorCheck.status === 'unavailable' || !sponsorCheck.eligible) {
      let grossFlatFloor = rawMinFlatFeeUnits
      if (grossFlatFloor > 0n && feeTokenProg === TOKEN_2022_PROGRAM_ID_STR && feeMintEntry?.rawBytes) {
        const activeFee = parseWorstCaseToken2022TransferFee(feeMintEntry.rawBytes, currentEpoch)
        if (activeFee && activeFee.bps > 0n) {
          grossFlatFloor = grossUpToken2022Amount(grossFlatFloor, activeFee, 2)
        }
      }
      const canFallbackToSelfPay =
        cfg.feeModel === 'hybrid' &&
        grossFlatFloor > 0n &&
        grossFlatFloor <= U64_MAX &&
        mintSafeForSelfPay &&
        isMintSelfPayEligibleForOp(cfg, rawMint, op, reqCtx.feeOverride) &&
        (op === 'transfer'
          ? Boolean(fvkBundle)
          : basisAmount === null || basisAmount <= 0n || grossFlatFloor < basisAmount)
      if (canFallbackToSelfPay) {
        effectiveBillingMode = 'self_paying'
        relayerFee = grossFlatFloor
        minFlatFeeUnits = grossFlatFloor
        effectiveFeeBps = 0
        effectiveMaxFeeBps = null
        effectiveReason =
          sponsorCheck.status === 'unavailable'
            ? 'Sponsorship eligibility guard temporarily unavailable; self-paying flat fee quoted.'
            : 'Sponsored quota reached; self-paying flat fee covers Solana transaction fees, priority fees, and rent.'
      } else if (sponsorCheck.status === 'unavailable') {
        return respondQuote(
          errorResponse(
            request,
            cfg,
            503,
            'GUARD_UNAVAILABLE',
            'Sponsorship guard is temporarily unavailable; retry shortly.',
          ),
        )
      } else {
        return respondQuote(
          errorResponse(
            request,
            cfg,
            429,
            'RATE_LIMITED',
            'Sponsored quota temporarily exhausted and no self-paying fallback is configured for this operation.',
            { retryAfterSec: sponsorCheck.retryAfterSec ?? 60 },
          ),
        )
      }
    }
  }

  const finalEstimatedCostLamports =
    effectiveBillingMode === 'sponsored'
      ? estimatedCostLamportsSponsored
      : estimatedCostLamportsSelfPay
  const finalNeedsFeeAtaSetup = effectiveBillingMode === 'sponsored' ? false : needsFeeAtaSetup
  const solUsdRaw = pricesUsd[WSOL_MINT_STR] ?? null
  const solUsdNum = solUsdRaw !== null ? Number(solUsdRaw) : null
  const estimatedRelayCostUsd =
    solUsdNum !== null && Number.isFinite(solUsdNum)
      ? Number(((Number(finalEstimatedCostLamports) / 1e9) * solUsdNum).toFixed(6))
      : null

  const quoteOkRes = jsonResponse(request, cfg, {
    ok: true,
    cluster: cfg.cluster,
    op,
    relayerPubkey,
    feeOwner,
    billingMode: effectiveBillingMode,
    feeSide,
    feeMint: rawMint,
    feeTokenProgram: feeTokenProg,
    feeDecimals,
    feeRecipient,
    feeShieldedAddress: op === 'transfer' ? (fvkBundle?.shieldedAddress ?? null) : null,
    feeRecipientExists,
    needsFeeAtaSetup: finalNeedsFeeAtaSetup,
    relayerFee: relayerFee.toString(),
    minFlatFeeUnits: minFlatFeeUnits.toString(),
    feeBps: effectiveFeeBps,
    maxFeeBps: effectiveMaxFeeBps,
    estimatedRelayCostLamports: finalEstimatedCostLamports.toString(),
    estimatedRelayCostUsd,
    feeMintTransferFee: activeFeeMintTransferFee
      ? {
          bps: Number(activeFeeMintTransferFee.bps),
          maxFee: activeFeeMintTransferFee.maxFee.toString(),
        }
      : null,
    validUntilUnix: Math.floor(Date.now() / 1000) + QUOTE_TTL_SEC,
    reason: effectiveReason,
  })
  const settleRes = await runOnSettleBeforeResponseHooks(hooks, reqCtx, quoteOkRes)
  if (!settleRes.ok) {
    return respondQuote(
      errorResponse(
        request,
        cfg,
        settleRes.decision.status,
        settleRes.decision.code,
        settleRes.decision.error ?? 'Payment settlement failed.',
        { retryAfterSec: settleRes.decision.retryAfterSec, headers: settleRes.decision.headers },
      ),
    )
  }
  return respondQuote(mergeResponseHeaders(quoteOkRes, settleRes.headers))
  } finally {
    runOnAfterResponseHooks(hooks, reqCtx, quoteResponseStatus)
  }
}

function collectExcludedProtocolAddresses(
  cfg: GatewayConfig,
  verdict: FirewallVerdict,
  signers: readonly RelayerSigner[],
): Set<string> {
  const excluded = new Set<string>([
    cfg.programId,
    SYSTEM_PROGRAM_ID_STR,
    CLASSIC_TOKEN_PROGRAM_ID_STR,
    TOKEN_2022_PROGRAM_ID_STR,
  ])
  for (const s of signers) excluded.add(s.pubkeyB58)
  if (cfg.feeOwnerPubkey) excluded.add(cfg.feeOwnerPubkey)
  if (verdict.watchedRelayerFeeAta) excluded.add(verdict.watchedRelayerFeeAta)
  if (verdict.nativeSolFeeRecipient) excluded.add(verdict.nativeSolFeeRecipient)
  for (const ix of verdict.audrenInstructions) {
    excluded.add(base58Encode(derivePoolPda(ix.poolId, cfg.programId).address))
    excluded.add(base58Encode(deriveRootsPda(ix.poolId, cfg.programId).address))
    excluded.add(base58Encode(deriveVaultAuthPda(ix.poolId, cfg.programId).address))
    excluded.add(base58Encode(deriveGuardianPda(ix.poolId, cfg.programId).address))
    excluded.add(base58Encode(deriveTreePda(ix.poolId, cfg.programId).address))
    excluded.add(base58Encode(deriveRentVaultPda(ix.poolId, cfg.programId).address))
    for (const nf of ix.nullifiers) excluded.add(nf)
    for (const slot of listReferencedPageSlots(ix.pages)) excluded.add(slot.pda)
    if (ix.transactMeta?.vaultAta) excluded.add(ix.transactMeta.vaultAta)
    if (ix.transactMeta?.vaultGuard) excluded.add(ix.transactMeta.vaultGuard)
    if (ix.execMeta) {
      excluded.add(ix.execMeta.escrowPda)
      excluded.add(ix.execMeta.vaultIn)
      excluded.add(ix.execMeta.escrowIn)
      excluded.add(ix.execMeta.vaultGuardIn)
      excluded.add(ix.execMeta.vaultOut)
      excluded.add(ix.execMeta.escrowOut)
      excluded.add(base58Encode(deriveVaultGuardPda(ix.poolId, ix.execMeta.mintOut, cfg.programId).address))
    }
  }
  return excluded
}

function collectExternalCandidateAddresses(verdict: FirewallVerdict): {
  direct: string[]
  splCandidates: string[]
  writableCandidates: Set<string>
  alwaysWatchSpl: string[]
} {
  const direct: string[] = []
  const splCandidates: string[] = []
  const writableCandidates = new Set<string>()
  const alwaysWatchSpl: string[] = []

  if (verdict.transactMeta && verdict.transactMeta.assetMode === ASSET_MODE_PUBLIC) {
    const m = verdict.transactMeta
    if (m.recipientAccount) {
      direct.push(m.recipientAccount)
      writableCandidates.add(m.recipientAccount)
      // Always watch recipientAccount (even on unwrapWsol) so SOL payouts to a sanctioned
      // owner's SPL/Token-2022 account (sweepable via SyncNative/CloseAccount) are screened.
      alwaysWatchSpl.push(m.recipientAccount)
    }
    if (m.mint) direct.push(m.mint)
    if (m.hasTrailingHookAccounts) {
      for (let i = m.trailingHookAccountsStartIdx; i < verdict.decodedAccounts.length; i++) {
        const meta = verdict.decodedAccounts[i]!
        const pk = base58Encode(meta.pubkey)
        direct.push(pk)
        splCandidates.push(pk)
        if (meta.isWritable) writableCandidates.add(pk)
      }
    }
  }

  if (verdict.execMeta) {
    const e = verdict.execMeta
    direct.push(e.targetProgramId, e.mintIn, e.mintOut)
    for (let i = e.routerAccountsStartIdx; i < verdict.decodedAccounts.length; i++) {
      const meta = verdict.decodedAccounts[i]!
      const pk = base58Encode(meta.pubkey)
      direct.push(pk)
      splCandidates.push(pk)
      if (meta.isWritable) writableCandidates.add(pk)
    }
  }

  for (const pre of verdict.preInstructions) {
    direct.push(base58Encode(pre.programId))
    for (const a of pre.accounts) {
      const pk = base58Encode(a.pubkey)
      direct.push(pk)
      splCandidates.push(pk)
      if (a.isWritable) writableCandidates.add(pk)
    }
  }

  for (const setup of verdict.setupAtas) {
    direct.push(base58Encode(setup.owner))
  }

  return { direct, splCandidates, writableCandidates, alwaysWatchSpl }
}

function pickRequestedSigner(
  body: RelaySubmitRequest,
  signers: readonly RelayerSigner[],
): RelayerSigner {
  const requestedPayer =
    Array.isArray(body.instructions) && body.instructions.length > 0
      ? body.instructions[0]?.accounts?.[0]?.pubkey
      : body.accounts?.[0]?.pubkey
  if (typeof requestedPayer === 'string') {
    const matched = signers.find((s) => s.pubkeyB58 === requestedPayer)
    if (matched) return matched
  }
  return signers[0]!
}

function buildAudrenSolanaInstructions(
  verdict: FirewallVerdict,
  programIdBytes: Uint8Array,
): SolanaInstruction[] {
  return verdict.audrenInstructions.map((ix) => ({
    programId: programIdBytes,
    accounts: ix.decodedAccounts,
    data: ix.ixData,
  }))
}

async function handleSubmit(
  request: Request,
  env: GatewayEnv,
  cfg: GatewayConfig,
  signers: readonly RelayerSigner[],
  fvkBundle: RelayerFvkBundle | null,
  hooks: readonly GatewayHooks[],
  guard: RelayGuardRpc,
  execCtx: ExecutionCtxLike,
  opts?: HandleGatewayOptions,
): Promise<Response> {
  const parsedBody = await readLimitedJsonBody(request)
  if (!parsedBody.ok) {
    return errorResponse(request, cfg, parsedBody.status, parsedBody.code, parsedBody.error)
  }
  if (!parsedBody.body || typeof parsedBody.body !== 'object' || Array.isArray(parsedBody.body)) {
    return errorResponse(request, cfg, 400, 'INVALID_REQUEST', 'Request body must be a JSON object.')
  }
  const body = parsedBody.body as RelaySubmitRequest

  if (body.cluster !== undefined && body.cluster !== cfg.cluster) {
    return errorResponse(
      request,
      cfg,
      400,
      'CLUSTER_MISMATCH',
      `This gateway serves cluster "${cfg.cluster}", not "${String(body.cluster)}".`,
    )
  }

  const parsedCu = parseOptionalComputeUnitLimit(body.computeUnitLimit)
  if (!parsedCu.ok) {
    return errorResponse(request, cfg, 400, 'INVALID_REQUEST', parsedCu.error)
  }
  const requestedComputeUnitLimit = parsedCu.value

  const parsedHeap = parseOptionalHeapSize(body.heapSize)
  if (!parsedHeap.ok) {
    return errorResponse(request, cfg, 400, 'INVALID_REQUEST', parsedHeap.error)
  }

  const parsedInnocence = parseOptionalInnocenceProof(body.innocenceProof)
  if (!parsedInnocence.ok) {
    return errorResponse(request, cfg, 400, 'INVALID_REQUEST', parsedInnocence.error)
  }
  const innocenceProof = parsedInnocence.value
  const requestedHeapSize = parsedHeap.heapSize

  const parsedPriorityFee = parseOptionalPriorityFeeLamports(body.priorityFeeLamports)
  if (!parsedPriorityFee.ok) {
    return errorResponse(request, cfg, 400, 'INVALID_REQUEST', parsedPriorityFee.error)
  }
  const requestedPriorityFeeLamports = parsedPriorityFee.value

  const parsedMaxValidBlockHeight = parseOptionalMaxValidBlockHeight(body.maxValidBlockHeight)
  if (!parsedMaxValidBlockHeight.ok) {
    return errorResponse(request, cfg, 400, 'INVALID_REQUEST', parsedMaxValidBlockHeight.error)
  }
  const requestedMaxValidBlockHeight = parsedMaxValidBlockHeight.value

  const submitPayloadSha256 = Array.from(
    sha256(new TextEncoder().encode(JSON.stringify(body))),
  )
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')
  const initialReqCtx = buildInitialRequestContext(request, env, cfg, 'submit', opts)
  const hookReqRes = await runOnRequestHooks(
    hooks,
    { ...initialReqCtx, metadata: { ...initialReqCtx.metadata, submitPayloadSha256 } },
    execCtx,
  )
  if (!hookReqRes.ok) {
    return errorResponse(
      request,
      cfg,
      hookReqRes.decision.status,
      hookReqRes.decision.code,
      hookReqRes.decision.error ?? 'Request denied.',
      {
        retryAfterSec: hookReqRes.decision.retryAfterSec,
        headers: hookReqRes.decision.headers,
      },
    )
  }
  const reqCtx = hookReqRes.ctx

  let outcomeEmitted = false
  let resolvedOp: AudrenOpKind = 'transfer'
  let resolvedRelayerPubkey: string | null = null

  const emitSubmitOutcome = (outcome: SubmitOutcome) => {
    if (outcomeEmitted) return
    outcomeEmitted = true
    scheduleAfterSubmitHooks(hooks, reqCtx, outcome, execCtx)
  }

  const emitRejectedOutcome = (
    httpStatus: number,
    errorCode: string,
    feeMode: SubmitOutcome['feeMode'] = reqCtx.feeExempt ? 'exempt' : 'sponsored',
  ) => {
    emitSubmitOutcome({
      op: resolvedOp,
      status: 'rejected',
      httpStatus,
      signature: null,
      relayerPubkey: resolvedRelayerPubkey,
      feeMode,
      feeMint: null,
      feePaidUnits: null,
      simulatedCostLamports: null,
      openedPagesCount: 0,
      errorCode,
    })
  }

  try {
    if (!cfg.rpcUrl || !cfg.sendRpcUrl || signers.length === 0) {
      emitRejectedOutcome(503, 'LOW_BALANCE')
      return errorResponse(request, cfg, 503, 'LOW_BALANCE', 'Gateway fee payer is not configured.')
    }

    const signer = pickRequestedSigner(body, signers)
    resolvedRelayerPubkey = signer.pubkeyB58
    let verdict: FirewallVerdict
    try {
      verdict = validateGatewaySubmission(body, signer.pubkey, cfg, fvkBundle?.fvk ?? null, {
        relayerPoolPubkeys: signers.map((s) => s.pubkey),
        deferCm2Verification: true,
        deferVkIdCheck: true,
      })
    } catch (err) {
      if (err instanceof FirewallError) {
        emitRejectedOutcome(err.status, err.code)
        return errorResponse(request, cfg, err.status, err.code, err.message)
      }
      emitRejectedOutcome(400, 'FIREWALL_REJECTED')
      return errorResponse(request, cfg, 400, 'FIREWALL_REJECTED', 'Invalid submission payload.')
    }
    resolvedOp = verdict.opKind

    const payloadHash = computeSubmitPayloadHash(verdict, {
      computeUnitLimit: requestedComputeUnitLimit,
      heapSize: requestedHeapSize,
      priorityFeeLamports: requestedPriorityFeeLamports,
      maxValidBlockHeight: requestedMaxValidBlockHeight,
    })

    const effectiveCallerRateLimit =
      reqCtx.rateLimitPerMin ?? (reqCtx.feeExempt ? cfg.jwtRateLimitPerMin : null)
    const beginRes = await guard.begin({
      clientIp: reqCtx.clientIp,
      callerId: reqCtx.rateLimitKey ?? reqCtx.callerId,
      callerRateLimitPerMin: effectiveCallerRateLimit,
      nullifiers: verdict.nullifiers,
      payloadHash,
      hasUntrustedCpiTarget: verdict.hasUntrustedCpiTarget,
      limits: {
        ipCooldownSec: cfg.sponsoredCooldownSec,
        ipMaxSponsoredPerHour: cfg.sponsoredPerIpPerHour,
        ipMaxSponsoredPerDay: cfg.sponsoredPerIpPerDay,
        maxDailySponsoredLamports: Number(cfg.maxDailySponsoredLamports),
        maxDailyRevertBurnLamports: Number(cfg.maxDailyRevertBurnLamports),
      },
    })
    if (!beginRes.allowed) {
      if (beginRes.idempotentReplay) {
        const replay = beginRes.idempotentReplay
        const httpStatus = replay.status === 'confirmed' ? 200 : 202
        const replayFeeMode: SubmitOutcome['feeMode'] =
          replay.feeMode ??
          (reqCtx.feeExempt
            ? 'exempt'
            : cfg.feeModel === 'free'
              ? 'sponsored'
              : 'self_paying')
        // Suppress duplicate AUDIT_BUCKET / AUDIT_WEBHOOK_URL / billing hook emissions on
        // idempotent replays so replaying an Idempotency-Key can never spam webhooks or double-bill,
        // while notifying hooks that hold per-request in-flight state (e.g. x402 reservations) to release it.
        for (const h of hooks) {
          try {
            h.onIdempotentReplay?.(reqCtx)
          } catch {
            // Cleanup hooks must never break an idempotent replay response.
          }
        }
        outcomeEmitted = true
        const replayPaymentResp = reqCtx.metadata.paymentResponseHeader
        return jsonResponse(
          request,
          cfg,
          {
            ok: true,
            status: replay.status,
            signature: replay.signature,
            cluster: cfg.cluster,
            relayerPubkey: replay.relayerPubkey,
            openedPagesCount: 0,
            feeMode: replayFeeMode,
            idempotentReplay: true,
          },
          httpStatus,
          replayPaymentResp ? { 'payment-response': replayPaymentResp } : undefined,
        )
      }
      const status = beginRes.status ?? 429
      const code = beginRes.code ?? 'RATE_LIMITED'
      emitRejectedOutcome(status, code)
      return errorResponse(
        request,
        cfg,
        status,
        code,
        beginRes.reason ?? 'Request rejected by rate limiter.',
        { retryAfterSec: beginRes.retryAfterSec },
      )
    }

    const ipHash = beginRes.ipHash!
    const lockOwner = beginRes.lockOwner
    const chargedCallerBucketKey = beginRes.callerBucketKey
    const hasRecentRevert = beginRes.hasRecentRevert === true
    const hasActiveSelfPay = beginRes.hasActiveSelfPay === true
    const openPageLeaseId = crypto.randomUUID()
    let heldExactOpenPageLanes: number[] = []
    let heldProactiveOpenPageLanes: number[] = []
    const getAllHeldOpenPageLanes = () =>
      Array.from(new Set([...heldExactOpenPageLanes, ...heldProactiveOpenPageLanes]))
    const releaseProactiveOpenPageLanes = async () => {
      if (heldProactiveOpenPageLanes.length === 0) return
      const toRelease = heldProactiveOpenPageLanes.filter((l) => !heldExactOpenPageLanes.includes(l))
      heldProactiveOpenPageLanes = []
      if (toRelease.length > 0) {
        await guard
          .releaseOpenPageLock({
            poolId: verdict.poolId,
            laneIds: toRelease,
            leaseId: openPageLeaseId,
          })
          .catch(() => {})
      }
    }
    let reservationId: string | undefined
    let guardSettled = false

    const releaseAll = async (
      recordFailure: boolean,
      recordPolicyThrottle = false,
      refundCallerQuota = false,
    ) => {
      const allHeld = getAllHeldOpenPageLanes()
      if (allHeld.length > 0) {
        await guard
          .releaseOpenPageLock({
            poolId: verdict.poolId,
            laneIds: allHeld,
            leaseId: openPageLeaseId,
          })
          .catch(() => {})
        heldExactOpenPageLanes = []
        heldProactiveOpenPageLanes = []
      }
      if (!guardSettled) {
        guardSettled = true
        await guard
          .release({
            reservationId,
            lockOwner,
            ipHash,
            nullifiers: verdict.nullifiers,
            recordFailure,
            recordPolicyThrottle,
            ...(refundCallerQuota && effectiveCallerRateLimit !== null
              ? {
                  refundCallerId: reqCtx.rateLimitKey ?? reqCtx.callerId,
                  ...(chargedCallerBucketKey ? { refundCallerBucketKey: chargedCallerBucketKey } : {}),
                }
              : {}),
          })
          .catch(() => {})
      }
    }

    try {
    // Codex R11 #10: Verify read RPC cluster genesis BEFORE reading signer balances or pool/rent
    // state so a misconfigured wrong-cluster endpoint can never populate shared balance/rent caches
    // or cause misleading early `LOW_BALANCE` / VK rejections. Refund caller 1m quota on operator/RPC error.
    try {
      await verifyRpcGenesisHash(cfg.rpcUrl, cfg.cluster)
    } catch (genesisErr) {
      await releaseAll(false, false, true)
      const isMismatch = genesisErr instanceof RpcClusterMismatchError
      const code = isMismatch ? 'RPC_CLUSTER_MISMATCH' : 'RPC_UNAVAILABLE'
      emitRejectedOutcome(503, code)
      return errorResponse(
        request,
        cfg,
        503,
        code,
        isMismatch
          ? 'Configured Solana RPC cluster genesis does not match gateway cluster.'
          : 'Unable to verify Solana RPC cluster identity; retry.',
      )
    }

    // Check hot payer balance AFTER `guard.begin` so idempotent retries of an already-submitted
    // transaction still receive their original receipt even if that tx drained the payer below
    // `LOW_BALANCE_LAMPORTS`. Refund caller 1m quota if rejecting on operator LOW_BALANCE.
    const balances = await fetchPayerBalancesCached(cfg.rpcUrl, [signer])
    const knownBal = balances.get(signer.pubkeyB58)
    if (knownBal !== undefined && knownBal < LOW_BALANCE_LAMPORTS) {
      await releaseAll(false, false, true)
      emitRejectedOutcome(503, 'LOW_BALANCE')
      return errorResponse(
        request,
        cfg,
        503,
        'LOW_BALANCE',
        'Selected gateway fee payer balance is below operational threshold.',
      )
    }

    // Deferred X-Wing + Poseidon2 cm2 fee decryption (only after guard.begin succeeds)
    resolveShieldedCm2Fees(verdict, fvkBundle?.fvk ?? null)

    // On-chain ExecViaEscrow forbids setting EXEC_FLAG_FEE_ON_OUTPUT when `relayerFee === 0n`
    // (`(!fee_on_output || relayer_fee_amount > 0)`), so `execMeta.feeMint` defaults to `mintIn`.
    // When `mintIn` is not an accepted fee mint (e.g. JitoSOL, cUSDC, kPrimeUSDC, JLP) but
    // `mintOut` IS accepted (e.g. WSOL or USDC) and the instruction is not `zeroOutput`, evaluate
    // pricing against `mintOut` using `max(simulatedVaultOutDelta, minAmountOut)` so micro-subsidy
    // matches `GET /v1/fee-quote?mint=<mintOut>&feeOnOutput=true` while rejecting large zero-fee
    // swaps with `402 FEE_REQUIRED` (zero whale-abuse bypass).
    const fallbackToOutputFeeMint = Boolean(
      verdict.opKind === 'exec_escrow' &&
        verdict.execMeta &&
        verdict.execMeta.relayerFee === 0n &&
        !verdict.execMeta.feeOnOutput &&
        !verdict.execMeta.zeroOutput &&
        !isMintSelfPayEligibleForOp(cfg, verdict.execMeta.mintIn, 'exec_escrow', reqCtx.feeOverride) &&
        isMintSelfPayEligibleForOp(cfg, verdict.execMeta.mintOut, 'exec_escrow', reqCtx.feeOverride),
    )

    const feeMintCandidate =
      verdict.opKind === 'transfer'
        ? (verdict.shieldedCm2Fee?.mint ?? null)
        : verdict.transactMeta?.unwrapWsol
          ? WSOL_MINT_STR
          : verdict.watchedRelayerFeeMint ??
            (fallbackToOutputFeeMint ? verdict.execMeta!.mintOut : verdict.execMeta?.feeMint) ??
            verdict.transactMeta?.mint ??
            null

    const setupT22Mints = verdict.setupAtas
      .filter((s) => base58Encode(s.tokenProgram) === TOKEN_2022_PROGRAM_ID_STR)
      .map((s) => base58Encode(s.mint))
    // Codex R7 #2: For zero-fee non-zeroOutput ExecViaEscrow, also fetch mintOut metadata/price
    // so submit-time pricing matches an output-side sponsored quote even when both mintIn and
    // mintOut are self-pay-eligible.
    const zeroFeeExecAltOutMint =
      verdict.opKind === 'exec_escrow' &&
      verdict.execMeta &&
      verdict.execMeta.relayerFee === 0n &&
      !verdict.execMeta.feeOnOutput &&
      !verdict.execMeta.zeroOutput
        ? verdict.execMeta.mintOut
        : null
    const uniqueMintsToFetch = Array.from(
      new Set(
        [feeMintCandidate, zeroFeeExecAltOutMint, WSOL_MINT_STR, ...setupT22Mints].filter(
          (m): m is string => Boolean(m),
        ),
      ),
    )

    // Build initial pre-fetch set (pool, vaultGuard, tree, rentVault, referenced page PDAs, setupAtas, fee ATA, payer)
    const poolPdaB58 = base58Encode(derivePoolPda(verdict.poolId, cfg.programId).address)
    const preFetchSet = new Set<string>([signer.pubkeyB58, poolPdaB58])
    const activeVaultGuardB58 =
      verdict.transactMeta?.vaultGuard ?? verdict.execMeta?.vaultGuardIn ?? null
    if (activeVaultGuardB58) preFetchSet.add(activeVaultGuardB58)
    if (verdict.watchedRelayerFeeAta) preFetchSet.add(verdict.watchedRelayerFeeAta)
    if (verdict.nativeSolFeeRecipient) preFetchSet.add(verdict.nativeSolFeeRecipient)
    for (const s of verdict.setupAtas) preFetchSet.add(base58Encode(s.ata))
    for (const ix of verdict.audrenInstructions) {
      preFetchSet.add(base58Encode(deriveTreePda(ix.poolId, cfg.programId).address))
      preFetchSet.add(base58Encode(deriveRentVaultPda(ix.poolId, cfg.programId).address))
      for (const slot of listReferencedPageSlots(ix.pages)) preFetchSet.add(slot.pda)
    }

    const preFetchList = Array.from(preFetchSet)
    let rentSchedule: Awaited<ReturnType<typeof fetchLiveRentSchedule>>
    let initialPreCtx: Awaited<ReturnType<typeof fetchMultipleAccountsWithContext>>
    let mintMetas: Awaited<ReturnType<typeof fetchMintMetasWithData>>
    let currentEpoch: bigint | null
    let pricesUsd: Awaited<ReturnType<typeof fetchOptInMintPricesUsd>>
    try {
      ;[rentSchedule, initialPreCtx, mintMetas, currentEpoch, pricesUsd] = await Promise.all([
        fetchLiveRentSchedule(cfg.rpcUrl, cfg.programId, verdict.poolId),
        fetchMultipleAccountsWithContext(cfg.rpcUrl, preFetchList),
        fetchMintMetasWithData(cfg.rpcUrl, uniqueMintsToFetch, cfg.cluster),
        fetchCurrentEpoch(cfg.rpcUrl).catch(() => null),
        fetchOptInMintPricesUsd(cfg, uniqueMintsToFetch),
      ])
    } catch {
      await releaseAll(false)
      emitRejectedOutcome(503, 'RPC_UNAVAILABLE')
      return errorResponse(request, cfg, 503, 'RPC_UNAVAILABLE', 'Upstream Solana RPC unavailable; retry.')
    }

    const preInfoMap = new Map<string, RpcAccountInfo | null>()
    const fetchedPageMap = new Map<string, FetchedAccountMeta | null>()
    preFetchList.forEach((addr, idx) => {
      const acc = initialPreCtx.accounts[idx] ?? null
      preInfoMap.set(addr, acc)
      fetchedPageMap.set(addr, acc ? { bytes: acc.bytes, owner: acc.owner } : null)
    })

    const singleIxForPause =
      !verdict.isBatch && verdict.audrenInstructions.length === 1
        ? verdict.audrenInstructions[0]!
        : null
    const isSoftPauseAllowedFullExit =
      singleIxForPause !== null &&
      singleIxForPause.tag === TAG_TRANSACT &&
      singleIxForPause.transactMeta !== null &&
      singleIxForPause.transactMeta.assetMode === ASSET_MODE_PUBLIC &&
      singleIxForPause.transactMeta.outputMask === 0 &&
      singleIxForPause.transactMeta.publicAmountOut > 0n

    // Enforce on-chain PoolState.paused before OpenPage planning, simulation, or spend:
    // - PAUSE_HARD_FREEZE (2): reject ALL submissions (503 POOL_HARD_FROZEN, policy-throttled without fail_1h strike).
    // - PAUSE_SOFT (1): permit ONLY single whole-note full-exit Transact (outputMask === 0).
    let decodedPrePool: ReturnType<typeof decodePoolState> | null = null
    const prePoolAcc = preInfoMap.get(poolPdaB58)
    if (prePoolAcc && prePoolAcc.owner === cfg.programId) {
      try {
        decodedPrePool = decodePoolState(prePoolAcc.bytes)
      } catch {
        await releaseAll(false)
        emitRejectedOutcome(503, 'RPC_UNAVAILABLE')
        return errorResponse(
          request,
          cfg,
          503,
          'RPC_UNAVAILABLE',
          'PoolState account bytes from RPC are malformed; refusing to proceed fail-closed.',
        )
      }
      if (decodedPrePool.poolId !== verdict.poolId) {
        await releaseAll(false)
        emitRejectedOutcome(503, 'RPC_UNAVAILABLE')
        return errorResponse(
          request,
          cfg,
          503,
          'RPC_UNAVAILABLE',
          'PoolState account header poolId mismatch; refusing to proceed fail-closed.',
        )
      }
      if (decodedPrePool.paused >= PAUSE_HARD_FREEZE) {
        await releaseAll(false, true)
        emitRejectedOutcome(503, 'POOL_HARD_FROZEN')
        return errorResponse(
          request,
          cfg,
          503,
          'POOL_HARD_FROZEN',
          'Shielded pool is cryptographically hard-frozen (PAUSE_HARD_FREEZE); all spends and withdrawals are halted.',
        )
      }
      if (decodedPrePool.paused === PAUSE_SOFT && !isSoftPauseAllowedFullExit) {
        await releaseAll(false, true)
        emitRejectedOutcome(503, 'POOL_PAUSED')
        return errorResponse(
          request,
          cfg,
          503,
          'POOL_PAUSED',
          'Shielded pool is currently soft-paused (PAUSE_SOFT); only whole-note full exits (output_mask == 0) remain enabled.',
        )
      }
    }

    const expectedPoolVkId = decodedPrePool?.vkId ?? VK_ID_DEFAULT
    const mismatchedVkIx = verdict.audrenInstructions.find((ix) => ix.vkId !== expectedPoolVkId)
    if (mismatchedVkIx) {
      await releaseAll(false)
      emitRejectedOutcome(400, 'FIREWALL_REJECTED')
      return errorResponse(
        request,
        cfg,
        400,
        'FIREWALL_REJECTED',
        `Unsupported vk_id ${mismatchedVkIx.vkId} (expected active pool vk_id ${expectedPoolVkId}).`,
      )
    }

    // Pre-evaluate per-mint VaultGuard outflow cap from the already-fetched account before
    // paying getLatestBlockhash + simulateTransaction RPC costs (blocks unauthenticated
    // pre-Groth16 6033 simulation DoS amplification while allowing a +4-slot decay grace margin).
    let decodedPreVg: ReturnType<typeof decodeVaultGuard> | null = null
    let requestedPreOutflow = 0n
    if (activeVaultGuardB58) {
      const expectedVgMint = verdict.transactMeta?.mint ?? verdict.execMeta?.mintIn ?? null
      requestedPreOutflow = verdict.transactMeta
        ? verdict.transactMeta.publicAmountOut + verdict.transactMeta.relayerFee
        : verdict.execMeta
          ? verdict.execMeta.amountIn + (verdict.execMeta.feeOnOutput ? 0n : verdict.execMeta.relayerFee)
          : 0n
      if (requestedPreOutflow > U64_MAX) {
        await releaseAll(true)
        emitRejectedOutcome(400, 'INVALID_REQUEST')
        return errorResponse(
          request,
          cfg,
          400,
          'INVALID_REQUEST',
          'Requested public outflow plus relayer fee exceeds u64::MAX.',
        )
      }
      const vgAcc = preInfoMap.get(activeVaultGuardB58)
      if (vgAcc && vgAcc.owner === cfg.programId) {
        try {
          decodedPreVg = decodeVaultGuard(vgAcc.bytes)
        } catch {
          await releaseAll(false)
          emitRejectedOutcome(503, 'RPC_UNAVAILABLE')
          return errorResponse(
            request,
            cfg,
            503,
            'RPC_UNAVAILABLE',
            'VaultGuard account bytes from RPC are malformed; refusing to proceed fail-closed.',
          )
        }
        if (
          decodedPreVg.poolId !== verdict.poolId ||
          (expectedVgMint !== null && decodedPreVg.mint !== expectedVgMint)
        ) {
          await releaseAll(false)
          emitRejectedOutcome(503, 'RPC_UNAVAILABLE')
          return errorResponse(
            request,
            cfg,
            503,
            'RPC_UNAVAILABLE',
            'VaultGuard account header does not match submitted pool or mint; refusing to proceed fail-closed.',
          )
        }
        if (decodedPreVg.enabled && requestedPreOutflow > 0n) {
          // Static per-transaction cap violation: waiting will never help, so omit Retry-After.
          if (decodedPreVg.maxSingleTx > 0n && requestedPreOutflow > decodedPreVg.maxSingleTx) {
            await releaseAll(false, true)
            emitRejectedOutcome(429, 'OUTFLOW_CAP_EXCEEDED')
            return errorResponse(
              request,
              cfg,
              429,
              'OUTFLOW_CAP_EXCEEDED',
              `Requested outflow (${requestedPreOutflow.toString()}) exceeds this mint's per-transaction VaultGuard cap (maxSingleTx=${decodedPreVg.maxSingleTx.toString()}); split into smaller transactions.`,
            )
          }
          // Static window-ceiling violation (or invalid on-chain windowSlots == 0 / > MAX_VAULT_GUARD_WINDOW_SLOTS):
          // waiting can never resolve this, so omit Retry-After.
          if (
            decodedPreVg.maxOutflow === 0n ||
            decodedPreVg.windowSlots === 0n ||
            decodedPreVg.windowSlots > MAX_VAULT_GUARD_WINDOW_SLOTS ||
            requestedPreOutflow > decodedPreVg.maxOutflow
          ) {
            await releaseAll(false, true)
            emitRejectedOutcome(429, 'OUTFLOW_CAP_EXCEEDED')
            return errorResponse(
              request,
              cfg,
              429,
              'OUTFLOW_CAP_EXCEEDED',
              decodedPreVg.windowSlots === 0n ||
                decodedPreVg.windowSlots > MAX_VAULT_GUARD_WINDOW_SLOTS
                ? `VaultGuard windowSlots (${decodedPreVg.windowSlots.toString()}) is outside valid protocol bounds (1..=${MAX_VAULT_GUARD_WINDOW_SLOTS.toString()}).`
                : `Requested outflow (${requestedPreOutflow.toString()}) exceeds this mint's VaultGuard rolling window cap (maxOutflow=${decodedPreVg.maxOutflow.toString()}); split into smaller transactions.`,
            )
          }
          if (
            initialPreCtx.slot !== null &&
            Number.isSafeInteger(initialPreCtx.slot) &&
            initialPreCtx.slot >= 0
          ) {
            const evalWithGrace = evaluateVaultGuardOutflow(
              decodedPreVg,
              requestedPreOutflow,
              BigInt(initialPreCtx.slot) + 4n,
            )
            if (!evalWithGrace.allowed) {
              await releaseAll(false, true)
              emitRejectedOutcome(429, 'OUTFLOW_CAP_EXCEEDED')
              return errorResponse(
                request,
                cfg,
                429,
                'OUTFLOW_CAP_EXCEEDED',
                'Per-mint rolling outflow cap (VaultGuard) temporarily exceeded; retry shortly or split into a smaller amount.',
                { retryAfterSec: 15 },
              )
            }
          }
        }
      }
    }

    const batchPageEntries = verdict.audrenInstructions.map((ix) => ({
      poolId: ix.poolId,
      outLaneId: ix.outLaneId,
      outputCount: ix.outputCount,
      kemCount: ix.kemCount,
      nullifierCount: ix.nullifiers.length,
      pages: ix.pages,
    }))

    // Pass MAX_SELF_PAY_OPEN_PAGE_OUTFLOW_LAMPORTS initially so exact rollover simulation succeeds
    // when RentVault has a deficit; pre-sign convergence tightens each ix to its exact simulated deficit.
    const exactPlan = planBatchMissingOpenPageIxs({
      payerB58: signer.pubkeyB58,
      programId: cfg.programId,
      entries: batchPageEntries,
      fetchedAccounts: fetchedPageMap,
      maxPayerDeficit: MAX_SELF_PAY_OPEN_PAGE_OUTFLOW_LAMPORTS,
    })
    if (!exactPlan.ok) {
      await releaseAll(true)
      emitRejectedOutcome(400, 'INVALID_PAGE_PDA')
      return errorResponse(request, cfg, 400, 'INVALID_PAGE_PDA', exactPlan.error)
    }

    const rentFloors: RentFloors = {
      rentVaultReserveFloor: rentSchedule.rentVaultReserveLamports,
      bundleRentFloor: rentSchedule.bundlePageRentLamports,
      siblingRentFloor: rentSchedule.siblingPageRentLamports,
      subrootRentFloor: rentSchedule.subrootPageRentLamports,
      memoRentFloor: rentSchedule.memoPageRentLamports,
      kemRentFloor: rentSchedule.kemPageRentLamports,
      nfPageRentFloor: rentSchedule.nfPageRentLamports,
    }

    const { baseCu } = computeCalibratedAudrenCu(verdict, requestedComputeUnitLimit)
    const setupAtaCu = verdict.setupAtas.reduce(
      (sum, s) =>
        sum +
        (base58Encode(s.tokenProgram) === TOKEN_2022_PROGRAM_ID_STR
          ? CU_LIMIT_SETUP_ATA_TOKEN_2022
          : CU_LIMIT_SETUP_ATA_CLASSIC),
      0,
    )
    const exactOpenCu = exactPlan.openPageIxs.reduce(
      (sum, ix) => sum + computeOpenPageIxCuLimit(ix, cfg.programId),
      0,
    )
    const audrenIxs = buildAudrenSolanaInstructions(verdict, cfg.programIdBytes)
    const initialSetupIxs = verdict.setupAtas.map((s) =>
      buildCreateAtaIdempotentIx({
        payer: signer.pubkey,
        ata: s.ata,
        owner: s.owner,
        mint: s.mint,
        tokenProgram: s.tokenProgram,
      }),
    )
    const baseTxEstimate = estimateV1TxWireLen(
      signer.pubkey,
      [...exactPlan.openPageIxs, ...initialSetupIxs, ...verdict.preInstructions, ...audrenIxs],
      {
        computeUnitLimit: baseCu,
        priorityFeeLamports: 1_000n,
        ...(requestedHeapSize !== undefined ? { heapSize: requestedHeapSize } : {}),
      },
    )
    const maxExtraAccounts = Math.max(0, SOLANA_TX_V1_MAX_ACCOUNTS - baseTxEstimate.uniqueAccountCount)
    const maxExtraByBytes = Math.max(
      0,
      Math.floor((SOLANA_TX_V1_MAX_SIZE - baseTxEstimate.wireLen) / PROACTIVE_OPEN_PAGE_WIRE_BYTES),
    )
    const preIxCu = verdict.preInstructions.length * 40_000
    const maxExtraCu = Math.max(0, MAX_CU_TX_CEILING - (baseCu + setupAtaCu + exactOpenCu + preIxCu))

    const rolloverPlan = await planRolloverOpenPages({
      rpcUrl: cfg.rpcUrl,
      payerB58: signer.pubkeyB58,
      programId: cfg.programId,
      entries: batchPageEntries,
      fetchedAccounts: fetchedPageMap,
      preAccountInfoMap: preInfoMap,
      rentFloors,
      exactPlan,
      allowProactive: true,
      maxExtraAccounts,
      maxExtraByBytes,
      maxExtraCu,
    })

    // Acquire mandatory open_page_locks for exact rollover lanes
    if (rolloverPlan.exactLaneIds.length > 0) {
      const lock = await guard.acquireOpenPageLock({
        poolId: verdict.poolId,
        laneIds: rolloverPlan.exactLaneIds,
        leaseId: openPageLeaseId,
        ttlMs: OPEN_PAGE_LOCK_TTL_MS,
      })
      if (!lock.allowed) {
        await releaseAll(false)
        emitRejectedOutcome(503, 'LANE_ROLLOVER_BUSY')
        return errorResponse(
          request,
          cfg,
          503,
          'LANE_ROLLOVER_BUSY',
          'Another transaction is currently opening the rollover page on this pool; retry shortly.',
          { retryAfterSec: lock.retryAfterSec ?? 2 },
        )
      }
      heldExactOpenPageLanes = [...rolloverPlan.exactLaneIds]
    }

    // Opportunistically lock proactive rollover lanes; drop busy lanes cleanly
    let activeProactiveIxs: SolanaInstruction[] = []
    for (const [laneId, ixs] of rolloverPlan.proactiveLaneMap.entries()) {
      if (heldExactOpenPageLanes.includes(laneId)) {
        activeProactiveIxs.push(...ixs)
        continue
      }
      const lock = await guard.acquireOpenPageLock({
        poolId: verdict.poolId,
        laneIds: [laneId],
        leaseId: openPageLeaseId,
        ttlMs: OPEN_PAGE_LOCK_TTL_MS,
      })
      if (lock.allowed) {
        heldProactiveOpenPageLanes.push(laneId)
        activeProactiveIxs.push(...ixs)
      }
    }

    // Pre-sim SPL account screening probe — skipped completely when neither built-in screening nor
    // any custom `onBeforeBroadcast` hook is registered (zero wasted RPC reads).
    const hasBeforeBroadcast = hooks.some((h) => typeof h.onBeforeBroadcast === 'function')
    const needsScreeningAddresses = cfg.screeningEnabled || hasBeforeBroadcast
    let excludedForScreening: Set<string> | null = null
    let candidates: ReturnType<typeof collectExternalCandidateAddresses> | null = null
    let watchedSplAccounts: string[] = []
    if (needsScreeningAddresses) {
      excludedForScreening = collectExcludedProtocolAddresses(cfg, verdict, signers)
      candidates = collectExternalCandidateAddresses(verdict)
      const splFilter = await filterSplAccountsForScreening({
        rpcUrl: cfg.rpcUrl,
        candidates: candidates.splCandidates,
        writableCandidates: candidates.writableCandidates,
        excluded: excludedForScreening,
        alwaysWatch: candidates.alwaysWatchSpl,
      })
      if (splFilter.overflowed) {
        await releaseAll(true)
        emitRejectedOutcome(400, 'FIREWALL_REJECTED')
        return errorResponse(
          request,
          cfg,
          400,
          'FIREWALL_REJECTED',
          'Submission contains too many unscreenable external accounts.',
        )
      }
      watchedSplAccounts = splFilter.watched
    }

    // Priority fee clamping (strict 5,000 lamport ceiling on untrusted CPI, recent reverts, or concurrent self-pay)
    const maxPriorityCap =
      verdict.hasUntrustedCpiTarget || hasRecentRevert || hasActiveSelfPay
        ? MAX_UNTRUSTED_CPI_PRIORITY_FEE_LAMPORTS
        : MAX_PRIORITY_FEE_LAMPORTS
    const priorityFeeLamports = clampPriorityFeeLamports(
      requestedPriorityFeeLamports,
      maxPriorityCap,
    )

    // Slot-pinned simulation + setupAtas convergence + exact OpenPage deficit tightening (max 5 passes)
    let activeSetupAtas: ValidatedSetupAta[] = [...verdict.setupAtas]
    let activeExactOpenIxs: SolanaInstruction[] = [...rolloverPlan.exactOpenPageIxs]
    let finalSim: SimulationResult | null = null
    let finalPreMap = new Map<string, RpcAccountInfo | null>()
    let finalBlockhash = ''
    let finalLastValidBlockHeight = 0
    let finalTxConfig: {
      computeUnitLimit: number
      priorityFeeLamports: bigint
      heapSize?: number
    } = {
      computeUnitLimit: baseCu,
      priorityFeeLamports,
      ...(requestedHeapSize !== undefined ? { heapSize: requestedHeapSize } : {}),
    }
    let finalAllIxs: SolanaInstruction[] = []
    let finalWatchAddresses: string[] = []
    let finalOpenPageDeficitFloor = 0n
    let finalPostOpenVaultAvail = new Map<string, bigint>()
    let slotSkewed = false

    for (let pass = 0; pass < 5; pass++) {
      const setupIxs = activeSetupAtas.map((s) =>
        buildCreateAtaIdempotentIx({
          payer: signer.pubkey,
          ata: s.ata,
          owner: s.owner,
          mint: s.mint,
          tokenProgram: s.tokenProgram,
        }),
      )
      const currentSetupCu = activeSetupAtas.reduce(
        (sum, s) =>
          sum +
          (base58Encode(s.tokenProgram) === TOKEN_2022_PROGRAM_ID_STR
            ? CU_LIMIT_SETUP_ATA_TOKEN_2022
            : CU_LIMIT_SETUP_ATA_CLASSIC),
        0,
      )
      let currentProactiveCu = activeProactiveIxs.reduce(
        (sum, ix) => sum + computeOpenPageIxCuLimit(ix, cfg.programId),
        0,
      )
      let candidateIxs = [
        ...activeExactOpenIxs,
        ...activeProactiveIxs,
        ...setupIxs,
        ...verdict.preInstructions,
        ...audrenIxs,
      ]
      const estCfg = {
        computeUnitLimit: baseCu,
        priorityFeeLamports,
        ...(requestedHeapSize !== undefined ? { heapSize: requestedHeapSize } : {}),
      }
      let est = estimateV1TxWireLen(signer.pubkey, candidateIxs, estCfg)
      if (
        activeProactiveIxs.length > 0 &&
        (est.wireLen > SOLANA_TX_V1_MAX_SIZE || est.uniqueAccountCount > SOLANA_TX_V1_MAX_ACCOUNTS)
      ) {
        activeProactiveIxs = []
        await releaseProactiveOpenPageLanes()
        currentProactiveCu = 0
        candidateIxs = [
          ...activeExactOpenIxs,
          ...setupIxs,
          ...verdict.preInstructions,
          ...audrenIxs,
        ]
        est = estimateV1TxWireLen(signer.pubkey, candidateIxs, estCfg)
      }
      if (est.wireLen > SOLANA_TX_V1_MAX_SIZE || est.uniqueAccountCount > SOLANA_TX_V1_MAX_ACCOUNTS) {
        await releaseAll(true)
        emitRejectedOutcome(400, 'TX_TOO_LARGE')
        return errorResponse(
          request,
          cfg,
          400,
          'TX_TOO_LARGE',
          `Compiled Solana Transaction v1 exceeds protocol limits (${est.wireLen} B, ${est.uniqueAccountCount} accounts).`,
        )
      }

      const computeUnitLimit = Math.min(
        MAX_CU_TX_CEILING,
        baseCu + currentSetupCu + exactOpenCu + currentProactiveCu + preIxCu,
      )
      finalTxConfig = {
        computeUnitLimit,
        priorityFeeLamports,
        ...(requestedHeapSize !== undefined ? { heapSize: requestedHeapSize } : {}),
      }

      let bh: { blockhash: string; lastValidBlockHeight: number }
      try {
        const bhRes = await rpcCall<{
          value?: { blockhash?: unknown; lastValidBlockHeight?: unknown }
        }>(cfg.rpcUrl, 'getLatestBlockhash', [{ commitment: 'confirmed' }])
        const rawBlockhash = bhRes?.value?.blockhash
        const rawHeight = bhRes?.value?.lastValidBlockHeight
        if (
          typeof rawBlockhash !== 'string' ||
          !isValidPubkey(rawBlockhash) ||
          typeof rawHeight !== 'number' ||
          !Number.isSafeInteger(rawHeight) ||
          rawHeight <= 0
        ) {
          throw new Error('Malformed getLatestBlockhash RPC response')
        }
        bh = { blockhash: rawBlockhash, lastValidBlockHeight: rawHeight }
      } catch {
        await releaseAll(false)
        emitRejectedOutcome(503, 'RPC_UNAVAILABLE')
        return errorResponse(
          request,
          cfg,
          503,
          'RPC_UNAVAILABLE',
          'Upstream Solana RPC is temporarily unavailable.',
        )
      }
      finalBlockhash = bh.blockhash
      finalLastValidBlockHeight = bh.lastValidBlockHeight

      if (
        requestedMaxValidBlockHeight !== undefined &&
        finalLastValidBlockHeight > requestedMaxValidBlockHeight
      ) {
        await releaseAll(false)
        emitRejectedOutcome(408, 'DEADLINE_EXCEEDED')
        return errorResponse(
          request,
          cfg,
          408,
          'DEADLINE_EXCEEDED',
          `Fresh blockhash lastValidBlockHeight (${finalLastValidBlockHeight}) exceeds caller maxValidBlockHeight (${requestedMaxValidBlockHeight}); transaction aborted before broadcast.`,
        )
      }

      // Simulate with an unsigned all-zero placeholder signature (`sigVerify: false`) so the
      // read RPC never receives a valid fee-payer signature before cost-ceiling, budget, and
      // `onBeforeBroadcast` screening hooks all pass.
      const simCandidate = buildUnsignedV1TransactionForSimulation(
        signer.pubkey,
        finalBlockhash,
        candidateIxs,
        finalTxConfig,
      )

      const watchSet = new Set<string>([
        signer.pubkeyB58,
        base58Encode(deriveRentVaultPda(verdict.poolId, cfg.programId).address),
      ])
      if (verdict.watchedRelayerFeeAta) watchSet.add(verdict.watchedRelayerFeeAta)
      if (verdict.nativeSolFeeRecipient) watchSet.add(verdict.nativeSolFeeRecipient)
      const shouldWatchExecVaultOut = Boolean(
        verdict.execMeta &&
          (verdict.execMeta.feeOnOutput || fallbackToOutputFeeMint || zeroFeeExecAltOutMint !== null),
      )
      const shouldWatchExecSameVaultRefund = Boolean(
        shouldWatchExecVaultOut &&
          verdict.execMeta &&
          verdict.execMeta.vaultOut === verdict.execMeta.vaultIn &&
          verdict.execMeta.refundLeftover,
      )
      if (shouldWatchExecVaultOut && verdict.execMeta) {
        watchSet.add(verdict.execMeta.vaultOut)
      }
      if (shouldWatchExecSameVaultRefund) {
        if (verdict.pages.siblingPage) watchSet.add(verdict.pages.siblingPage)
        if (verdict.pages.nextSibling) watchSet.add(verdict.pages.nextSibling)
      }
      for (const s of activeSetupAtas) watchSet.add(base58Encode(s.ata))
      for (const ix of [...activeExactOpenIxs, ...activeProactiveIxs]) {
        watchSet.add(base58Encode(ix.accounts[3]!.pubkey))
        watchSet.add(base58Encode(ix.accounts[4]!.pubkey))
      }
      for (const spl of watchedSplAccounts) watchSet.add(spl)
      const watchAddresses = Array.from(watchSet)

      // Codex R9 #4: Keep `fetchMultipleAccountsWithContext` failures and transient RPC node-unhealthy
      // JSON-RPC errors (e.g. `-32005 Node is unhealthy`, `-32004`, `-32009`, `-32014`, `-32603`)
      // cleanly separated from definite simulation rejections (`-32002` / `-32602`) so unhealthy RPC
      // nodes NEVER return `422 SIMULATION_FAILED` or strike/throttle the caller.
      const [preCtxRes, simRes] = await Promise.allSettled([
        fetchMultipleAccountsWithContext(cfg.rpcUrl, watchAddresses, {
          dataSlice: { offset: 0, length: 165 },
        }),
        simulateV1Transaction(cfg.rpcUrl, simCandidate.wireBytes, watchAddresses),
      ])
      if (simRes.status === 'rejected') {
        const reason = simRes.reason
        const isSimBlockhashErr =
          reason instanceof SolanaRpcJsonError &&
          (/blockhash not found|blockhashnotfound/i.test(reason.message) ||
            (typeof reason.data === 'object' &&
              reason.data !== null &&
              ((reason.data as { err?: unknown }).err === 'BlockhashNotFound' ||
                (typeof (reason.data as { err?: unknown }).err === 'object' &&
                  (reason.data as { err?: unknown }).err !== null &&
                  'BlockhashNotFound' in
                    ((reason.data as { err?: unknown }).err as Record<string, unknown>)))))
        const isDefiniteSimReject =
          !isSimBlockhashErr &&
          reason instanceof SolanaRpcJsonError &&
          (reason.code === -32002 || reason.code === -32602)
        if (isDefiniteSimReject) {
          await releaseAll(true)
          emitRejectedOutcome(422, 'SIMULATION_FAILED')
          return errorResponse(
            request,
            cfg,
            422,
            'SIMULATION_FAILED',
            'Pre-flight transaction simulation rejected by RPC.',
          )
        }
        await releaseAll(false)
        emitRejectedOutcome(503, 'RPC_UNAVAILABLE')
        return errorResponse(
          request,
          cfg,
          503,
          'RPC_UNAVAILABLE',
          isSimBlockhashErr
            ? 'Upstream RPC simulation node did not recognize the Gateway-selected blockhash; retry shortly.'
            : 'Upstream Solana RPC unavailable; retry.',
          isSimBlockhashErr ? { retryAfterSec: 2 } : undefined,
        )
      }
      if (preCtxRes.status === 'rejected') {
        await releaseAll(false)
        emitRejectedOutcome(503, 'RPC_UNAVAILABLE')
        return errorResponse(request, cfg, 503, 'RPC_UNAVAILABLE', 'Upstream Solana RPC unavailable; retry.')
      }
      const preCtx = preCtxRes.value
      const sim = simRes.value

      if (sim.err) {
        // Codex R10 #21: BlockhashNotFound on the Gateway-selected recent blockhash is an upstream
        // RPC/blockhash skew infrastructure failure — NEVER count it as a caller strike or 422.
        const isBlockhashNotFound =
          sim.err === 'BlockhashNotFound' ||
          (typeof sim.err === 'object' &&
            sim.err !== null &&
            'BlockhashNotFound' in (sim.err as Record<string, unknown>))
        if (isBlockhashNotFound) {
          await releaseAll(false)
          emitRejectedOutcome(503, 'RPC_UNAVAILABLE')
          return errorResponse(
            request,
            cfg,
            503,
            'RPC_UNAVAILABLE',
            'Upstream RPC simulation node did not recognize the Gateway-selected blockhash; retry shortly.',
            { retryAfterSec: 2 },
          )
        }
        const decoded = decodeAudrenProgramError(sim.err, {
          logs: sim.logs,
          programId: cfg.programId,
          requireProgramAttribution: true,
          includeGenericSolanaErrors: false,
        })
        const isOutflowCap = decoded?.code === 6033
        const isPoolPaused = decoded?.code === 6027
        const isProtocolPolicyThrottle = isOutflowCap || isPoolPaused
        await releaseAll(!isProtocolPolicyThrottle, isProtocolPolicyThrottle)
        if (isOutflowCap) {
          emitRejectedOutcome(429, 'OUTFLOW_CAP_EXCEEDED')
          const isStaticSingleTxCap =
            decodedPreVg?.enabled === true &&
            decodedPreVg.maxSingleTx > 0n &&
            requestedPreOutflow > decodedPreVg.maxSingleTx
          const isStaticWindowCap =
            decodedPreVg?.enabled === true &&
            (decodedPreVg.maxOutflow === 0n ||
              decodedPreVg.windowSlots === 0n ||
              decodedPreVg.windowSlots > MAX_VAULT_GUARD_WINDOW_SLOTS ||
              requestedPreOutflow > decodedPreVg.maxOutflow)
          if (isStaticSingleTxCap || isStaticWindowCap) {
            return errorResponse(
              request,
              cfg,
              429,
              'OUTFLOW_CAP_EXCEEDED',
              isStaticSingleTxCap
                ? `Requested outflow (${requestedPreOutflow.toString()}) exceeds this mint's per-transaction VaultGuard cap (maxSingleTx=${decodedPreVg!.maxSingleTx.toString()}); split into smaller transactions.`
                : decodedPreVg!.windowSlots === 0n ||
                    decodedPreVg!.windowSlots > MAX_VAULT_GUARD_WINDOW_SLOTS
                  ? `VaultGuard windowSlots (${decodedPreVg!.windowSlots.toString()}) is outside valid protocol bounds (1..=${MAX_VAULT_GUARD_WINDOW_SLOTS.toString()}).`
                  : `Requested outflow (${requestedPreOutflow.toString()}) exceeds this mint's VaultGuard rolling window cap (maxOutflow=${decodedPreVg!.maxOutflow.toString()}); split into smaller transactions.`,
            )
          }
          return errorResponse(
            request,
            cfg,
            429,
            'OUTFLOW_CAP_EXCEEDED',
            decoded.message ||
              'Per-mint rolling outflow cap (VaultGuard) temporarily exceeded; retry shortly or split into a smaller amount.',
            { retryAfterSec: 15 },
          )
        }
        if (isPoolPaused) {
          // A whole-note full exit can only fail with PoolPaused (6027) under PAUSE_HARD_FREEZE.
          const pauseCode = isSoftPauseAllowedFullExit ? 'POOL_HARD_FROZEN' : 'POOL_PAUSED'
          emitRejectedOutcome(503, pauseCode)
          return errorResponse(
            request,
            cfg,
            503,
            pauseCode,
            isSoftPauseAllowedFullExit
              ? 'Shielded pool is cryptographically hard-frozen (PAUSE_HARD_FREEZE); all spends and withdrawals are halted.'
              : decoded.message || 'Shielded pool is currently paused.',
          )
        }
        emitRejectedOutcome(422, 'SIMULATION_FAILED')
        const simMsg = decoded
          ? `Pre-flight simulation failed: ${decoded.message} ${decoded.hint}`
          : 'Pre-flight transaction simulation failed.'
        return errorResponse(request, cfg, 422, 'SIMULATION_FAILED', simMsg)
      }

      // Fail closed if either pre-sim or sim omitted a slot OR slots diverged
      if (preCtx.slot === null || sim.slot === null || preCtx.slot !== sim.slot) {
        slotSkewed = true
        continue
      }
      slotSkewed = false

      const passPreMap = new Map<string, RpcAccountInfo | null>()
      watchAddresses.forEach((addr, idx) => {
        passPreMap.set(addr, preCtx.accounts[idx] ?? null)
      })

      // Strip any setupAtas proven already initialized on-chain under their exact SPL/Token-2022 program
      const remainingSetupAtas = activeSetupAtas.filter((s) => {
        const acc = passPreMap.get(base58Encode(s.ata))
        const expectedOwner = base58Encode(s.tokenProgram)
        return !(acc && acc.owner === expectedOwner && acc.bytes.length > 0)
      })
      if (remainingSetupAtas.length < activeSetupAtas.length) {
        activeSetupAtas = remainingSetupAtas
        continue
      }

      // Compute exact simulated deficits and verify proactive pages stay 0-deficit
      const deficits = computeOpenPageDeficits({
        exactIxs: activeExactOpenIxs,
        proactiveIxs: activeProactiveIxs,
        preAccountInfoMap: passPreMap,
        floors: rentFloors,
        programId: cfg.programId,
      })
      if (activeProactiveIxs.length > 0 && deficits.proactiveDeficitFloor > 0n) {
        activeProactiveIxs = []
        await releaseProactiveOpenPageLanes()
        continue
      }
      if (activeExactOpenIxs.length > 0) {
        let tightened = false
        activeExactOpenIxs = activeExactOpenIxs.map((ix, i) => {
          const targetDeficit = deficits.perExactDeficits[i] ?? 0n
          const prevDeficit = new DataView(ix.data.buffer, ix.data.byteOffset, ix.data.byteLength).getBigUint64(14, true)
          if (prevDeficit !== targetDeficit) tightened = true
          return withOpenPageMaxPayerDeficit(ix, targetDeficit)
        })
        if (tightened && pass < 4) {
          continue
        }
      }

      finalSim = sim
      finalPreMap = passPreMap
      finalOpenPageDeficitFloor = deficits.totalDeficitFloor
      finalPostOpenVaultAvail = deficits.postOpenVaultAvail
      finalAllIxs = [
        ...activeExactOpenIxs,
        ...activeProactiveIxs,
        ...setupIxs,
        ...verdict.preInstructions,
        ...audrenIxs,
      ]
      finalWatchAddresses = watchAddresses
      break
    }

    if (slotSkewed || !finalSim) {
      await releaseAll(false)
      emitRejectedOutcome(503, 'SLOT_SKEW')
      return errorResponse(
        request,
        cfg,
        503,
        'SLOT_SKEW',
        'Pre-simulation account state slot did not converge with simulation slot; retry.',
      )
    }

    // Measure exact simulated lamport outflow and fee receipts (fail closed if RPC omitted watched state)
    const postSimMap = new Map<string, { lamports: bigint; owner: string; bytes: Uint8Array } | null>()
    finalWatchAddresses.forEach((addr, idx) => {
      postSimMap.set(addr, finalSim!.accounts[idx] ?? null)
    })

    const prePayerAcc = finalPreMap.get(signer.pubkeyB58)
    const postPayerAcc = postSimMap.get(signer.pubkeyB58)
    if (!prePayerAcc || !postPayerAcc) {
      await releaseAll(false)
      emitRejectedOutcome(502, 'SIMULATION_INCOMPLETE')
      return errorResponse(
        request,
        cfg,
        502,
        'SIMULATION_INCOMPLETE',
        'Simulation RPC omitted fee payer account state; refusing to proceed fail-closed.',
      )
    }
    if (
      verdict.nativeSolFeeToRelayer > 0n &&
      verdict.nativeSolFeeRecipient &&
      verdict.nativeSolFeeRecipient !== signer.pubkeyB58 &&
      !postSimMap.get(verdict.nativeSolFeeRecipient)
    ) {
      await releaseAll(false)
      emitRejectedOutcome(502, 'SIMULATION_INCOMPLETE')
      return errorResponse(
        request,
        cfg,
        502,
        'SIMULATION_INCOMPLETE',
        'Simulation RPC omitted native SOL fee recipient account state; retry.',
      )
    }
    if (verdict.watchedRelayerFeeAta && !postSimMap.get(verdict.watchedRelayerFeeAta)) {
      await releaseAll(false)
      emitRejectedOutcome(502, 'SIMULATION_INCOMPLETE')
      return errorResponse(
        request,
        cfg,
        502,
        'SIMULATION_INCOMPLETE',
        'Simulation RPC omitted gateway fee token account state; retry.',
      )
    }
    const shouldWatchExecVaultOut = Boolean(
      verdict.execMeta &&
        (verdict.execMeta.feeOnOutput || fallbackToOutputFeeMint || zeroFeeExecAltOutMint !== null),
    )
    const shouldWatchExecSameVaultRefund = Boolean(
      shouldWatchExecVaultOut &&
        verdict.execMeta &&
        verdict.execMeta.vaultOut === verdict.execMeta.vaultIn &&
        verdict.execMeta.refundLeftover,
    )
    if (
      verdict.opKind === 'exec_escrow' &&
      verdict.execMeta &&
      shouldWatchExecVaultOut &&
      (!postSimMap.get(verdict.execMeta.vaultOut) ||
        (shouldWatchExecSameVaultRefund &&
          !postSimMap.get(verdict.pages.siblingPage ?? '') &&
          !postSimMap.get(verdict.pages.nextSibling ?? '')))
    ) {
      await releaseAll(false)
      emitRejectedOutcome(502, 'SIMULATION_INCOMPLETE')
      return errorResponse(
        request,
        cfg,
        502,
        'SIMULATION_INCOMPLETE',
        'Simulation RPC omitted output vault account state; retry.',
      )
    }

    const prePayerLamports = BigInt(prePayerAcc.lamports)
    const postPayerLamports = BigInt(postPayerAcc.lamports)
    const rawNetOutflowLamports =
      prePayerLamports > postPayerLamports ? prePayerLamports - postPayerLamports : 0n

    // Determine exact verified fee received (strictly capped at parsed protocol relayerFee)
    let verifiedFeeMint: string | null = null
    let verifiedGrossFeeUnits = 0n
    let verifiedNetFeeUnits = 0n
    let nativeSolCreditedToSigner = 0n

    if (verdict.opKind === 'transfer') {
      if (verdict.shieldedCm2Fees.length > 0) {
        const firstMint = verdict.shieldedCm2Fees[0]!.mint
        const sameMint = verdict.shieldedCm2Fees.every((f) => f.mint === firstMint)
        if (sameMint && cfg.acceptedFeeMints.has(firstMint)) {
          const mintEntry = mintMetas[firstMint]
          const isSafe =
            firstMint === WSOL_MINT_STR ||
            Boolean(mintEntry?.meta.isValidMint && !mintEntry.meta.hasUnsafeSelfPayExt)
          if (isSafe) {
            const totalGross = verdict.shieldedCm2Fees.reduce((s, f) => s + f.amount, 0n)
            const haircut = applyToken2022FeeHaircut({
              tokenProgram:
                firstMint === WSOL_MINT_STR
                  ? CLASSIC_TOKEN_PROGRAM_ID_STR
                  : (mintEntry?.meta.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID_STR),
              mintData: mintEntry?.rawBytes,
              currentEpoch,
              grossAmount: totalGross,
              hops: 2,
            })
            verifiedFeeMint = firstMint
            verifiedGrossFeeUnits = totalGross
            verifiedNetFeeUnits = haircut.netAmount
          }
        }
      }
    } else if (verdict.nativeSolFeeToRelayer > 0n && verdict.nativeSolFeeRecipient) {
      if (verdict.nativeSolFeeRecipient === signer.pubkeyB58) {
        verifiedFeeMint = WSOL_MINT_STR
        verifiedGrossFeeUnits = verdict.nativeSolFeeToRelayer
        verifiedNetFeeUnits = verdict.nativeSolFeeToRelayer
        nativeSolCreditedToSigner = verdict.nativeSolFeeToRelayer
      } else {
        const preFeeOwner = BigInt(finalPreMap.get(verdict.nativeSolFeeRecipient)?.lamports ?? 0)
        const postFeeOwner = BigInt(postSimMap.get(verdict.nativeSolFeeRecipient)!.lamports)
        const delta = postFeeOwner > preFeeOwner ? postFeeOwner - preFeeOwner : 0n
        verifiedFeeMint = WSOL_MINT_STR
        verifiedGrossFeeUnits =
          delta > verdict.nativeSolFeeToRelayer ? verdict.nativeSolFeeToRelayer : delta
        verifiedNetFeeUnits = verifiedGrossFeeUnits
      }
    } else if (verdict.watchedRelayerFeeAta && verdict.watchedRelayerFeeMint) {
      const m = verdict.watchedRelayerFeeMint
      const mintEntry = mintMetas[m]
      const isSafe =
        m === WSOL_MINT_STR ||
        Boolean(mintEntry?.meta.isValidMint && !mintEntry.meta.hasUnsafeSelfPayExt)
      if (cfg.acceptedFeeMints.has(m) && isSafe) {
        const preAmt = readSplTokenAccountAmount(finalPreMap.get(verdict.watchedRelayerFeeAta)?.bytes)
        const postAmt = readSplTokenAccountAmount(postSimMap.get(verdict.watchedRelayerFeeAta)?.bytes)
        const rawDelta = postAmt > preAmt ? postAmt - preAmt : 0n
        const expectedProtocolFee =
          verdict.transactMeta && !verdict.transactMeta.unwrapWsol
            ? verdict.transactMeta.relayerFee
            : (verdict.execMeta?.relayerFee ?? 0n)
        const cappedDelta = rawDelta > expectedProtocolFee ? expectedProtocolFee : rawDelta
        const haircut = applyToken2022FeeHaircut({
          tokenProgram:
            m === WSOL_MINT_STR
              ? CLASSIC_TOKEN_PROGRAM_ID_STR
              : (mintEntry?.meta.tokenProgram ?? CLASSIC_TOKEN_PROGRAM_ID_STR),
          mintData: mintEntry?.rawBytes,
          currentEpoch,
          grossAmount: cappedDelta,
          hops: 1,
        })
        verifiedFeeMint = m
        // `feePaidUnits` records the exact on-chain gross protocol fee encoded in the instruction
        // once confirmed (never a Token-2022 simulated net credit that can shift across epochs),
        // while `verifiedNetFeeUnits` applies the Token-2022 haircut for break-even pricing.
        verifiedGrossFeeUnits = rawDelta > 0n ? expectedProtocolFee : 0n
        verifiedNetFeeUnits = haircut.netAmount
      }
    }

    // Deterministic protocol cost floor (defeats dust-prefunded withdraw_recipient ATA rent-siphon
    // and concurrent same-slot SOL inflows masking payer outflow during simulation).
    let setupAtaDeficitFloor = 0n
    for (const s of activeSetupAtas) {
      const ataB58 = base58Encode(s.ata)
      const tpB58 = base58Encode(s.tokenProgram)
      const acc = finalPreMap.get(ataB58)
      if (!acc || acc.owner !== tpB58 || acc.bytes.length === 0) {
        // NEVER credit pre-funded lamports on ANY uninitialized setupAta (withdraw_recipient OR
        // escrow-owned ATAs): an attacker can front-run broadcast via a direct Mode A transaction
        // (CreateIdempotent + CloseAccount) to reclaim 100% of their pre-funded dust and force the
        // gateway fee payer to fund the entire ATA rent on-chain.
        const mintBytes = mintMetas[base58Encode(s.mint)]?.rawBytes
        const ataByteLen = computeToken2022AtaByteLen(tpB58, mintBytes)
        setupAtaDeficitFloor += estimateAtaRentLamports(rentSchedule.ataRentLamports, tpB58, ataByteLen)
      }
    }
    const minGuaranteedOutputs = verdict.audrenInstructions.reduce(
      (sum, ix) => sum + ix.minOutputCount,
      0,
    )
    const totalKems = verdict.audrenInstructions.reduce((sum, ix) => sum + ix.kemCount, 0)
    const divCeil = (a: bigint, b: bigint) => (a + b - 1n) / b
    const liveNoteRentCap =
      divCeil(rentSchedule.bundlePageRentLamports, BigInt(BUNDLES_PER_PAGE)) +
      divCeil(rentSchedule.siblingPageRentLamports, BigInt(SIBLINGS_PER_PAGE)) +
      divCeil(rentSchedule.subrootPageRentLamports, SUBROOT_CHUNK_BUNDLES * BigInt(SUBROOTS_PER_PAGE)) +
      divCeil(rentSchedule.memoPageRentLamports, BigInt(MEMO_NOTES_PER_PAGE))
    const liveKemRentCap = divCeil(rentSchedule.kemPageRentLamports, BigInt(KEMS_PER_PAGE))
    const liveNfRentCap = divCeil(rentSchedule.nfPageRentLamports, BigInt(NF_PER_PAGE))
    const livePoolNoteRentPerNote = decodedPrePool
      ? decodedPrePool.paused !== PAUSE_OPEN
        ? 0n
        : decodedPrePool.noteRentFee < liveNoteRentCap
          ? decodedPrePool.noteRentFee
          : liveNoteRentCap
      : rentSchedule.noteRentPerLeafLamports
    const livePoolKemRentPerKem = decodedPrePool
      ? decodedPrePool.paused !== PAUSE_OPEN
        ? 0n
        : decodedPrePool.kemRentFee < liveKemRentCap
          ? decodedPrePool.kemRentFee
          : liveKemRentCap
      : rentSchedule.kemRentPerCapsuleLamports
    const livePoolNfRentPerNf = decodedPrePool
      ? decodedPrePool.paused !== PAUSE_OPEN
        ? 0n
        : decodedPrePool.nfRentFee < liveNfRentCap
          ? decodedPrePool.nfRentFee
          : liveNfRentCap
      : rentSchedule.nfPageRentPerNfLamports
    // Cap amortized rent contribution at RentVault's remaining post-OpenPage deficit,
    // matching program/src/custody.rs:967-991 (`collect_amortized_rent` `.min(deficit)`).
    // Uses `minGuaranteedOutputs` so conditional `REFUND_LEFTOVER` outputs do not inflate the floor
    // when simulation proves no leftover refund note was emitted (while actual refunds are captured
    // by `rawGrossCostLamports`).
    const rawAmortizedRentFloor =
      BigInt(verdict.nullifiers.length) * livePoolNfRentPerNf +
      BigInt(minGuaranteedOutputs) * livePoolNoteRentPerNote +
      BigInt(totalKems) * livePoolKemRentPerKem
    const poolRentVaultPdaB58 = base58Encode(deriveRentVaultPda(verdict.poolId, cfg.programId).address)
    const poolRentVaultAcc = finalPreMap.get(poolRentVaultPdaB58)
    let cappedAmortizedRentFloor = rawAmortizedRentFloor
    if (poolRentVaultAcc && poolRentVaultAcc.owner === cfg.programId) {
      const targetRentVaultBalance =
        rentSchedule.rentVaultReserveLamports +
        3n * rentSchedule.bundlePageRentLamports +
        rentSchedule.memoPageRentLamports +
        rentSchedule.kemPageRentLamports +
        rentSchedule.nfPageRentLamports
      const postOpenVaultLamports = finalPostOpenVaultAvail.has(poolRentVaultPdaB58)
        ? rentSchedule.rentVaultReserveLamports +
          (finalPostOpenVaultAvail.get(poolRentVaultPdaB58) ?? 0n)
        : BigInt(poolRentVaultAcc.lamports)
      const remainingVaultDeficit =
        targetRentVaultBalance > postOpenVaultLamports
          ? targetRentVaultBalance - postOpenVaultLamports
          : 0n
      if (cappedAmortizedRentFloor > remainingVaultDeficit) {
        cappedAmortizedRentFloor = remainingVaultDeficit
      }
    }

    const minExpectedCostLamports =
      5_000n +
      priorityFeeLamports +
      BigInt(verdict.nullifiers.length) * rentSchedule.nullifierRentLamports +
      cappedAmortizedRentFloor +
      setupAtaDeficitFloor +
      finalOpenPageDeficitFloor

    const rawGrossCostLamports =
      prePayerLamports + nativeSolCreditedToSigner > postPayerLamports
        ? prePayerLamports + nativeSolCreditedToSigner - postPayerLamports
        : 0n
    const grossCostLamports =
      rawGrossCostLamports > minExpectedCostLamports ? rawGrossCostLamports : minExpectedCostLamports
    const minNetOutflowFloor =
      minExpectedCostLamports > nativeSolCreditedToSigner
        ? minExpectedCostLamports - nativeSolCreditedToSigner
        : 0n
    const netOutflowLamports =
      rawNetOutflowLamports > minNetOutflowFloor ? rawNetOutflowLamports : minNetOutflowFloor

    // Evaluate commercial fee policy FIRST so outflow ceiling escalation strictly requires verified self-pay
    const pricingMint =
      verifiedFeeMint ??
      (feeMintCandidate && (verdict.opKind !== 'transfer' || cfg.acceptedFeeMints.has(feeMintCandidate))
        ? feeMintCandidate
        : WSOL_MINT_STR)

    const computeExecSimGrossOutBasis = (): bigint => {
      if (!verdict.execMeta) return 0n
      const preVaultOut = readSplTokenAccountAmount(finalPreMap.get(verdict.execMeta.vaultOut)?.bytes)
      const postVaultOut = readSplTokenAccountAmount(postSimMap.get(verdict.execMeta.vaultOut)?.bytes)
      const simFeeDelta = verdict.watchedRelayerFeeAta
        ? (() => {
            const preF = readSplTokenAccountAmount(finalPreMap.get(verdict.watchedRelayerFeeAta)?.bytes)
            const postF = readSplTokenAccountAmount(postSimMap.get(verdict.watchedRelayerFeeAta)?.bytes)
            return postF > preF ? postF - preF : 0n
          })()
        : 0n
      const execNf0 = verdict.ixData.byteLength >= 235 ? verdict.ixData.subarray(203, 235) : null
      const simNetRefund =
        verdict.execMeta.vaultOut === verdict.execMeta.vaultIn &&
        verdict.execMeta.refundLeftover &&
        execNf0
          ? extractSimExecNetRefundFromSiblingPages(execNf0, [
              verdict.pages.siblingPage ? postSimMap.get(verdict.pages.siblingPage)?.bytes : undefined,
              verdict.pages.nextSibling ? postSimMap.get(verdict.pages.nextSibling)?.bytes : undefined,
            ])
          : 0n
      return computeExecSimGrossOutBasisFromBalances({
        preVaultOut,
        postVaultOut,
        vaultIn: verdict.execMeta.vaultIn,
        vaultOut: verdict.execMeta.vaultOut,
        amountIn: verdict.execMeta.amountIn,
        relayerFeeAmount: verdict.execMeta.relayerFee,
        feeOnOutput: verdict.execMeta.feeOnOutput,
        minAmountOut: verdict.execMeta.minAmountOut,
        simFeeDelta,
        simNetRefund,
      })
    }

    // For ExecViaEscrow with feeOnOutput=true, use max(minAmountOut, simulatedGrossOut) to block
    // minAmountOut=0/1 bps toll evasion and allowMicroSubsidy whale abuse.
    let basisAmount: bigint | null = null
    if (verdict.opKind === 'withdraw') {
      basisAmount = verdict.transactMeta?.publicAmountOut ?? null
    } else if (verdict.opKind === 'exec_escrow' && verdict.execMeta) {
      if (verdict.execMeta.feeOnOutput || fallbackToOutputFeeMint) {
        basisAmount = computeExecSimGrossOutBasis()
      } else {
        basisAmount = verdict.execMeta.amountIn
      }
    }

    const hasActiveWithdrawRecipientAta = activeSetupAtas.some((s) => s.isWithdrawRecipientAta === true)
    const hasCustomOnQuoteFee = hooks.some((h) => Boolean(h.onQuoteFee))

    type SubmitSideEval =
      | { ok: true; draft: FeeQuoteDraft; mint: string }
      | {
          ok: false
          strike: boolean
          status: number
          code: string
          error: string
          retryAfterSec?: number
          headers?: Record<string, string>
        }

    const evaluateSubmitSide = async (
      sideMint: string,
      sideBasisAmount: bigint | null,
      sideFeeOnOutput: boolean,
    ): Promise<SubmitSideEval> => {
      const sideMintEntry = mintMetas[sideMint]
      const sideMintSafe =
        sideMint === WSOL_MINT_STR ||
        Boolean(sideMintEntry?.meta.isValidMint && !sideMintEntry.meta.hasUnsafeSelfPayExt)
      const sideDecimals = sideMint === WSOL_MINT_STR ? 9 : (sideMintEntry?.meta.decimals ?? 6)
      const sideDraftRes = computeFeeQuoteDraft({
        cfg,
        op: verdict.opKind,
        feeMint: sideMint,
        feeDecimals: sideDecimals,
        basisAmount: sideBasisAmount,
        estimatedCostLamports: grossCostLamports,
        missingAtaCount: activeSetupAtas.length,
        instructionCount: verdict.audrenInstructions.length,
        feeExempt: reqCtx.feeExempt,
        mintSafeForSelfPay: sideMintSafe,
        hasShieldedFvk: Boolean(fvkBundle),
        callerOverride: reqCtx.feeOverride,
        solPriceUsd: pricesUsd[WSOL_MINT_STR] ?? null,
        feeTokenPriceUsd: pricesUsd[sideMint] ?? null,
        requiresWithdrawRecipientAta: hasActiveWithdrawRecipientAta,
        applySubmitJitterTolerance: true,
        deferAffordabilityCheck: hasCustomOnQuoteFee,
      })
      if (!sideDraftRes.ok) {
        // Codex R10 #22: Upstream 5xx pricing failures (e.g. 503 PRICE_FEED_UNAVAILABLE or
        // 500 FEE_OVERFLOW) are gateway infrastructure errors and must NEVER burn a caller strike.
        return {
          ok: false,
          strike: sideDraftRes.status < 500,
          status: sideDraftRes.status,
          code: sideDraftRes.code,
          error: sideDraftRes.error,
        }
      }
      const submitQuoteCtx: GatewayFeeQuoteContext = {
        ...reqCtx,
        op: verdict.opKind,
        feeMint: sideMint,
        amount: sideBasisAmount,
        feeOnOutput: sideFeeOnOutput,
        unwrapWsol: verdict.transactMeta?.unwrapWsol ?? false,
        targetProgramId: verdict.execMeta?.targetProgramId ?? null,
        outputCount: verdict.audrenInstructions[0]?.outputCount ?? 0,
        instructionCount: verdict.audrenInstructions.length,
        missingAtaCount: activeSetupAtas.length,
      }
      const hooked = await runOnQuoteFeeHooks(hooks, submitQuoteCtx, sideDraftRes.draft)
      if (!hooked.ok) {
        return {
          ok: false,
          strike: false,
          status: hooked.decision.status,
          code: hooked.decision.code,
          error: hooked.decision.error ?? 'Submission denied by fee hook.',
          retryAfterSec: hooked.decision.retryAfterSec,
          headers: hooked.decision.headers,
        }
      }
      let draft = hooked.draft
      // Claude R20 #2: Mirror `/v1/fee-quote` hook-output bounds validation on `/v1/relay/submit`
      // so an operator `onQuoteFee` hook returning out-of-range `feeBps`/`maxFeeBps` fails closed 500.
      if (
        typeof draft.feeBps !== 'number' ||
        !Number.isInteger(draft.feeBps) ||
        draft.feeBps < 0 ||
        draft.feeBps > 10_000 ||
        (draft.maxFeeBps !== null &&
          (typeof draft.maxFeeBps !== 'number' ||
            !Number.isInteger(draft.maxFeeBps) ||
            draft.maxFeeBps < 0 ||
            draft.maxFeeBps > 10_000))
      ) {
        return {
          ok: false,
          strike: false,
          status: 500,
          code: 'POLICY_ERROR',
          error: 'Gateway fee hook returned out-of-range feeBps or maxFeeBps (must be integer in 0..=10000).',
        }
      }
      // Claude R5 M1: Match /v1/fee-quote post-hook anti-siphon parity so an onQuoteFee hook
      // sponsoring a withdrawal that creates a recipient ATA rejects identically at submit time.
      if (hasActiveWithdrawRecipientAta && draft.billingMode !== 'self_paying') {
        return {
          ok: false,
          strike: true,
          status: 402,
          code: 'FEE_REQUIRED',
          error: 'Creating a withdraw recipient ATA requires verified on-chain self-pay fee coverage.',
        }
      }
      // Re-validate grossed-up fee (including Token-2022 2-hop transfer-fee gross-up and hook adjustments)
      // against basisAmount and maxFeeBps so submit-time policy matches /v1/fee-quote 100%.
      if (
        draft.billingMode === 'self_paying' &&
        verdict.opKind !== 'transfer' &&
        sideBasisAmount !== null &&
        sideBasisAmount > 0n
      ) {
        let grossRequiredFee = draft.requiredNetUnits
        if (
          sideMintEntry?.meta.tokenProgram === TOKEN_2022_PROGRAM_ID_STR &&
          sideMintEntry.rawBytes &&
          grossRequiredFee > 0n
        ) {
          const activeFee = parseWorstCaseToken2022TransferFee(sideMintEntry.rawBytes, currentEpoch)
          if (activeFee && activeFee.bps > 0n) {
            grossRequiredFee = grossUpToken2022Amount(grossRequiredFee, activeFee, 2)
          }
        }
        const exceedsMaxFeeBps =
          draft.maxFeeBps !== null &&
          grossRequiredFee > (sideBasisAmount * BigInt(draft.maxFeeBps)) / 10_000n
        const exceedsBasisAmount = grossRequiredFee >= sideBasisAmount
        if (exceedsMaxFeeBps || exceedsBasisAmount) {
          if (cfg.feeModel === 'hybrid' && cfg.allowMicroSubsidy && !hasActiveWithdrawRecipientAta) {
            draft = {
              ...draft,
              billingMode: 'sponsored',
              requiredNetUnits: 0n,
              feeBps: 0,
              flatTollUnits: 0n,
              subsidyKind: 'micro',
              reason: 'Small amount sponsored under micro-subsidy rate limits.',
            }
          } else {
            return {
              ok: false,
              strike: true,
              status: 400,
              code: 'AMOUNT_TOO_SMALL',
              error: exceedsMaxFeeBps
                ? `Amount is too small to satisfy grossed-up fee floor under maxFeeBps (${draft.maxFeeBps}).`
                : 'Amount is too small to cover the grossed-up on-chain fee.',
            }
          }
        }
      }
      return { ok: true, draft, mint: sideMint }
    }

    let sideEval = await evaluateSubmitSide(
      pricingMint,
      basisAmount,
      Boolean(verdict.execMeta?.feeOnOutput || fallbackToOutputFeeMint),
    )

    // Codex R7 #2: When a zero-fee ExecViaEscrow has both mintIn and mintOut eligible, the wire
    // protocol forbids EXEC_FLAG_FEE_ON_OUTPUT on relayerFee=0. If input-side pricing requires a fee
    // (or fails AMOUNT_TOO_SMALL) while output-side pricing qualifies for sponsorship (e.g. hybrid
    // micro-subsidy or output-side onQuoteFee hook), honor the sponsored output-side quote.
    if (
      !fallbackToOutputFeeMint &&
      zeroFeeExecAltOutMint !== null &&
      zeroFeeExecAltOutMint !== pricingMint &&
      verifiedNetFeeUnits === 0n &&
      isMintSelfPayEligibleForOp(cfg, zeroFeeExecAltOutMint, 'exec_escrow', reqCtx.feeOverride) &&
      (!sideEval.ok ||
        (sideEval.draft.billingMode === 'self_paying' && sideEval.draft.requiredNetUnits > 0n))
    ) {
      const outSideEval = await evaluateSubmitSide(
        zeroFeeExecAltOutMint,
        computeExecSimGrossOutBasis(),
        true,
      )
      if (outSideEval.ok && outSideEval.draft.billingMode === 'sponsored') {
        sideEval = outSideEval
      }
    }

    if (!sideEval.ok) {
      await releaseAll(sideEval.strike)
      emitRejectedOutcome(sideEval.status, sideEval.code)
      return errorResponse(request, cfg, sideEval.status, sideEval.code, sideEval.error, {
        ...(sideEval.retryAfterSec !== undefined ? { retryAfterSec: sideEval.retryAfterSec } : {}),
        ...(sideEval.headers ? { headers: sideEval.headers } : {}),
      })
    }
    let effectiveDraft: FeeQuoteDraft = sideEval.draft

    let isSelfPaying = false
    let feeMode: SubmitOutcome['feeMode'] = 'sponsored'
    const isSinglePrivateOnboardingEligible =
      cfg.feeModel === 'hybrid' &&
      cfg.allowPublicOnboardingSubsidy &&
      verdict.opKind === 'transfer' &&
      verdict.audrenInstructions.length === 1 &&
      !hasActiveWithdrawRecipientAta

    if (reqCtx.feeExempt) {
      feeMode = 'exempt'
      isSelfPaying = false
    } else if (cfg.feeModel === 'free' || cfg.feeModel === 'offchain') {
      feeMode = cfg.feeModel === 'offchain' ? 'exempt' : 'sponsored'
      isSelfPaying = false
    } else if (effectiveDraft.billingMode === 'self_paying' && effectiveDraft.requiredNetUnits > 0n) {
      if (verifiedNetFeeUnits >= effectiveDraft.requiredNetUnits) {
        isSelfPaying = true
        feeMode = 'self_paying'
      } else if (verifiedNetFeeUnits === 0n && isSinglePrivateOnboardingEligible) {
        isSelfPaying = false
        feeMode = 'sponsored'
      } else {
        const code = verifiedNetFeeUnits === 0n ? 'FEE_REQUIRED' : 'INSUFFICIENT_FEE'
        await releaseAll(true)
        emitRejectedOutcome(402, code)
        return errorResponse(
          request,
          cfg,
          402,
          code,
          code === 'FEE_REQUIRED'
            ? `On-chain fee of at least ${effectiveDraft.requiredNetUnits.toString()} base units (${pricingMint}) is required.`
            : `Attached net fee (${verifiedNetFeeUnits.toString()}) is below required floor (${effectiveDraft.requiredNetUnits.toString()}).`,
        )
      }
    } else if (
      cfg.feeModel === 'hybrid' &&
      ((effectiveDraft.subsidyKind === 'micro' && cfg.allowMicroSubsidy) ||
        (effectiveDraft.subsidyKind === 'onboarding' && isSinglePrivateOnboardingEligible))
    ) {
      // If the caller attached a verified on-chain fee covering the full flat floor
      // (`verifiedNetFeeUnits >= minFlatFeeUnits`), honor it as `self_paying` so quota-exhausted
      // fallback quotes and cliff-band withdrawals succeed without consuming sponsored limits.
      if (
        verifiedNetFeeUnits > 0n &&
        effectiveDraft.minFlatFeeUnits > 0n &&
        verifiedNetFeeUnits >= effectiveDraft.minFlatFeeUnits
      ) {
        isSelfPaying = true
        feeMode = 'self_paying'
      } else {
        isSelfPaying = false
        feeMode = 'sponsored'
      }
    } else if (
      hasCustomOnQuoteFee &&
      effectiveDraft.billingMode === 'sponsored' &&
      (effectiveDraft.subsidyKind === undefined || effectiveDraft.subsidyKind === 'none')
    ) {
      // Honor self-paying flat floor when quote-time fallback quoted `self_paying` and caller paid it,
      // otherwise honor explicit operator `onQuoteFee` hook sponsorship override.
      if (
        verifiedNetFeeUnits > 0n &&
        effectiveDraft.minFlatFeeUnits > 0n &&
        verifiedNetFeeUnits >= effectiveDraft.minFlatFeeUnits
      ) {
        isSelfPaying = true
        feeMode = 'self_paying'
      } else {
        isSelfPaying = false
        feeMode = 'sponsored'
      }
    } else {
      // Fail closed in onchain/hybrid: never fall through to free sponsorship without an explicit authorized subsidy
      await releaseAll(true)
      emitRejectedOutcome(402, 'FEE_REQUIRED')
      return errorResponse(
        request,
        cfg,
        402,
        'FEE_REQUIRED',
        'Gateway requires an accepted self-pay on-chain fee.',
      )
    }

    // Unconditional anti-siphon rule across ALL fee models (free, offchain, feeExempt, hybrid, onchain):
    // NEVER fund creation of a withdraw recipient ATA (closeable by recipient for liquid SOL) without verified self-pay.
    if (hasActiveWithdrawRecipientAta && !isSelfPaying) {
      await releaseAll(true)
      emitRejectedOutcome(402, 'FEE_REQUIRED')
      return errorResponse(
        request,
        cfg,
        402,
        'FEE_REQUIRED',
        'Creating a withdraw recipient ATA requires verified on-chain self-pay fee coverage.',
      )
    }

    // Never allow unauthenticated/sponsored or anonymous fee-exempt callers (such as Mode 3
    // proof-only VIP tiers) to create intermediate-hop escrow ATAs or relayer fee ATAs.
    const isAnonymousFeeExempt = reqCtx.feeExempt && (reqCtx.anonymousIdentity || !reqCtx.callerId)
    const blockedSponsoredSetupAta =
      !isSelfPaying && (!reqCtx.feeExempt || isAnonymousFeeExempt)
        ? activeSetupAtas.find(
            (s) => s.role === 'intermediate_escrow' || s.role === 'relayer_fee',
          ) ?? null
        : null
    if (blockedSponsoredSetupAta) {
      await releaseAll(true)
      emitRejectedOutcome(402, 'FEE_REQUIRED')
      return errorResponse(
        request,
        cfg,
        402,
        'FEE_REQUIRED',
        blockedSponsoredSetupAta.role === 'intermediate_escrow'
          ? 'Creating an intermediate-hop escrow ATA requires verified on-chain self-pay fee coverage.'
          : 'Creating a gateway fee ATA requires verified on-chain self-pay fee coverage.',
      )
    }

    // Hard per-tx SOL outflow ceiling (strictly non-overridable; 0.30 SOL cap ONLY when verified self-pay covers rollover)
    const maxOutflowCap =
      isSelfPaying && activeExactOpenIxs.length > 0
        ? MAX_SELF_PAY_OPEN_PAGE_OUTFLOW_LAMPORTS
        : MAX_TX_OUTFLOW_LAMPORTS
    if (netOutflowLamports > maxOutflowCap || grossCostLamports > maxOutflowCap) {
      await releaseAll(true)
      emitRejectedOutcome(400, 'COST_CEILING_EXCEEDED')
      return errorResponse(
        request,
        cfg,
        400,
        'COST_CEILING_EXCEEDED',
        'Simulated SOL outflow exceeds gateway per-transaction safety cap.',
      )
    }

    // Build frozen `tx.involvedAddresses` with BOTH pre-sim and post-sim decoded SPL/Token-2022
    // owner/delegate/closeAuthority so CloseAccount or SetAuthority during CPI/preIx cannot hide a sanctioned account.
    const watchedAccountStates: Array<{
      address: string
      owner: string | null | undefined
      bytes: Uint8Array | null | undefined
    }> = []
    for (const addr of watchedSplAccounts) {
      const preSt = finalPreMap?.get(addr)
      if (preSt) {
        watchedAccountStates.push({ address: addr, owner: preSt.owner, bytes: preSt.bytes })
      }
      const postSt = postSimMap.get(addr)
      if (postSt) {
        watchedAccountStates.push({ address: addr, owner: postSt.owner, bytes: postSt.bytes })
      }
      if (!preSt && !postSt) {
        watchedAccountStates.push({ address: addr, owner: null, bytes: null })
      }
    }
    const involvedAddresses =
      needsScreeningAddresses && candidates && excludedForScreening
        ? buildInvolvedAddresses({
            directAddresses: candidates.direct,
            watchedAccounts: watchedAccountStates,
            excluded: excludedForScreening,
          })
        : []

    const txSummary: PreBroadcastTxSummary = Object.freeze({
      op: verdict.opKind,
      tag: verdict.tag === TAG_EXEC_VIA_ESCROW
        ? 'exec_via_escrow'
        : verdict.transactMeta?.assetMode === ASSET_MODE_PUBLIC
          ? 'transact_public'
          : 'transact_private',
      poolId: verdict.poolId,
      instructionCount: verdict.audrenInstructions.length,
      isSelfPaying,
      simulatedCostLamports: grossCostLamports,
      feeMint: verifiedFeeMint,
      feePaidUnits: verifiedNetFeeUnits,
      recipientAccount: verdict.transactMeta?.recipientAccount ?? null,
      targetProgramId: verdict.execMeta?.targetProgramId ?? null,
      mintIn: verdict.execMeta?.mintIn ?? verdict.transactMeta?.mint ?? null,
      mintOut: verdict.execMeta?.mintOut ?? null,
      publicAmountOut:
        verdict.transactMeta?.assetMode === ASSET_MODE_PUBLIC
          ? verdict.transactMeta.publicAmountOut
          : null,
      involvedAddresses,
      innocenceProof,
    })

    // Authorize spend & reserve budget + revert-burn circuit breaker AND renew open_page_locks
    // BEFORE running `onBeforeBroadcast` hooks so irreversible payment-settlement hooks (e.g., x402)
    // never settle funds for requests that fail rate-limit/budget checks or lose a rollover lock.
    const maxRevertBurnLamports = Number(5_000n + priorityFeeLamports)
    const sponsoredLamports = isSelfPaying || feeMode === 'exempt' ? 0 : Number(netOutflowLamports)
    const exemptLamports = feeMode === 'exempt' ? Number(netOutflowLamports) : 0
    const authRes = await guard.authorizeSpend({
      ipHash,
      opKind: verdict.opKind,
      nullifiers: verdict.nullifiers,
      lockOwner,
      sponsoredLamports,
      exemptLamports,
      selfPaying: isSelfPaying,
      feeExempt: feeMode === 'exempt',
      hasUntrustedCpiTarget: verdict.hasUntrustedCpiTarget,
      maxRevertBurnLamports,
      limits: {
        maxDailySponsoredLamports: Number(cfg.maxDailySponsoredLamports),
        maxDailyExemptLamports: Number(cfg.maxDailyExemptLamports),
        maxDailyRevertBurnLamports: Number(cfg.maxDailyRevertBurnLamports),
        ipMaxSponsoredPerHour: cfg.sponsoredPerIpPerHour,
        ipMaxSponsoredPerDay: cfg.sponsoredPerIpPerDay,
        ipCooldownSec: cfg.sponsoredCooldownSec,
        selfPayPerIpPer10m: cfg.selfPayPerIpPer10m,
      },
    })
    if (!authRes.allowed) {
      await releaseAll(false)
      emitRejectedOutcome(authRes.status ?? 429, authRes.code ?? 'RATE_LIMITED', feeMode)
      return errorResponse(
        request,
        cfg,
        authRes.status ?? 429,
        authRes.code ?? 'RATE_LIMITED',
        authRes.reason ?? 'Transaction budget authorization denied.',
        { retryAfterSec: authRes.retryAfterSec },
      )
    }
    reservationId = authRes.reservationId

    // Renew exact and proactive open_page_locks independently before hooks/broadcast:
    //   - Losing a mandatory exact rollover lease returns 503 LANE_ROLLOVER_BUSY.
    //   - Losing an optional proactive-only lease drops proactive pages cleanly without 503ing.
    if (heldExactOpenPageLanes.length > 0) {
      const renewed = await guard.renewOpenPageLock({
        poolId: verdict.poolId,
        laneIds: heldExactOpenPageLanes,
        leaseId: openPageLeaseId,
        ttlMs: OPEN_PAGE_LOCK_TTL_MS,
      })
      if (!renewed.allowed) {
        await releaseAll(false)
        emitRejectedOutcome(503, 'LANE_ROLLOVER_BUSY', feeMode)
        return errorResponse(
          request,
          cfg,
          503,
          'LANE_ROLLOVER_BUSY',
          'Lane rollover lock expired before broadcast; retry shortly.',
          { retryAfterSec: renewed.retryAfterSec ?? 2 },
        )
      }
    }
    if (heldProactiveOpenPageLanes.length > 0 && activeProactiveIxs.length > 0) {
      const proRenewed = await guard.renewOpenPageLock({
        poolId: verdict.poolId,
        laneIds: heldProactiveOpenPageLanes,
        leaseId: openPageLeaseId,
        ttlMs: OPEN_PAGE_LOCK_TTL_MS,
      })
      if (!proRenewed.allowed) {
        const droppedProactive = new Set(activeProactiveIxs)
        activeProactiveIxs = []
        await releaseProactiveOpenPageLanes()
        finalAllIxs = finalAllIxs.filter((ix) => !droppedProactive.has(ix))
        const remainingProactiveCu = activeProactiveIxs.reduce(
          (sum, ix) => sum + computeOpenPageIxCuLimit(ix, cfg.programId),
          0,
        )
        const remainingSetupCu = activeSetupAtas.reduce(
          (sum, s) =>
            sum +
            (base58Encode(s.tokenProgram) === TOKEN_2022_PROGRAM_ID_STR
              ? CU_LIMIT_SETUP_ATA_TOKEN_2022
              : CU_LIMIT_SETUP_ATA_CLASSIC),
          0,
        )
        finalTxConfig = {
          ...finalTxConfig,
          computeUnitLimit: Math.min(
            MAX_CU_TX_CEILING,
            baseCu + remainingSetupCu + exactOpenCu + remainingProactiveCu + preIxCu,
          ),
        }
      }
    }

    // Fail closed if the configured read or send RPC endpoint does not match the declared cluster genesis.
    // MUST run BEFORE `onBeforeBroadcast` hooks so irreversible payment-settlement hooks (e.g. x402)
    // never collect funds if cluster identity verification fails or RPC is unavailable.
    try {
      await verifyRpcGenesisHash(cfg.rpcUrl, cfg.cluster)
      if (cfg.sendRpcUrl !== cfg.rpcUrl) {
        await verifyRpcGenesisHash(cfg.sendRpcUrl, cfg.cluster, {
          extraHeaders: cfg.sendRpcHeaders,
          allowMethodNotFound: true,
        })
      }
    } catch (genesisErr) {
      await releaseAll(false)
      const isMismatch = genesisErr instanceof RpcClusterMismatchError
      const code = isMismatch ? 'RPC_CLUSTER_MISMATCH' : 'RPC_UNAVAILABLE'
      emitRejectedOutcome(503, code, feeMode)
      return errorResponse(
        request,
        cfg,
        503,
        code,
        isMismatch
          ? 'Configured Solana RPC cluster genesis does not match gateway cluster.'
          : 'Unable to verify Solana RPC cluster identity before broadcast; retry.',
      )
    }

    // Final sign (with tightened max_payer_deficit and converged setupAtas) and pre-broadcast WAL.
    // Persist the durable WAL + verify reservation/nullifier lock ownership BEFORE running
    // `onBeforeBroadcast` hooks so irreversible payment-settlement hooks (e.g. x402) NEVER collect
    // payment for a submission that fails WAL persistence or lost its reservation lock.
    const finalTx = buildAndSignV1Transaction(
      signer.secret32,
      finalBlockhash,
      finalAllIxs,
      finalTxConfig,
    )
    // Count only OpenPage instructions targeting pages that were genuinely uninitialized pre-sim
    // (excluding idempotent no-op OpenPage calls where the page account already existed).
    // OpenPage (0x11) canonical account layout: [0]=payer, [1]=pool, [2]=tree, [3]=rent_vault, [4]=page, [5]=system.
    const attemptedOpenIxs = [...activeExactOpenIxs, ...activeProactiveIxs]
    let newlyCreatedPagesCount = 0
    for (const openIx of attemptedOpenIxs) {
      const pageMeta = openIx.accounts[4]
      if (!pageMeta) continue
      const pageB58 = base58Encode(pageMeta.pubkey)
      const prePage = finalPreMap.get(pageB58)
      if (!prePage || prePage.bytes.length === 0) {
        newlyCreatedPagesCount += 1
      }
    }

    // Durable pre-broadcast WAL (`initialStatus: 'prepared'`): atomically verify reservation +
    // nullifier ownership, persist `pending_broadcasts`, and attach `tx_signature` BEFORE running
    // veto & settlement hooks. Concurrent identical requests see `409 NULLIFIER_IN_FLIGHT` (never
    // `202 sent_unconfirmed`) until `markPendingBroadcastSent` flips `'broadcast'` right before send.
    try {
      await guard.recordPendingBroadcast({
        signature: finalTx.signature,
        payerPubkey: signer.pubkeyB58,
        ipHash,
        opKind: verdict.opKind,
        selfPaying: isSelfPaying,
        feeExempt: feeMode === 'exempt',
        sponsoredLamports,
        exemptLamports,
        burnedFeeLamports: maxRevertBurnLamports,
        lastValidBlockHeight: finalLastValidBlockHeight,
        reservationId,
        nullifiers: verdict.nullifiers,
        lockOwner,
        payloadHash,
        initialStatus: 'prepared',
      })
    } catch (walErr) {
      await releaseAll(false)
      const isExpired =
        walErr instanceof Error && walErr.message.startsWith('RESERVATION_EXPIRED')
      const status = isExpired ? 409 : 503
      const code = isExpired ? 'NULLIFIER_IN_FLIGHT' : 'RPC_UNAVAILABLE'
      emitRejectedOutcome(status, code, feeMode)
      return errorResponse(
        request,
        cfg,
        status,
        code,
        isExpired
          ? 'Submission reservation or nullifier lock expired before broadcast; retry.'
          : 'Gateway guard state temporarily unavailable before broadcast; retry.',
        isExpired ? { retryAfterSec: 5 } : undefined,
      )
    }

    // Durable WAL is now prepared: `finally` MUST NEVER delete `inflight_nullifiers`
    // (only hook denial, dispatch-promotion failure, or definite preflight rejection cancels the WAL explicitly).
    guardSettled = true

    const cancelPreparedWalWithRetry = async (recordFailure: boolean) => {
      const cancelReq = {
        signature: finalTx.signature,
        reservationId,
        lockOwner,
        ipHash,
        nullifiers: verdict.nullifiers,
        recordFailure,
      }
      try {
        await guard.cancelPendingBroadcast(cancelReq)
      } catch {
        await guard.cancelPendingBroadcast(cancelReq).catch(() => {})
      }
      const heldLanes = getAllHeldOpenPageLanes()
      if (heldLanes.length > 0) {
        await guard
          .releaseOpenPageLock({
            poolId: verdict.poolId,
            laneIds: heldLanes,
            leaseId: openPageLeaseId,
          })
          .catch(() => {})
        heldExactOpenPageLanes = []
        heldProactiveOpenPageLanes = []
      }
    }

    // Phase 1: Run ALL veto-capable `onBeforeBroadcast` hooks (screening, KYC, PoI, risk, cost caps)
    // BEFORE any payment-settlement hook executes, so a later policy denial can never charge a payer.
    const beforeBroadcastRes = await runOnBeforeBroadcastHooks(hooks, reqCtx, txSummary)
    if (!beforeBroadcastRes.ok) {
      await cancelPreparedWalWithRetry(false)
      emitRejectedOutcome(beforeBroadcastRes.status, beforeBroadcastRes.code, feeMode)
      return errorResponse(
        request,
        cfg,
        beforeBroadcastRes.status,
        beforeBroadcastRes.code,
        beforeBroadcastRes.error,
        beforeBroadcastRes.headers ? { headers: beforeBroadcastRes.headers } : undefined,
      )
    }

    // Phase 2: All policy vetoes passed and durable WAL is prepared -> execute payment settlement hooks.
    const settleRes = await runOnSettleBeforeBroadcastHooks(hooks, reqCtx, txSummary)
    if (!settleRes.ok) {
      if (settleRes.settledHooks.length > 0) {
        await runOnBroadcastAbortedHooks(settleRes.settledHooks, reqCtx, txSummary)
      }
      await cancelPreparedWalWithRetry(false)
      emitRejectedOutcome(settleRes.status, settleRes.code, feeMode)
      return errorResponse(request, cfg, settleRes.status, settleRes.code, settleRes.error)
    }
    const settleHeaders =
      Object.keys(settleRes.headers).length > 0 ? settleRes.headers : undefined

    const signature = finalTx.signature
    // Phase 3: Promote WAL from `'prepared'` -> `'broadcast'` immediately before network dispatch.
    try {
      await guard.markPendingBroadcastSent({
        signature,
        nullifiers: verdict.nullifiers,
        lockOwner,
      })
    } catch (promoteErr) {
      await cancelPreparedWalWithRetry(false)
      await runOnBroadcastAbortedHooks(settleRes.settledHooks, reqCtx, txSummary)
      const isExpired =
        promoteErr instanceof Error && promoteErr.message.startsWith('RESERVATION_EXPIRED')
      const status = isExpired ? 409 : 503
      const code = isExpired ? 'NULLIFIER_IN_FLIGHT' : 'RPC_UNAVAILABLE'
      emitRejectedOutcome(status, code, feeMode)
      return errorResponse(
        request,
        cfg,
        status,
        code,
        isExpired
          ? 'Submission reservation or nullifier lock expired before broadcast; retry.'
          : 'Gateway guard state temporarily unavailable before broadcast; retry.',
        isExpired ? { retryAfterSec: 5 } : undefined,
      )
    }

    try {
      await sendSignedTransaction(
        cfg.sendRpcUrl,
        finalTx.wireBytes,
        cfg.sendRpcHeaders,
      )
    } catch (err) {
      // Codex R10 #10: Send-node preflight `-32002 BlockhashNotFound` on the Gateway-selected
      // recent blockhash is an upstream RPC skew infrastructure failure (tx was definitely NOT
      // broadcast) — cancel the WAL cleanly with NO caller strike and return 503.
      if (isSendBlockhashNotFoundError(err)) {
        await cancelPreparedWalWithRetry(false)
        await runOnBroadcastAbortedHooks(settleRes.settledHooks, reqCtx, txSummary)
        emitRejectedOutcome(503, 'RPC_UNAVAILABLE', feeMode)
        return errorResponse(
          request,
          cfg,
          503,
          'RPC_UNAVAILABLE',
          'Upstream send RPC node did not recognize the Gateway-selected blockhash; retry shortly.',
          { retryAfterSec: 2 },
        )
      }
      if (isDefiniteSendPreflightRejection(err)) {
        await cancelPreparedWalWithRetry(true)
        await runOnBroadcastAbortedHooks(settleRes.settledHooks, reqCtx, txSummary)
        emitRejectedOutcome(422, 'SIMULATION_FAILED', feeMode)
        return errorResponse(
          request,
          cfg,
          422,
          'SIMULATION_FAILED',
          'Solana RPC rejected transaction before broadcast.',
        )
      }
      // Ambiguous RPC/transport error after dispatch: pre-broadcast WAL is already durably
      // persisted so cron reconciles safely and client retries receive idempotent 202 replay.
      const heldForGrace = getAllHeldOpenPageLanes()
      if (heldForGrace.length > 0) {
        await guard
          .releaseOpenPageLock({
            poolId: verdict.poolId,
            laneIds: heldForGrace,
            leaseId: openPageLeaseId,
            graceTtlMs: OPEN_PAGE_GRACE_TTL_MS,
          })
          .catch(() => {})
        heldExactOpenPageLanes = []
        heldProactiveOpenPageLanes = []
      }
      emitSubmitOutcome({
        op: verdict.opKind,
        status: 'sent_unconfirmed',
        httpStatus: 202,
        signature,
        relayerPubkey: signer.pubkeyB58,
        feeMode,
        feeMint: verifiedFeeMint,
        feePaidUnits: null,
        simulatedCostLamports: grossCostLamports.toString(),
        openedPagesCount: 0,
        errorCode: null,
      })
      return jsonResponse(
        request,
        cfg,
        {
          ok: true,
          status: 'sent_unconfirmed',
          signature,
          cluster: cfg.cluster,
          relayerPubkey: signer.pubkeyB58,
          openedPagesCount: 0,
          feeMode,
          warning: 'Broadcast transport was ambiguous; transaction is being reconciled asynchronously.',
        },
        202,
        settleHeaders,
      )
    }

    // Confirm on-chain within CONFIRM_TIMEOUT_MS. Never let an unexpected RPC polling exception
    // abort after broadcast: treat it as ambiguous (`timeout` -> HTTP 202) while WAL reconciles.
    const confirm = await confirmSignature(cfg.rpcUrl, signature).catch(
      () => ({ status: 'timeout' }) as const,
    )
    if (confirm.status === 'confirmed') {
      guardSettled = true
      await guard
        .commit({
          reservationId,
          lockOwner,
          ipHash,
          opKind: verdict.opKind,
          nullifiers: verdict.nullifiers,
          signature: finalTx.signature,
          relayerPubkey: signer.pubkeyB58,
          lastValidBlockHeight: finalLastValidBlockHeight,
          sponsoredLamports,
          exemptLamports,
          selfPaying: isSelfPaying,
          feeExempt: feeMode === 'exempt',
        })
        .catch(() => {})
      const heldAfterConfirm = getAllHeldOpenPageLanes()
      if (heldAfterConfirm.length > 0) {
        await guard
          .releaseOpenPageLock({
            poolId: verdict.poolId,
            laneIds: heldAfterConfirm,
            leaseId: openPageLeaseId,
          })
          .catch(() => {})
        heldExactOpenPageLanes = []
        heldProactiveOpenPageLanes = []
      }
      emitSubmitOutcome({
        op: verdict.opKind,
        status: 'confirmed',
        httpStatus: 200,
        signature,
        relayerPubkey: signer.pubkeyB58,
        feeMode,
        feeMint: verifiedFeeMint,
        feePaidUnits: verifiedGrossFeeUnits.toString(),
        simulatedCostLamports: grossCostLamports.toString(),
        openedPagesCount: newlyCreatedPagesCount,
        errorCode: null,
      })
      return jsonResponse(
        request,
        cfg,
        {
          ok: true,
          status: 'confirmed',
          signature,
          cluster: cfg.cluster,
          relayerPubkey: signer.pubkeyB58,
          slot: confirm.slot,
          openedPagesCount: newlyCreatedPagesCount,
          feeMode,
        },
        200,
        settleHeaders,
      )
    }

    if (confirm.status === 'reverted') {
      guardSettled = true
      await guard
        .commit({
          reservationId,
          lockOwner,
          ipHash,
          opKind: verdict.opKind,
          nullifiers: verdict.nullifiers,
          signature: finalTx.signature,
          relayerPubkey: signer.pubkeyB58,
          lastValidBlockHeight: finalLastValidBlockHeight,
          sponsoredLamports: maxRevertBurnLamports,
          selfPaying: false,
          recordFailure: true,
        })
        .catch(() => {})
      const heldAfterConfirm = getAllHeldOpenPageLanes()
      if (heldAfterConfirm.length > 0) {
        await guard
          .releaseOpenPageLock({
            poolId: verdict.poolId,
            laneIds: heldAfterConfirm,
            leaseId: openPageLeaseId,
          })
          .catch(() => {})
        heldExactOpenPageLanes = []
        heldProactiveOpenPageLanes = []
      }
      emitSubmitOutcome({
        op: verdict.opKind,
        status: 'reverted',
        httpStatus: 422,
        signature,
        relayerPubkey: signer.pubkeyB58,
        feeMode,
        feeMint: verifiedFeeMint,
        feePaidUnits: '0',
        simulatedCostLamports: grossCostLamports.toString(),
        openedPagesCount: 0,
        errorCode: 'TRANSACTION_REVERTED',
      })
      const decodedRevert =
        verdict.opKind === 'exec_escrow' || verdict.transactMeta?.hasTrailingHookAccounts === true
          ? null
          : decodeAudrenProgramError(confirm.err, {
              programId: cfg.programId,
              includeGenericSolanaErrors: false,
            })
      const revertMsg = decodedRevert
        ? `Transaction landed on Solana but reverted: ${decodedRevert.message} ${decodedRevert.hint}`
        : 'Transaction landed on Solana but reverted during execution.'
      return errorResponse(
        request,
        cfg,
        422,
        'TRANSACTION_REVERTED',
        revertMsg,
        { signature, headers: settleHeaders },
      )
    }

    // Timeout (ambiguous confirmation): pre-broadcast WAL is already durably persisted;
    // release open_page_locks with 12s grace -> HTTP 202
    guardSettled = true
    const heldAfterTimeout = getAllHeldOpenPageLanes()
    if (heldAfterTimeout.length > 0) {
      await guard
        .releaseOpenPageLock({
          poolId: verdict.poolId,
          laneIds: heldAfterTimeout,
          leaseId: openPageLeaseId,
          graceTtlMs: OPEN_PAGE_GRACE_TTL_MS,
        })
        .catch(() => {})
      heldExactOpenPageLanes = []
      heldProactiveOpenPageLanes = []
    }
    emitSubmitOutcome({
      op: verdict.opKind,
      status: 'sent_unconfirmed',
      httpStatus: 202,
      signature,
      relayerPubkey: signer.pubkeyB58,
      feeMode,
      feeMint: verifiedFeeMint,
      feePaidUnits: null,
      simulatedCostLamports: grossCostLamports.toString(),
      openedPagesCount: 0,
      errorCode: null,
    })
    return jsonResponse(
      request,
      cfg,
      {
        ok: true,
        status: 'sent_unconfirmed',
        signature,
        cluster: cfg.cluster,
        relayerPubkey: signer.pubkeyB58,
        openedPagesCount: 0,
        feeMode,
        warning: 'Transaction was broadcast to Solana; confirmation is still pending.',
      },
      202,
      settleHeaders,
    )
    } finally {
      await releaseAll(false)
    }
  } finally {
    if (!outcomeEmitted) {
      emitRejectedOutcome(500, 'INTERNAL_ERROR')
    }
  }
}

export async function handleGatewayRequest(
  request: Request,
  env: GatewayEnv,
  execCtx: ExecutionCtxLike,
  opts?: HandleGatewayOptions,
): Promise<Response> {
  const baseCfg = loadGatewayConfig(env)
  const hooks = resolveGatewayHooks(baseCfg, opts?.extraHooks)
  const hookCorsAllowHeaders: string[] = []
  for (const h of hooks) {
    if (Array.isArray(h.corsAllowHeaders)) {
      for (const rawHeader of h.corsAllowHeaders) {
        const normalized = typeof rawHeader === 'string' ? rawHeader.trim().toLowerCase() : ''
        if (normalized && RFC7230_TOKEN_RE.test(normalized)) {
          hookCorsAllowHeaders.push(normalized)
        }
      }
    }
    if (h.holdingsGateInfo !== undefined) {
      hookCorsAllowHeaders.push('x-audren-holdings-proof')
    }
  }
  const mergedCorsAllowHeaders = Array.from(
    new Set([...baseCfg.corsExtraAllowHeaders, ...hookCorsAllowHeaders]),
  )
  const cfg: GatewayConfig =
    hookCorsAllowHeaders.length > 0 ||
    mergedCorsAllowHeaders.length !== baseCfg.corsExtraAllowHeaders.length
      ? {
          ...baseCfg,
          corsExtraAllowHeaders: mergedCorsAllowHeaders,
        }
      : baseCfg
  try {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: getCorsHeaders(request, cfg) })
    }

    const url = new URL(request.url)
    const pathname = url.pathname.replace(/\/+$/, '') || '/'

    if (request.method === 'GET' && pathname === '/') {
      const rootsPda = base58Encode(deriveRootsPda(cfg.allowedPoolIdList[0] ?? 0, cfg.programId).address)
      const rootSigners = loadRelayerSigners(env)
      const rootQuotableSigners = rootSigners.filter(
        (s) => !cfg.drainingRelayerPubkeys.has(s.pubkeyB58),
      )
      const configured = Boolean(
        cfg.rpcUrl && rootQuotableSigners.length > 0 && cfg.configErrors.length === 0,
      )
      return jsonResponse(request, cfg, {
        ok: cfg.configErrors.length === 0,
        spec: GATEWAY_SPEC_VERSION,
        cluster: cfg.cluster,
        configured,
        programId: cfg.programId,
        rootsPda,
        ...(configured && !cfg.requireAuthOnInfo && !cfg.geoBlockInfo && rootQuotableSigners[0]
          ? { relayerPubkey: rootQuotableSigners[0].pubkeyB58 }
          : {}),
        endpoints: {
          health: '/health',
          info: '/v1/info',
          feeQuote: '/v1/fee-quote',
          submit: 'POST /v1/relay/submit',
        },
        docs: 'https://audren.xyz/gateways/',
      })
    }

    if (request.method === 'GET' && pathname === '/health') {
      return handleHealth(request, env, cfg)
    }

    // Fail closed if any security-critical operator config failed validation
    if (
      cfg.configErrors.length > 0 &&
      (pathname === '/v1/info' || pathname === '/v1/fee-quote' || pathname === '/v1/relay/submit')
    ) {
      console.error('[gateway] fail-closed configErrors:', cfg.configErrors.join('; '))
      return errorResponse(
        request,
        cfg,
        503,
        'POLICY_ERROR',
        'Gateway configuration is invalid; refusing to serve requests fail-closed.',
      )
    }

    const signers = loadRelayerSigners(env)
    const fvkBundle = loadRelayerFvk(env)

    if (request.method === 'GET' && pathname === '/v1/info') {
      return await handleInfo(request, env, cfg, signers, fvkBundle, hooks, opts)
    }

    if (request.method === 'GET' && pathname === '/v1/fee-quote') {
      return await handleFeeQuote(request, env, cfg, signers, fvkBundle, hooks, opts)
    }

    if (request.method === 'POST' && pathname === '/v1/relay/submit') {
      const guard = getGuardStub(env, opts)
      return await handleSubmit(request, env, cfg, signers, fvkBundle, hooks, guard, execCtx, opts)
    }

    // Operator-private endpoints (404 by default unless STATS_TOKEN / ADMIN_TOKEN is configured)
    if (request.method === 'GET' && pathname === '/v1/stats') {
      if (!cfg.statsToken && !cfg.adminToken) {
        return errorResponse(request, cfg, 404, 'NOT_FOUND', 'Not found.')
      }
      if (!verifyStatsBearer(request, cfg)) {
        return errorResponse(request, cfg, 401, 'AUTH_REQUIRED', 'Valid stats or admin Bearer token required.', {
          headers: { 'www-authenticate': 'Bearer realm="audren-gateway-stats"' },
        })
      }
      const guard = getGuardStub(env, opts)
      const stats = await guard.stats(cfg.maxDailySponsoredLamports.toString())
      return jsonResponse(request, cfg, { ok: true, cluster: cfg.cluster, stats })
    }

    // Privileged operational action: strictly requires ADMIN_TOKEN (STATS_TOKEN is NEVER accepted)
    if (request.method === 'POST' && pathname === '/v1/admin/refill') {
      if (!cfg.adminToken) {
        return errorResponse(request, cfg, 404, 'NOT_FOUND', 'Not found.')
      }
      if (!verifyAdminBearer(request, cfg)) {
        return errorResponse(request, cfg, 401, 'AUTH_REQUIRED', 'Valid admin Bearer token required.', {
          headers: { 'www-authenticate': 'Bearer realm="audren-gateway-admin"' },
        })
      }
      const guard = getGuardStub(env, opts)
      const results = await runWsolRefill({ cfg, signers, guard, force: true })
      return jsonResponse(request, cfg, { ok: true, cluster: cfg.cluster, results })
    }

    return errorResponse(request, cfg, 404, 'NOT_FOUND', 'Not found.')
  } catch {
    return errorResponse(request, cfg, 500, 'INTERNAL_ERROR', 'Unexpected gateway error.')
  }
}

export async function handleGatewayScheduled(
  env: GatewayEnv,
  opts?: HandleGatewayOptions,
): Promise<void> {
  const cfg = loadGatewayConfig(env)
  if (cfg.configErrors.length > 0) return
  const guard = getGuardStub(env, opts)
  const signers = loadRelayerSigners(env)

  // Always reconcile pending broadcasts first (0 RPC calls if empty)
  await reconcilePendingBroadcasts(cfg, guard).catch(() => {})

  if (cfg.enableRefillCron && signers.length > 0) {
    try {
      const refillResults = await runWsolRefill({ cfg, signers, guard, force: false })
      const notable = refillResults.filter(
        (r) => r.action === 'failed' || r.action === 'sent_unconfirmed',
      )
      if (notable.length > 0) {
        console.warn(
          JSON.stringify({
            event: 'gateway_refill_cron_notice',
            cluster: cfg.cluster,
            results: notable.map((r) => ({
              payerPubkey: r.payerPubkey,
              action: r.action,
              signature: r.signature ?? null,
              reason: (r.reason ?? '').replace(/https?:\/\/\S+/gi, '[redacted-url]').slice(0, 160),
            })),
          }),
        )
      }
    } catch {
      // Never abort subsequent scheduled tasks if refill cron encounters a transient error.
    }
  }

  if (cfg.enableOpenPageLookaheadCron && signers.length > 0) {
    try {
      const lookahead = await runOpenPageLookahead({ cfg, signers, guard })
      if (lookahead.signatures.length > 0 || lookahead.pagesSubmitted > 0) {
        console.warn(
          JSON.stringify({
            event: 'gateway_open_page_lookahead_cron',
            cluster: cfg.cluster,
            poolsChecked: lookahead.poolsChecked,
            lanesChecked: lookahead.lanesChecked,
            pagesSubmitted: lookahead.pagesSubmitted,
            signatures: lookahead.signatures,
          }),
        )
      }
    } catch {
      // Never abort scheduled handler if OpenPage lookahead encounters a transient error.
    }
  }
}

