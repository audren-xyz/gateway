export type Cluster = 'mainnet' | 'devnet'
export type AudrenOpKind = 'transfer' | 'withdraw' | 'exec_escrow'
export type FeeModel = 'free' | 'offchain' | 'onchain' | 'hybrid'
export type AuthMode = 'none' | 'apikey' | 'jwt' | 'either'
export type GatewayRoute = 'info' | 'fee-quote' | 'submit'

export interface SolanaAccountMeta {
  pubkey: Uint8Array
  isSigner: boolean
  isWritable: boolean
}

export interface SolanaInstruction {
  programId: Uint8Array
  accounts: SolanaAccountMeta[]
  data: Uint8Array
}

export interface WireAccountMeta {
  pubkey: string
  isSigner: boolean
  isWritable: boolean
}

export interface RelayInstructionPayload {
  instructionDataB64: string
  accounts: WireAccountMeta[]
}

export interface RelaySetupAta {
  owner: string
  mint: string
  tokenProgram: string
}

export interface RelayPreInstruction {
  programId: string
  accounts: WireAccountMeta[]
  data: string
}

export interface InnocenceProofPayload {
  aspId: string
  aspRootHex: string
  proofB64: string
}

export interface RelaySubmitRequest {
  cluster?: Cluster
  instructionDataB64?: string
  accounts?: WireAccountMeta[]
  instructions?: RelayInstructionPayload[]
  setupAtas?: RelaySetupAta[]
  preInstructions?: RelayPreInstruction[]
  computeUnitLimit?: number
  heapSize?: number
  priorityFeeLamports?: string | number
  maxValidBlockHeight?: number
  innocenceProof?: InnocenceProofPayload
}

export interface CallerFeeOverride {
  readonly minFeeBaseUnits?: string
  readonly flatTollBaseUnits?: string
  readonly bps?: number
  readonly maxFeeBps?: number | null
  readonly costMultiplierBps?: number
}

export type HookDecision =
  | {
      allow: true
      callerId?: string
      /**
       * Optional per-caller rate-limiting key isolated from authenticated `callerId` (never written
       * to zero-PII audit logs — used by anonymous ZK gates such as `createHoldingsThresholdGateHook`).
       */
      rateLimitKey?: string
      /**
       * Marks this caller identity as an anonymous zero-knowledge credential so zero-PII audit logs
       * always redact `callerId` and `country` without relying on fragile string-prefix checks.
       */
      anonymousIdentity?: boolean
      feeExempt?: boolean
      rateLimitPerMin?: number
      feeOverride?: CallerFeeOverride
      metadata?: Readonly<Record<string, string>>
      headers?: Readonly<Record<string, string>>
    }
  | {
      allow: false
      status: 401 | 402 | 403 | 429 | 503
      code: string
      error?: string
      retryAfterSec?: number
      headers?: Readonly<Record<string, string>>
    }

export interface GatewayRequestContext {
  readonly requestId: string
  readonly route: GatewayRoute
  readonly cluster: Cluster
  readonly request: Request
  readonly env: GatewayEnv
  readonly country: string | null
  readonly regionCode: string | null
  readonly clientIp: string
  readonly callerId: string | null
  readonly rateLimitKey: string | null
  readonly anonymousIdentity: boolean
  readonly feeExempt: boolean
  readonly rateLimitPerMin: number | null
  readonly feeOverride: CallerFeeOverride | null
  readonly metadata: Readonly<Record<string, string>>
}

export interface GatewayFeeQuoteContext extends GatewayRequestContext {
  readonly op: AudrenOpKind
  readonly feeMint: string
  readonly amount: bigint | null
  readonly feeOnOutput: boolean
  readonly unwrapWsol: boolean
  readonly targetProgramId: string | null
  readonly outputCount: number
  readonly instructionCount: number
  readonly missingAtaCount: number
}

export interface FeeQuoteDraft {
  readonly billingMode: 'self_paying' | 'sponsored'
  readonly requiredNetUnits: bigint
  readonly minFlatFeeUnits: bigint
  readonly feeBps: number
  readonly flatTollUnits: bigint
  readonly maxFeeBps: number | null
  readonly subsidyKind?: 'none' | 'onboarding' | 'micro'
  readonly reason: string
}

export interface PreBroadcastTxSummary {
  readonly op: AudrenOpKind
  readonly tag: 'transact_private' | 'transact_public' | 'exec_via_escrow'
  readonly poolId: number
  readonly instructionCount: number
  readonly isSelfPaying: boolean
  readonly simulatedCostLamports: bigint
  readonly feeMint: string | null
  readonly feePaidUnits: bigint
  readonly recipientAccount: string | null
  readonly targetProgramId: string | null
  readonly mintIn: string | null
  readonly mintOut: string | null
  readonly publicAmountOut: bigint | null
  readonly involvedAddresses: readonly string[]
  readonly innocenceProof: InnocenceProofPayload | null
}

export interface SubmitOutcome {
  readonly op: AudrenOpKind
  readonly status: 'confirmed' | 'sent_unconfirmed' | 'rejected' | 'reverted'
  readonly httpStatus: number
  readonly signature: string | null
  readonly relayerPubkey: string | null
  readonly feeMode: 'self_paying' | 'sponsored' | 'exempt'
  readonly feeMint: string | null
  readonly feePaidUnits: string | null
  readonly simulatedCostLamports: string | null
  readonly openedPagesCount: number
  readonly errorCode: string | null
}

export interface HoldingsGateDiscoveryInfo {
  readonly mode: 'sponsor_if_proven' | 'require_proof'
  readonly mint: string
  readonly minThreshold: string
  readonly verifierDomain: string
  readonly poolId: number
  readonly requireExpiry: boolean
  readonly challengeBucketSec: number | null
  readonly grantFeeExempt: boolean
  readonly tierLabel: string
  readonly maxSubProofs: number
  readonly maxProofAgeSec: number | null
  readonly maxRootAgeSlots: string | null
  readonly commitment: 'confirmed' | 'finalized'
}

export interface GatewayHooks {
  /** Optional public non-sensitive Mode 3 holdings-gate discovery metadata exposed on `/v1/info`. */
  readonly holdingsGateInfo?: HoldingsGateDiscoveryInfo
  /**
   * Optional extra HTTP request headers consumed by this hook (e.g. `['payment-signature']`
   * or `['x-audren-holdings-proof']`), automatically validated against RFC 7230 token syntax
   * and merged into CORS `Access-Control-Allow-Headers`.
   */
  readonly corsAllowHeaders?: readonly string[]
  onRequest?(ctx: GatewayRequestContext): Promise<HookDecision> | HookDecision
  onQuoteFee?(
    ctx: GatewayFeeQuoteContext,
    draft: FeeQuoteDraft,
  ): Promise<FeeQuoteDraft | HookDecision> | FeeQuoteDraft | HookDecision
  onBeforeBroadcast?(
    ctx: GatewayRequestContext,
    tx: PreBroadcastTxSummary,
  ): Promise<HookDecision> | HookDecision
  /**
   * Optional payment-settlement hook executed strictly AFTER every veto-capable `onBeforeBroadcast`
   * policy hook (screening, KYC, PoI, risk) has allowed the transaction and the durable WAL entry
   * has been prepared, immediately before `sendTransaction`. Prevents charging a payer when a later
   * policy hook denies submission.
   */
  onSettleBeforeBroadcast?(
    ctx: GatewayRequestContext,
    tx: PreBroadcastTxSummary,
  ): Promise<HookDecision> | HookDecision
  /**
   * Optional compensation hook invoked for already-settled hooks when a later `onSettleBeforeBroadcast`
   * hook denies/throws, WAL promotion fails before broadcast, or `sendTransaction` fails with a
   * definite preflight rejection (422) after `onSettleBeforeBroadcast` settled payment (e.g.,
   * blockhash expired during facilitator settlement). Allows payment rails such as x402 to grant a
   * one-shot retry credit bound to `(paymentSig, submitPayloadSha256)` or initiate a facilitator refund.
   */
  onBroadcastAborted?(
    ctx: GatewayRequestContext,
    tx: PreBroadcastTxSummary,
  ): Promise<void> | void
  onAfterSubmit?(ctx: GatewayRequestContext, outcome: SubmitOutcome): Promise<void> | void
  /**
   * Optional synchronous cleanup callback invoked when `/v1/relay/submit` short-circuits on a
   * cached idempotent replay (where `onAfterSubmit` is intentionally suppressed to prevent
   * duplicate audit/billing emissions). Useful for hooks such as `x402-micropayment` that reserve
   * per-request state in `onRequest`.
   */
  onIdempotentReplay?(ctx: GatewayRequestContext): void
  /**
   * Optional route allowlist for `onSettleBeforeResponse` (e.g. `['fee-quote']`). When set, the
   * router counts and invokes `onSettleBeforeResponse` strictly on those routes so disjoint hooks
   * (such as one x402 hook on `submit` and another on `fee-quote`) never disable unrelated GETs.
   */
  readonly settleRoutes?: readonly GatewayRoute[]
  /**
   * Optional settlement hook for non-submit protected routes (such as `info` and `fee-quote`).
   * Runs strictly AFTER the route validated preconditions and constructed a `2xx` response,
   * preventing payment rails such as x402 from settling on `503 LOW_BALANCE` or `400` errors.
   */
  onSettleBeforeResponse?(
    ctx: GatewayRequestContext,
    response: Response,
  ): Promise<HookDecision> | HookDecision
  /**
   * Optional synchronous cleanup hook invoked in `finally` on non-submit routes (`info`,
   * `fee-quote`) after `onRequest` succeeded, releasing any per-request reservations on error.
   */
  onAfterResponse?(ctx: GatewayRequestContext, status: number): void
}

export interface R2ObjectLike {
  text(): Promise<string>
}

export interface R2BucketLike {
  get(key: string): Promise<R2ObjectLike | null>
  put(key: string, value: string | ArrayBuffer | Uint8Array): Promise<unknown>
}

export interface DurableObjectNamespaceLike {
  idFromName(name: string): unknown
  get(id: unknown): unknown
}

export interface GatewayEnv {
  // Bindings (RELAY_GUARD is required on Cloudflare Workers unless opts.guard is injected)
  RELAY_GUARD?: DurableObjectNamespaceLike
  SCREENING_BUCKET?: R2BucketLike
  AUDIT_BUCKET?: R2BucketLike

  // Secrets
  RPC_URL?: string
  SEND_RPC_URL?: string
  SEND_RPC_HEADERS_JSON?: string
  RELAYER_SECRETS_JSON?: string
  RELAYER_FVK_JSON?: string
  API_KEYS_JSON?: string
  PRICE_FEED_API_KEY?: string
  AUDIT_WEBHOOK_URL?: string
  AUDIT_WEBHOOK_AUTH?: string
  ADMIN_TOKEN?: string
  STATS_TOKEN?: string

  // Non-secret config vars
  CLUSTER?: string
  ENVIRONMENT?: string
  PROGRAM_ID?: string
  ALLOWED_POOL_IDS?: string
  ALLOWED_ESCROW_SHARDS?: string
  FEE_MODEL?: string
  FEE_OWNER_PUBKEY?: string
  /** Optional comma-separated list of signer pubkeys in `RELAYER_SECRETS_JSON` that are draining (excluded from `/v1/info` and new `/v1/fee-quote` while still accepted by `/v1/relay/submit`). */
  DRAINING_RELAYER_PUBKEYS?: string
  FEE_SCHEDULE_JSON?: string
  PRICE_FEED_URL?: string
  SELF_PAY_FEE_MINTS?: string
  SELF_PAY_MARGIN_BPS?: string
  ALLOW_PUBLIC_ONBOARDING_SUBSIDY?: string
  ALLOW_MICRO_SUBSIDY?: string
  MAX_DAILY_SPONSORED_SOL?: string
  MAX_DAILY_EXEMPT_SOL?: string
  MAX_DAILY_REVERT_BURN_SOL?: string
  SPONSORED_PER_IP_PER_HOUR?: string
  SPONSORED_PER_IP_PER_DAY?: string
  SPONSORED_COOLDOWN_SEC?: string
  SELF_PAY_PER_IP_PER_10M?: string
  /** Preferred protocol-neutral alias for `AUDITED_SWAP_ROUTER_PROGRAMS` (exempts allowlisted custom programs from untrusted-CPI fee clamping & sponsored-tier IP throttling). */
  TRUSTED_TARGET_PROGRAMS?: string
  AUDITED_SWAP_ROUTER_PROGRAMS?: string
  ALLOWED_PRE_IX_RULES_JSON?: string
  ALLOWED_TARGET_PROGRAMS?: string
  CORS_ORIGINS?: string
  CORS_EXTRA_ALLOW_HEADERS?: string
  BLOCKED_COUNTRIES?: string
  BLOCKED_US_STATES?: string
  GEO_FAIL_CLOSED?: string
  GEO_BLOCK_INFO?: string
  BLOCK_TOR_EXIT?: string
  AUTH_MODE?: string
  AUTH_REQUIRED?: string
  REQUIRE_AUTH_ON_INFO?: string
  JWT_JWKS_URL?: string
  JWT_ISSUER?: string
  JWT_AUDIENCE?: string
  JWT_REQUIRED_CLAIMS_JSON?: string
  JWT_ALLOWED_ALGS?: string
  JWT_RATE_LIMIT_PER_MIN?: string
  SCREENING_ENABLED?: string
  SCREENING_LIST_URL?: string
  SCREENING_SIGNING_PUBKEY_HEX?: string
  SCREENING_MAX_AGE_SEC?: string
  ENABLE_OPEN_PAGE_LOOKAHEAD_CRON?: string
  ENABLE_REFILL_CRON?: string
  REFILL_MIN_SOL?: string
  TERMS_URL?: string
  POLICY_URL?: string
}
