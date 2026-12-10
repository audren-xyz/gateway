/**
 * Runtime-agnostic core entrypoint for Audren Gateway v1 (`audren-gateway/v1`).
 *
 * Exports the complete 15-invariant Core Firewall, SQLite-backed `RelayGuardCore`, HTTP router
 * (`handleGatewayRequest`, which serves fee pricing via `GET /v1/fee-quote`), cron reconciler,
 * and hook interfaces with ZERO `cloudflare:workers` dependencies so Node.js, Bun, Deno, Fastify,
 * Hono, Express, and custom Cloudflare Workers can embed Audren Gateway directly.
 */

export {
  GATEWAY_SPEC_VERSION,
  MAX_POST_BODY_BYTES,
  MAX_TX_OUTFLOW_LAMPORTS,
  MAX_SELF_PAY_OPEN_PAGE_OUTFLOW_LAMPORTS,
  LOW_BALANCE_LAMPORTS,
  MAX_PRIORITY_FEE_LAMPORTS,
  MAX_UNTRUSTED_CPI_PRIORITY_FEE_LAMPORTS,
  CONFIRM_TIMEOUT_MS,
  CONFIRM_POLL_INTERVAL_MS,
  INFO_BALANCE_CACHE_TTL_MS,
  RENT_CACHE_TTL_MS,
  OPEN_PAGE_GRACE_TTL_MS,
  TRUSTED_FREEZE_AUTHORITY_MINTS,
  DEVNET_TRUSTED_FREEZE_AUTHORITY_MINTS,
  ELGAMAL_REGISTRY_PROGRAM_ID,
  DEFAULT_JWT_ALLOWED_ALGS,
  RFC7230_TOKEN_RE,
  isSafePublicHttpsUrl,
  isAllowedRpcUrl,
  getTrustedFreezeAuthorityMints,
  loadGatewayConfig,
  loadRelayerSigners,
  loadRelayerFvk,
  type PreIxRule,
  type OpFeeScheduleOverride,
  type MintFeeScheduleEntry,
  type ApiKeyEntry,
  type RelayerSigner,
  type RelayerFvkBundle,
  type SupportedJwtAlg,
  type GatewayConfig,
} from './config'

export {
  CU_LIMIT_SETUP_ATA_CLASSIC,
  CU_LIMIT_SETUP_ATA_TOKEN_2022,
  MAX_CU_TX_CEILING,
  FirewallError,
  computeCalibratedAudrenCu,
  resolveShieldedCm2Fees,
  validateGatewaySubmission,
  type FirewallVerdict,
  type ValidatedSetupAta,
} from './firewall'

export {
  INFLIGHT_NULLIFIER_TTL_MS,
  AUTHORIZED_RESERVATION_TTL_MS,
  PENDING_BROADCAST_NULLIFIER_TTL_MS,
  CONFIRMED_IDEMPOTENCY_GRACE_MS,
  BLOCK_HEIGHT_EXPIRY_GRACE,
  OPEN_PAGE_LOCK_TTL_MS,
  FAILED_SIM_PER_IP_PER_HOUR,
  POLICY_THROTTLE_PER_IP_PER_MIN,
  REPLAY_PER_IP_PER_MIN,
  MAX_CONCURRENT_SELF_PAY_PER_IP,
  RelayGuardCore,
  nextUtcMidnightMs,
  normalizeClientIpForRateLimit,
  type SqlCursorLike,
  type SqlStorageLike,
  type GuardBeginRequest,
  type GuardAuthorizeRequest,
  type GuardIdempotentReplay,
  type GuardDecision,
  type GuardCommitRequest,
  type GuardReleaseRequest,
  type PendingBroadcastRecord,
  type RecordPendingBroadcastRequest,
  type CancelPendingBroadcastRequest,
  type OpenPageLockAcquireRequest,
  type OpenPageLockAcquireResult,
  type OpenPageLockReleaseRequest,
  type GuardStatsResponse,
  type RelayGuardRpc,
} from './guard-core'

export {
  clearGatewayRuntimeCaches,
  computeSubmitPayloadHash,
  handleGatewayRequest,
  handleGatewayScheduled,
  type ExecutionCtxLike,
  type GatewayGeoInfo,
  type HandleGatewayOptions,
} from './router'

export { CUSTOM_HOOKS, resolveGatewayHooks } from './hooks'
export {
  BALANCE_PROOF_CHALLENGE_HTTP_HEADER,
  deriveGatewayHoldingsChallenge,
  createHoldingsThresholdGateHook,
  type OwnedRpcAccountEntry,
  type HoldingsThresholdGateOptions,
} from './hooks/examples/holdings-threshold-gate'
export {
  createX402MicropaymentHook,
  type X402MicropaymentOptions,
} from './hooks/examples/x402-micropayment'
export {
  createKycAttestationHook,
  type KycAttestationOptions,
} from './hooks/examples/kyc-attestation'
export {
  createPoiVerifierHook,
  type PoiVerifierOptions,
} from './hooks/examples/poi-verifier'
export {
  createRealtimeRiskApiHook,
  type RealtimeRiskApiOptions,
} from './hooks/examples/realtime-risk-api'
export {
  createTieredTollHook,
  type TieredTollOptions,
} from './hooks/examples/tiered-toll'
export {
  RECONCILE_MIN_AGE_MS,
  reconcilePendingBroadcasts,
  type ReconcileSummary,
} from './cron/reconcile'
export { runWsolRefill } from './cron/refill'
export { runOpenPageLookahead } from './cron/open-page-lookahead'

export type {
  Cluster,
  AudrenOpKind,
  FeeModel,
  AuthMode,
  GatewayRoute,
  SolanaAccountMeta,
  SolanaInstruction,
  WireAccountMeta,
  RelayInstructionPayload,
  RelaySetupAta,
  RelayPreInstruction,
  InnocenceProofPayload,
  RelaySubmitRequest,
  CallerFeeOverride,
  HookDecision,
  GatewayRequestContext,
  GatewayFeeQuoteContext,
  FeeQuoteDraft,
  PreBroadcastTxSummary,
  SubmitOutcome,
  HoldingsGateDiscoveryInfo,
  GatewayHooks,
  R2ObjectLike,
  R2BucketLike,
  DurableObjectNamespaceLike,
  GatewayEnv,
} from './types'
