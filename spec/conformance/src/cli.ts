#!/usr/bin/env node
import { readFileSync, realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_PROGRAM_ID,
  BALANCE_PROOF_HTTP_HEADER,
  CLASSIC_TOKEN_PROGRAM_ID,
  ELGAMAL_REGISTRY_PROGRAM_ID,
  EXEC_FLAG_FEE_ON_OUTPUT,
  EXEC_FLAG_ZERO_OUTPUT,
  MEMO_ENTRY_WIRE_LEN,
  PROTOCOL_VERSION,
  SYSTEM_PROGRAM_ID,
  TAG_ARCHIVE_ROOT,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  TAG_INIT_POOL,
  TAG_OPEN_PAGE,
  TAG_REGISTER_KEM_KEY,
  TAG_SET_PAUSED,
  TAG_TRANSACT,
  TAG_TRIP_SOUNDNESS_CANARY,
  TAG_UPDATE_POOL,
  TRANSACT_FLAG_NEXT_BUNDLE,
  WITHDRAW_FLAG_UNWRAP_WSOL,
  WSOL_MINT,
  base58Decode,
  base58Encode,
  computeTransactBundle,
  deriveAssociatedTokenAddressSync,
  deriveBundlePdaSync,
  deriveEscrowPdaSync,
  deriveGuardianPdaSync,
  deriveMemoPdaSync,
  deriveNfPagePdaSync,
  deriveNullifierPdaSync,
  derivePoolPdaSync,
  deriveRentVaultPdaSync,
  isValidAudrenAddress,
  deriveRootsPdaSync,
  deriveSiblingPdaSync,
  deriveSubrootPdaSync,
  deriveTreePdaSync,
  deriveUnwrapPdaSync,
  deriveVaultAuthPdaSync,
  deriveVaultGuardPdaSync,
  frFromBeBytesStrict,
  frToBeBytes,
  isGatewayVerifierDomainAllowed,
} from '@audren-xyz/sdk'

const BALANCE_PROOF_CHALLENGE_HTTP_HEADER = 'X-Audren-Holdings-Challenge'

const JUPITER_V6_PROGRAM_ID = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4'
const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'

export interface ConformanceOptions {
  url: string
  cluster: 'mainnet' | 'devnet'
  apiKey?: string
  bearerToken?: string
  /** Optional Mode 3 `X-Audren-Holdings-Proof` compact header for `mode: "require_proof"` gateways. */
  holdingsProof?: string
  testBlockedAddress?: string
  /** Optional pre-built valid blocked withdraw payload (for proving post-sim screening on live RPC). */
  testBlockedPayload?: Record<string, unknown>
  /** Optional pre-built valid unblocked control payload paired with `testBlockedPayload`. */
  testControlPayload?: Record<string, unknown>
  /** Expect live/mock confirmation (`200`/`202`) for valid synthetic submissions (e.g. mock RPC suite). */
  expectSyntheticConfirm?: boolean
  /** Optional hook called by test suites to inspect last observed RPC simulation metadata. */
  inspectLastObservedTx?: () => { computeUnitLimit?: number; priorityFeeLamports?: bigint } | null
}

export interface CheckResult {
  id: number
  name: string
  passed: boolean
  detail: string
}

export interface ConformanceReport {
  url: string
  cluster: 'mainnet' | 'devnet'
  passed: number
  total: number
  screeningStatus: 'verified' | 'disabled' | 'unverified'
  results: CheckResult[]
}

function assertSafeConformanceUrl(rawUrl: string, hasCredentials: boolean): void {
  let parsed: URL
  try {
    parsed = new URL(rawUrl)
  } catch {
    throw new Error(`Invalid gateway URL "${rawUrl}"`)
  }
  const proto = parsed.protocol.toLowerCase()
  const host = parsed.hostname.toLowerCase()
  const isLoopback = host === 'localhost' || host === '127.0.0.1' || host === '::1' || host === '[::1]'
  if (proto !== 'https:' && !(proto === 'http:' && isLoopback)) {
    if (hasCredentials) {
      throw new Error(
        `Refusing to send credentials (--api-key / --bearer / --holdings-proof) over plaintext "${parsed.protocol}" to remote host "${parsed.hostname}"; use https:// (http:// is allowed for loopback only).`,
      )
    }
    if (proto !== 'http:') {
      throw new Error(`Unsupported gateway URL protocol "${parsed.protocol}" (expected https://)`)
    }
  }
}

function toBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64')
}

function makeDummyPubkey(fill: number): string {
  return base58Encode(new Uint8Array(32).fill(fill))
}

function deriveAtaB58(ownerB58: string, mintB58: string, tpB58 = CLASSIC_TOKEN_PROGRAM_ID): string {
  return deriveAssociatedTokenAddressSync(
    base58Decode(ownerB58),
    base58Decode(mintB58),
    base58Decode(tpB58),
  ).address
}

function buildTransactPayload(params: {
  payerB58: string
  programId: string
  poolId: number
  outputMask?: number
  assetMode?: number
  flags?: number
  vkId?: number
  rootRingKind?: number
  rootRingIdx?: number
  nf0Fill?: number
  nf1Fill?: number
  publicAmountOut?: bigint
  relayerFee?: bigint
  feeRecipientB58?: string
  recipientAccountB58?: string
  corruptProof?: boolean
  nextBundleSeq?: bigint
}) {
  const outputMask = params.outputMask ?? 0x03
  const assetMode = params.assetMode ?? ASSET_MODE_PRIVATE
  const flags = params.flags ?? 0
  const outputCount = (outputMask & 1) + ((outputMask >> 1) & 1) + ((outputMask >> 2) & 1)
  const ixData = new Uint8Array(412 + outputCount * MEMO_ENTRY_WIRE_LEN)
  const dv = new DataView(ixData.buffer)
  ixData[0] = TAG_TRANSACT
  dv.setUint32(1, params.poolId, true)
  ixData[5] = params.vkId ?? 0
  ixData[6] = outputMask
  ixData[7] = assetMode
  ixData[8] = flags
  ixData[9] = 0 // kemMask
  ixData[10] = params.rootRingKind ?? 0
  ixData[11] = params.rootRingIdx ?? 0
  if (params.corruptProof) {
    // Magic sentinel in Groth16 proof bytes [12..204]
    ixData.set(new TextEncoder().encode('CORRUPT_PROOF'), 12)
  }
  const nf0 = new Uint8Array(32).fill(params.nf0Fill ?? 11)
  nf0[0] &= 0x3f // guarantee canonical BLS12-381 Fr scalar (< r)
  const nf1 = params.nf1Fill ? new Uint8Array(32).fill(params.nf1Fill) : new Uint8Array(32)
  if (params.nf1Fill) nf1[0] &= 0x3f
  ixData.set(nf0, 204)
  ixData.set(nf1, 236)
  // Populate canonical non-zero commitments & matching bInner whenever outputMask != 0 so
  // synthetic fixtures satisfy every on-chain pre-pairing invariant (program/src/lib.rs:1274-1286).
  const cm0 = (outputMask & 1) !== 0 ? frToBeBytes(0x101n + BigInt(params.nf0Fill ?? 11)) : new Uint8Array(32)
  const cm1 = (outputMask & 2) !== 0 ? frToBeBytes(0x202n + BigInt(params.nf0Fill ?? 11)) : new Uint8Array(32)
  const cm2 = (outputMask & 4) !== 0 ? frToBeBytes(0x303n + BigInt(params.nf0Fill ?? 11)) : new Uint8Array(32)
  const bInner =
    outputMask !== 0
      ? frToBeBytes(
          computeTransactBundle(
            frFromBeBytesStrict(cm0),
            frFromBeBytesStrict(cm1),
            frFromBeBytesStrict(cm2),
            frFromBeBytesStrict(nf0),
          ),
        )
      : new Uint8Array(32)
  ixData.set(cm0, 268)
  ixData.set(cm1, 300)
  ixData.set(cm2, 332)
  ixData.set(bInner, 364)
  dv.setBigUint64(396, params.publicAmountOut ?? 0n, true)
  dv.setBigUint64(404, params.relayerFee ?? 0n, true)

  const poolPda = derivePoolPdaSync(params.poolId, params.programId).address
  const rootsPda = deriveRootsPdaSync(params.poolId, params.programId).address
  const nf0Pda = deriveNullifierPdaSync(params.poolId, nf0, params.programId).address
  const nf1Pda = params.nf1Fill
    ? deriveNullifierPdaSync(params.poolId, nf1, params.programId).address
    : SYSTEM_PROGRAM_ID
  const treePda = deriveTreePdaSync(params.poolId, params.programId).address
  const rentVaultPda = deriveRentVaultPdaSync(params.poolId, params.programId).address
  const bundlePda = deriveBundlePdaSync(params.poolId, 0n, params.programId).address
  const siblingPda = deriveSiblingPdaSync(params.poolId, 0n, params.programId).address
  const srPda = deriveSubrootPdaSync(params.poolId, 0n, params.programId).address
  const memoPda = deriveMemoPdaSync(params.poolId, 0n, params.programId).address
  const nfPagePda = deriveNfPagePdaSync(params.poolId, 0n, params.programId).address

  const accounts = [
    { pubkey: params.payerB58, isSigner: true, isWritable: true },
    { pubkey: poolPda, isSigner: false, isWritable: false },
    { pubkey: rootsPda, isSigner: false, isWritable: outputMask !== 0 },
    { pubkey: nf0Pda, isSigner: false, isWritable: true },
    { pubkey: nf1Pda, isSigner: false, isWritable: Boolean(params.nf1Fill) },
    { pubkey: treePda, isSigner: false, isWritable: true },
    { pubkey: rentVaultPda, isSigner: false, isWritable: true },
    { pubkey: bundlePda, isSigner: false, isWritable: true },
    { pubkey: siblingPda, isSigner: false, isWritable: true },
    { pubkey: srPda, isSigner: false, isWritable: true },
    { pubkey: memoPda, isSigner: false, isWritable: true },
    { pubkey: nfPagePda, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
  ]

  if (assetMode === ASSET_MODE_PUBLIC) {
    const unwrapWsol = (flags & WITHDRAW_FLAG_UNWRAP_WSOL) !== 0
    const vaultAuth = deriveVaultAuthPdaSync(params.poolId, params.programId).address
    const vaultAta = deriveAtaB58(vaultAuth, WSOL_MINT)
    const recipient = params.recipientAccountB58 ?? makeDummyPubkey(44)
    const feeRecipient =
      params.feeRecipientB58 ?? (unwrapWsol ? params.payerB58 : deriveAtaB58(params.payerB58, WSOL_MINT))
    accounts.push(
      { pubkey: vaultAuth, isSigner: false, isWritable: false },
      { pubkey: WSOL_MINT, isSigner: false, isWritable: false },
      { pubkey: vaultAta, isSigner: false, isWritable: true },
      { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
      { pubkey: recipient, isSigner: false, isWritable: true },
      { pubkey: feeRecipient, isSigner: false, isWritable: true },
      {
        pubkey: deriveVaultGuardPdaSync(params.poolId, WSOL_MINT, params.programId).address,
        isSigner: false,
        isWritable: true,
      },
    )
    if (unwrapWsol) {
      accounts.push({
        pubkey: deriveUnwrapPdaSync(params.poolId, nf0, params.programId).address,
        isSigner: false,
        isWritable: true,
      })
    }
  }

  if ((flags & TRANSACT_FLAG_NEXT_BUNDLE) !== 0) {
    accounts.push({
      pubkey: deriveBundlePdaSync(params.poolId, params.nextBundleSeq ?? 1n, params.programId).address,
      isSigner: false,
      isWritable: true,
    })
  }

  return { instructionDataB64: toBase64(ixData), accounts }
}

function buildExecEscrowPayload(params: {
  payerB58: string
  programId: string
  poolId: number
  vkId?: number
  shardId?: number
  nf0Fill?: number
  feeOnOutput?: boolean
  zeroOutput?: boolean
  changeMask?: number
  relayerFee?: bigint
  feeOwnerB58?: string
  targetProgramId?: string
  routerAccounts?: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>
}) {
  const shardId = params.shardId ?? 0
  const zeroOutput = params.zeroOutput === true
  const changeMask = params.changeMask ?? (zeroOutput ? 0 : 0x01)
  const changeCount = (changeMask & 1) + ((changeMask >> 1) & 1)
  const routerIx = new Uint8Array([1, 2, 3, 4])
  const ixData = new Uint8Array(623 + routerIx.length + changeCount * MEMO_ENTRY_WIRE_LEN)
  const dv = new DataView(ixData.buffer)
  ixData[0] = TAG_EXEC_VIA_ESCROW
  dv.setUint32(1, params.poolId, true)
  ixData[5] = params.vkId ?? 0
  ixData[6] = shardId
  ixData[7] = changeMask
  ixData[8] =
    (params.feeOnOutput ? EXEC_FLAG_FEE_ON_OUTPUT : 0) |
    (zeroOutput ? EXEC_FLAG_ZERO_OUTPUT : 0)
  ixData[9] = 0
  ixData[10] = 0
  const nf0 = new Uint8Array(32).fill(params.nf0Fill ?? 51)
  ixData.set(nf0, 203)
  dv.setBigUint64(427, 1_000_000n, true)
  dv.setBigUint64(435, zeroOutput ? 0n : 900_000n, true)
  dv.setBigUint64(443, params.relayerFee ?? 0n, true)
  if (!zeroOutput) {
    ixData.set(new Uint8Array(32).fill(9), 483)
  }
  dv.setUint16(621, routerIx.length, true)
  ixData.set(routerIx, 623)

  const vaultAuth = deriveVaultAuthPdaSync(params.poolId, params.programId).address
  const escrow = deriveEscrowPdaSync(params.poolId, shardId, params.programId).address
  const feeOwner = params.feeOwnerB58 ?? params.payerB58
  const needsRootWrite = !zeroOutput || changeMask !== 0

  const accounts = [
    { pubkey: params.payerB58, isSigner: true, isWritable: true },
    { pubkey: derivePoolPdaSync(params.poolId, params.programId).address, isSigner: false, isWritable: false },
    { pubkey: deriveRootsPdaSync(params.poolId, params.programId).address, isSigner: false, isWritable: needsRootWrite },
    { pubkey: deriveNullifierPdaSync(params.poolId, nf0, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: deriveTreePdaSync(params.poolId, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveRentVaultPdaSync(params.poolId, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveBundlePdaSync(params.poolId, 0n, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveSiblingPdaSync(params.poolId, 0n, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveSubrootPdaSync(params.poolId, 0n, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveMemoPdaSync(params.poolId, 0n, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveNfPagePdaSync(params.poolId, 0n, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: escrow, isSigner: false, isWritable: true },
    { pubkey: params.targetProgramId ?? JUPITER_V6_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: vaultAuth, isSigner: false, isWritable: false },
    { pubkey: WSOL_MINT, isSigner: false, isWritable: false },
    { pubkey: deriveAtaB58(vaultAuth, WSOL_MINT), isSigner: false, isWritable: true },
    { pubkey: deriveAtaB58(escrow, WSOL_MINT), isSigner: false, isWritable: true },
    { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
    {
      pubkey: deriveVaultGuardPdaSync(params.poolId, WSOL_MINT, params.programId).address,
      isSigner: false,
      isWritable: true,
    },
  ]

  if ((params.relayerFee ?? 0n) > 0n && !params.feeOnOutput) {
    accounts.push({ pubkey: deriveAtaB58(feeOwner, WSOL_MINT), isSigner: false, isWritable: true })
  }

  accounts.push(
    { pubkey: vaultAuth, isSigner: false, isWritable: false },
    { pubkey: USDC_MINT, isSigner: false, isWritable: false },
    { pubkey: deriveAtaB58(vaultAuth, USDC_MINT), isSigner: false, isWritable: true },
    { pubkey: deriveAtaB58(escrow, USDC_MINT), isSigner: false, isWritable: true },
    { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
  )

  if ((params.relayerFee ?? 0n) > 0n && params.feeOnOutput) {
    accounts.push({ pubkey: deriveAtaB58(feeOwner, USDC_MINT), isSigner: false, isWritable: true })
  }

  for (const r of params.routerAccounts ?? [{ pubkey: makeDummyPubkey(72), isSigner: false, isWritable: false }]) {
    accounts.push(r)
  }

  return { instructionDataB64: toBase64(ixData), accounts }
}

export async function runConformanceSuite(options: ConformanceOptions): Promise<ConformanceReport> {
  const baseUrl = options.url.replace(/\/+$/, '')
  const hasCredentials = Boolean(options.apiKey || options.bearerToken || options.holdingsProof)
  assertSafeConformanceUrl(baseUrl, hasCredentials)
  const authHeaders: Record<string, string> = {}
  if (options.apiKey) authHeaders['x-api-key'] = options.apiKey
  if (options.bearerToken) authHeaders.authorization = `Bearer ${options.bearerToken}`
  const submitAuthHeaders: Record<string, string> = { ...authHeaders }
  if (options.holdingsProof) {
    submitAuthHeaders[BALANCE_PROOF_HTTP_HEADER.toLowerCase()] = options.holdingsProof.trim()
  }

  const safeFetch = async (
    targetUrl: string,
    init?: RequestInit,
    carriesCredentials = false,
  ): Promise<Response> => {
    const res = await fetch(targetUrl, { ...init, redirect: 'manual' })
    if (res.status >= 300 && res.status < 400) {
      throw new Error(
        carriesCredentials
          ? `Refusing to follow HTTP ${res.status} redirect on credential-bearing request to ${targetUrl}`
          : `Unexpected HTTP ${res.status} redirect from ${targetUrl}`,
      )
    }
    return res
  }

  const postSubmit = async (
    body: unknown,
    includeAuth = true,
    extraHeaders?: Record<string, string>,
  ) => {
    const res = await safeFetch(
      `${baseUrl}/v1/relay/submit`,
      {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          ...(includeAuth ? submitAuthHeaders : {}),
          ...(extraHeaders ?? {}),
        },
        body: typeof body === 'string' ? body : JSON.stringify(body),
      },
      includeAuth && hasCredentials,
    )
    let json: Record<string, unknown> = {}
    let jsonOk = false
    try {
      const parsed: unknown = await res.json()
      if (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)) {
        json = parsed as Record<string, unknown>
        jsonOk = true
      }
    } catch {
      // non-json response
    }
    return { status: res.status, headers: res.headers, json, jsonOk }
  }

  const isPlainObj = (v: unknown): v is Record<string, unknown> =>
    typeof v === 'object' && v !== null && !Array.isArray(v)
  // Claude R19 #9: Safely decode any JSON response body to a plain object (never returning `null`,
  // primitive, or array) so literal `null` bodies never crash Check #1, #2, #3, or #24.
  const readJsonObject = async (res: Response): Promise<Record<string, unknown>> => {
    const raw = await res.json().catch(() => null)
    return isPlainObj(raw) ? raw : {}
  }

  const results: CheckResult[] = []
  const record = (id: number, name: string, passed: boolean, detail: string) => {
    results.push({ id, name, passed, detail })
  }

  // Check 1: GET /health
  let programId = ''
  let rootsPda = ''
  try {
    const res = await safeFetch(`${baseUrl}/health`)
    const json = await readJsonObject(res)
    programId = String(json.programId ?? '')
    rootsPda = String(json.rootsPda ?? '')
    const secHeadersOk =
      res.headers.get('x-content-type-options') === 'nosniff' &&
      res.headers.get('cache-control') === 'no-store' &&
      res.headers.get('referrer-policy') === 'no-referrer'
    const ok =
      res.status === 200 &&
      secHeadersOk &&
      json.ok === true &&
      typeof json.configured === 'boolean' &&
      json.spec === 'audren-gateway/v1' &&
      json.cluster === options.cluster &&
      programId.length >= 32 &&
      rootsPda.length >= 32
    record(1, 'GET /health liveness, spec identity & security headers', ok, ok ? `spec=${json.spec} cluster=${json.cluster}` : JSON.stringify(json))
  } catch (err) {
    record(1, 'GET /health liveness, spec identity & security headers', false, String(err))
  }

  // Check 2: GET /v1/info
  let relayerPubkey = ''
  let feeOwner = ''
  let poolId = 0
  let allowedPoolSet = new Set<number>([0])
  let activeVkId = 0
  let allowedShard = 0
  let authRequired = false
  let authMode = 'none'
  let capabilities: string[] = []
  let screeningEnabled = false
  let feeModel = 'free'
  let acceptedFeeMints: string[] = []
  let relayerShieldedAddress: string | null = null
  let allowPublicOnboardingSubsidy = false
  let allowedTargetPrograms: string[] | null = null
  let holdingsGate: Record<string, unknown> | null = null
  const isValidPubkeyStr = (v: unknown): v is string => {
    if (typeof v !== 'string' || v.length < 32 || v.length > 44) return false
    try {
      return base58Decode(v, 64).length === 32
    } catch {
      return false
    }
  }
  try {
    // Codex R4 M10: forward X-Audren-Holdings-Proof on /v1/info when --holdings-proof is supplied
    // so require_proof gateways protecting discovery can complete Check #2.
    const res = await safeFetch(
      `${baseUrl}/v1/info`,
      { headers: submitAuthHeaders },
      Boolean(options.apiKey || options.bearerToken || options.holdingsProof),
    )
    const json = await readJsonObject(res)
    relayerPubkey = typeof json.relayerPubkey === 'string' ? json.relayerPubkey : ''
    feeOwner = typeof json.feeOwner === 'string' ? json.feeOwner : ''
    const allowedPools = Array.isArray(json.allowedPoolIds) ? (json.allowedPoolIds as unknown[]) : [0]
    const validU32Pools = allowedPools.filter(
      (p): p is number => typeof p === 'number' && Number.isInteger(p) && p >= 0 && p <= 0xffff_ffff,
    )
    poolId = validU32Pools[0] ?? 0
    allowedPoolSet = new Set(validU32Pools)
    const advertisedShards = Array.isArray(json.escrowShards)
      ? (json.escrowShards as unknown[]).filter(
          (s): s is number => typeof s === 'number' && Number.isInteger(s) && s >= 0 && s < 16,
        )
      : []
    if (advertisedShards.length > 0) {
      allowedShard = advertisedShards[0]!
    }
    const rootHist = isPlainObj(json.rootHistory) ? json.rootHistory : null
    if (typeof rootHist?.vkId === 'number' && Number.isInteger(rootHist.vkId) && rootHist.vkId >= 0) {
      activeVkId = rootHist.vkId
    }
    capabilities = Array.isArray(json.capabilities) ? (json.capabilities as string[]) : []
    const authObj = isPlainObj(json.auth) ? json.auth : null
    const limitsObj = isPlainObj(json.limits) ? json.limits : null
    const pol = isPlainObj(json.policy) ? json.policy : null
    authRequired = Boolean(authObj?.required)
    authMode = typeof authObj?.mode === 'string' ? authObj.mode : 'none'
    feeModel = typeof json.feeModel === 'string' ? json.feeModel : ''
    acceptedFeeMints = Array.isArray(json.acceptedFeeMints)
      ? (json.acceptedFeeMints as unknown[]).filter((m): m is string => isValidPubkeyStr(m))
      : []
    relayerShieldedAddress =
      typeof json.relayerShieldedAddress === 'string' && json.relayerShieldedAddress.length > 0
        ? json.relayerShieldedAddress
        : null
    const relayerShieldedAddressOk =
      json.relayerShieldedAddress === undefined ||
      json.relayerShieldedAddress === null ||
      (typeof json.relayerShieldedAddress === 'string' && isValidAudrenAddress(json.relayerShieldedAddress))
    screeningEnabled = Boolean(pol?.screeningEnabled)
    allowPublicOnboardingSubsidy = Boolean(pol?.allowPublicOnboardingSubsidy)
    allowedTargetPrograms = Array.isArray(pol?.allowedTargetPrograms)
      ? (pol.allowedTargetPrograms as string[]).filter((p): p is string => isValidPubkeyStr(p))
      : null
    const rawHoldingsGate = pol?.holdingsGate
    const holdingsGatePresent = rawHoldingsGate !== undefined
    holdingsGate = isPlainObj(rawHoldingsGate) ? rawHoldingsGate : null
    const U64_MAX_BI = 0xffff_ffff_ffff_ffffn
    // Codex R18 #21: Biconditional check — `capabilities` includes `'holdings-gate'` iff
    // `policy.holdingsGate` is present and valid (`gateway-v1.md:131`).
    let holdingsGateOk = !holdingsGatePresent && !capabilities.includes('holdings-gate')
    if (holdingsGate) {
      const hgMode = holdingsGate.mode
      const hgMint = holdingsGate.mint
      const hgMin = holdingsGate.minThreshold
      const hgDomain = holdingsGate.verifierDomain
      const hgPoolId = holdingsGate.poolId
      const hgBucket = holdingsGate.challengeBucketSec
      const isLoopback = /^http:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i.test(baseUrl)
      const domainOriginOk =
        typeof hgDomain === 'string' &&
        (isLoopback || isGatewayVerifierDomainAllowed(baseUrl, hgDomain))
      let hgMinOk = false
      if (typeof hgMin === 'string' && /^[1-9]\d*$/.test(hgMin)) {
        try {
          const bi = BigInt(hgMin)
          hgMinOk = bi >= 1n && bi <= U64_MAX_BI
        } catch {
          hgMinOk = false
        }
      }
      let hgMaxRootAgeOk =
        holdingsGate.maxRootAgeSlots === undefined || holdingsGate.maxRootAgeSlots === null
      if (
        !hgMaxRootAgeOk &&
        typeof holdingsGate.maxRootAgeSlots === 'string' &&
        /^(?:0|[1-9]\d*)$/.test(holdingsGate.maxRootAgeSlots)
      ) {
        try {
          const bi = BigInt(holdingsGate.maxRootAgeSlots)
          hgMaxRootAgeOk = bi >= 0n && bi <= U64_MAX_BI
        } catch {
          hgMaxRootAgeOk = false
        }
      }
      holdingsGateOk =
        capabilities.includes('holdings-gate') &&
        (hgMode === 'sponsor_if_proven' || hgMode === 'require_proof') &&
        isValidPubkeyStr(hgMint) &&
        hgMinOk &&
        typeof hgDomain === 'string' &&
        hgDomain.length >= 1 &&
        hgDomain.length <= 128 &&
        domainOriginOk &&
        typeof hgPoolId === 'number' &&
        Number.isSafeInteger(hgPoolId) &&
        hgPoolId >= 0 &&
        hgPoolId <= 0xffff_ffff &&
        typeof holdingsGate.requireExpiry === 'boolean' &&
        (hgBucket === null ||
          (typeof hgBucket === 'number' && Number.isSafeInteger(hgBucket) && hgBucket >= 60)) &&
        typeof holdingsGate.grantFeeExempt === 'boolean' &&
        typeof holdingsGate.tierLabel === 'string' &&
        holdingsGate.tierLabel.trim().length > 0 &&
        (holdingsGate.maxSubProofs === undefined ||
          (typeof holdingsGate.maxSubProofs === 'number' &&
            Number.isInteger(holdingsGate.maxSubProofs) &&
            holdingsGate.maxSubProofs >= 1 &&
            holdingsGate.maxSubProofs <= 8)) &&
        (holdingsGate.maxProofAgeSec === undefined ||
          holdingsGate.maxProofAgeSec === null ||
          (typeof holdingsGate.maxProofAgeSec === 'number' &&
            Number.isSafeInteger(holdingsGate.maxProofAgeSec) &&
            holdingsGate.maxProofAgeSec >= 1)) &&
        hgMaxRootAgeOk &&
        (holdingsGate.commitment === undefined ||
          holdingsGate.commitment === 'confirmed' ||
          holdingsGate.commitment === 'finalized')
    }
    const expectedRoots = programId ? deriveRootsPdaSync(poolId, programId).address : ''
    const validFeeModels = new Set(['free', 'offchain', 'onchain', 'hybrid'])
    const escrowShardsOk =
      json.escrowShards === undefined ||
      (Array.isArray(json.escrowShards) &&
        json.escrowShards.length > 0 &&
        json.escrowShards.every((s) => typeof s === 'number' && Number.isInteger(s) && s >= 0 && s < 16))
    const validCapabilities = new Set([
      'auto-open-page',
      'v1-tx',
      'fee-quote',
      'batch-private',
      'shielded-cm2-fee',
      'holdings-gate',
      'idempotent-retry',
      'deadline-block-height',
    ])
    const capabilitiesOk =
      capabilities.every((c) => typeof c === 'string' && validCapabilities.has(c)) &&
      capabilities.includes('auto-open-page') &&
      capabilities.includes('v1-tx') &&
      !capabilities.includes('checkpoint')
    const isNonNegInt = (v: unknown): boolean =>
      typeof v === 'number' && Number.isSafeInteger(v) && v >= 0
    // Codex R12 #22: Enforce exact u64 upper bound (matching SDK relayer.ts:1137) and all required
    // `auth` and `policy` members per openapi.yaml:744-762.
    const U64_MAX = 18_446_744_073_709_551_615n
    const isU64DecStr = (v: unknown): boolean =>
      typeof v === 'string' && /^(?:0|[1-9]\d*)$/.test(v) && BigInt(v) <= U64_MAX
    const validAuthModes = new Set(['none', 'apikey', 'jwt', 'either'])
    const authOk =
      authObj !== null &&
      typeof authObj.mode === 'string' &&
      validAuthModes.has(authObj.mode) &&
      typeof authObj.required === 'boolean' &&
      typeof authObj.infoRequiresAuth === 'boolean'
    const preIxRulesOk =
      pol !== null &&
      (pol.allowedPreIxRules === undefined ||
        (Array.isArray(pol.allowedPreIxRules) &&
          pol.allowedPreIxRules.every(
            (r) =>
              r !== null &&
              typeof r === 'object' &&
              !Array.isArray(r) &&
              isValidPubkeyStr((r as Record<string, unknown>).programId) &&
              typeof (r as Record<string, unknown>).discriminatorPrefixHex === 'string' &&
              ((r as Record<string, unknown>).discriminatorPrefixHex as string).length > 0 &&
              ((r as Record<string, unknown>).discriminatorPrefixHex as string).length % 2 === 0 &&
              /^[0-9a-fA-F]+$/.test((r as Record<string, unknown>).discriminatorPrefixHex as string) &&
              isNonNegInt((r as Record<string, unknown>).maxDataLen) &&
              ((r as Record<string, unknown>).maxDataLen as number) > 0,
          )))
    const policyOk =
      pol !== null &&
      typeof pol.geoRestricted === 'boolean' &&
      typeof pol.screeningEnabled === 'boolean' &&
      typeof pol.allowPublicOnboardingSubsidy === 'boolean' &&
      typeof pol.allowMicroSubsidy === 'boolean' &&
      (pol.allowedTargetPrograms === null ||
        (Array.isArray(pol.allowedTargetPrograms) &&
          pol.allowedTargetPrograms.every((p) => isValidPubkeyStr(p)))) &&
      preIxRulesOk
    // Codex R11 #14: Validate all required GatewayInfo.limits fields matching openapi.yaml:751 & SDK relayer.ts:1163.
    const limitsOk =
      limitsObj !== null &&
      isNonNegInt(limitsObj.maxBodyBytes) &&
      isU64DecStr(limitsObj.maxTxOutflowLamports) &&
      isU64DecStr(limitsObj.maxPriorityFeeLamports) &&
      isNonNegInt(limitsObj.sponsoredPerIpPerHour) &&
      isNonNegInt(limitsObj.sponsoredPerIpPerDay) &&
      isNonNegInt(limitsObj.sponsoredCooldownSec) &&
      isNonNegInt(limitsObj.selfPayPerIpPer10m)
      // Codex R13 #10 + R14 #7: Validate all discovery pubkeys (incl. relayerPubkey, feeOwner,
      // relayerPubkeys[], acceptedFeeMints[]) and uint32 allowedPoolIds per openapi.yaml & SDK.
      const allowedPoolIdsOk =
        Array.isArray(json.allowedPoolIds) &&
        json.allowedPoolIds.length > 0 &&
        json.allowedPoolIds.every(
          (id) => typeof id === 'number' && Number.isInteger(id) && id >= 0 && id <= 0xffff_ffff,
        )
      const acceptedFeeMintsOk =
        Array.isArray(json.acceptedFeeMints) &&
        json.acceptedFeeMints.every((m) => isValidPubkeyStr(m))
      const relayerPubkeysOk =
        json.relayerPubkeys === undefined ||
        (Array.isArray(json.relayerPubkeys) && json.relayerPubkeys.every((k) => isValidPubkeyStr(k)))
      // Codex R15 #4 + R16 #5 + R17 #19 / Claude R17 #2: Validate optional `rootHistory` object
      // in exact 3-way parity with SDK (`relayer.ts`) and OpenAPI 3.1 (`openapi.yaml`).
      const isOptBoundedInt = (v: unknown, max: number): boolean =>
        v === undefined || (typeof v === 'number' && Number.isSafeInteger(v) && v >= 0 && v <= max)
      const isOptU64SlotOrInterval = (v: unknown): boolean =>
        v === undefined || isNonNegInt(v) || isU64DecStr(v)
      const rootHistoryOk =
        json.rootHistory === undefined ||
        (rootHist !== null &&
          typeof rootHist.poolId === 'number' &&
          Number.isInteger(rootHist.poolId) &&
          rootHist.poolId === poolId &&
          isValidPubkeyStr(rootHist.pda) &&
          isValidPubkeyStr(rootHist.rootsPda) &&
          rootHist.pda === json.rootsPda &&
          rootHist.rootsPda === json.rootsPda &&
          (!expectedRoots || (rootHist.pda === expectedRoots && rootHist.rootsPda === expectedRoots)) &&
          (rootHist.vkId === null ||
            (typeof rootHist.vkId === 'number' &&
              Number.isInteger(rootHist.vkId) &&
              rootHist.vkId >= 0 &&
              rootHist.vkId <= 255)) &&
          isOptBoundedInt(rootHist.slotCount, 104) &&
          isOptBoundedInt(rootHist.epochCount, 44) &&
          isOptU64SlotOrInterval(rootHist.latestSlot) &&
          isOptU64SlotOrInterval(rootHist.stableSlot) &&
          isOptU64SlotOrInterval(rootHist.stableEpochId) &&
          isOptU64SlotOrInterval(rootHist.epochInterval))
    const ok =
      res.status === 200 &&
      res.headers.get('x-content-type-options') === 'nosniff' &&
      res.headers.get('cache-control') === 'no-store' &&
      res.headers.get('referrer-policy') === 'no-referrer' &&
      json.spec === 'audren-gateway/v1' &&
      json.cluster === options.cluster &&
      json.configured === true &&
      json.protocolVersion === PROTOCOL_VERSION &&
      json.programId === programId &&
      json.rootsPda === rootsPda &&
      (!expectedRoots || json.rootsPda === expectedRoots) &&
      rootHistoryOk &&
      allowedPoolIdsOk &&
      escrowShardsOk &&
      validFeeModels.has(feeModel) &&
      isValidPubkeyStr(relayerPubkey) &&
      relayerPubkeysOk &&
      relayerShieldedAddressOk &&
      isValidPubkeyStr(feeOwner) &&
      json.balanceSol === null &&
      acceptedFeeMintsOk &&
      authOk &&
      limitsOk &&
      policyOk &&
      holdingsGateOk &&
      capabilitiesOk
    record(
      2,
      'GET /v1/info schema, security headers, capabilities & balanceSol:null privacy',
      ok,
      ok
        ? `payer=${relayerPubkey.slice(0, 8)}... feeOwner=${feeOwner.slice(0, 8)}...${holdingsGate ? ` holdingsGate=${String(holdingsGate.mode)}` : ''}`
        : JSON.stringify(json),
    )
  } catch (err) {
    record(2, 'GET /v1/info schema, security headers, capabilities & balanceSol:null privacy', false, String(err))
  }

  const safePayer = isValidPubkeyStr(relayerPubkey) ? relayerPubkey : makeDummyPubkey(1)
  const safeFeeOwner = isValidPubkeyStr(feeOwner) ? feeOwner : safePayer
  const safeProg = isValidPubkeyStr(programId) ? programId : AUDREN_PROGRAM_ID
  const targetProg = allowedTargetPrograms?.[0] ?? JUPITER_V6_PROGRAM_ID

  // Check 3: Mismatched cluster -> 400 CLUSTER_MISMATCH (submit + info + fee-quote)
  {
    const otherCluster = options.cluster === 'mainnet' ? 'devnet' : 'mainnet'
    const r = await postSubmit({ cluster: otherCluster })
    const rInfo = await safeFetch(`${baseUrl}/v1/info?cluster=${otherCluster}`, { headers: authHeaders }, Boolean(options.apiKey || options.bearerToken))
    const rInfoJson = await readJsonObject(rInfo)
    let quoteMismatchOk = true
    if (capabilities.includes('fee-quote')) {
      const rQuote = await safeFetch(`${baseUrl}/v1/fee-quote?op=transfer&cluster=${otherCluster}`, {
        headers: submitAuthHeaders,
      }, hasCredentials)
      const rQuoteJson = await readJsonObject(rQuote)
      quoteMismatchOk = rQuote.status === 400 && rQuoteJson.code === 'CLUSTER_MISMATCH'
    }
    const ok =
      r.status === 400 &&
      r.json.code === 'CLUSTER_MISMATCH' &&
      rInfo.status === 400 &&
      rInfoJson.code === 'CLUSTER_MISMATCH' &&
      quoteMismatchOk
    record(
      3,
      'Mismatched cluster returns 400 CLUSTER_MISMATCH (submit, info & fee-quote)',
      ok,
      `submit=${r.status}/${r.json.code} info=${rInfo.status}/${rInfoJson.code}`,
    )
  }

  // Check 4: > 32,768 B payload -> 413 PAYLOAD_TOO_LARGE
  {
    const r = await postSubmit('{"pad":"' + 'a'.repeat(33_000) + '"}')
    const ok = r.status === 413 && r.json.code === 'PAYLOAD_TOO_LARGE'
    record(4, 'Body > 32,768 B returns 413 PAYLOAD_TOO_LARGE', ok, `status=${r.status} code=${r.json.code}`)
  }

  // Check 5: Non-{0x14,0x15} tags rejected (including ArchiveRoot 0x19, unrecognized tags 0x05/0x06, and unknown tag 255)
  {
    const forbiddenTags = [
      TAG_INIT_POOL,
      TAG_OPEN_PAGE,
      TAG_DEPOSIT,
      TAG_REGISTER_KEM_KEY,
      TAG_SET_PAUSED,
      TAG_UPDATE_POOL,
      TAG_TRIP_SOUNDNESS_CANARY,
      TAG_ARCHIVE_ROOT,
      0x05,
      0x06,
      255,
    ]
    const base = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId })
    let allRejected = true
    let failDetail = 'all rejected'
    for (const tag of forbiddenTags) {
      const data = new Uint8Array(420)
      data[0] = tag
      const r = await postSubmit({ cluster: options.cluster, instructionDataB64: toBase64(data), accounts: base.accounts })
      if (r.status !== 400 || r.json.code !== 'FIREWALL_REJECTED') {
        allRejected = false
        failDetail = `tag=0x${tag.toString(16)} got status=${r.status} code=${r.json.code}`
        break
      }
    }
    record(5, 'Non-{0x14,0x15} instruction tags return 400 FIREWALL_REJECTED', allRejected, failDetail)
  }

  // Check 6: Mismatched pool / roots / vk_id / root_ring bounds
  {
    let forbiddenPoolId = 9999
    while (allowedPoolSet.has(forbiddenPoolId)) forbiddenPoolId += 1
    const base = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId })
    const cases = [
      { ...base, accounts: base.accounts.map((a, i) => (i === 1 ? { ...a, pubkey: makeDummyPubkey(91) } : a)) },
      { ...base, accounts: base.accounts.map((a, i) => (i === 2 ? { ...a, pubkey: makeDummyPubkey(92) } : a)) },
      buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId: forbiddenPoolId, vkId: activeVkId }),
      buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: (activeVkId + 1) & 0xff }),
      buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId, rootRingKind: 2 }),
      buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId, rootRingKind: 0, rootRingIdx: 104 }),
      buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId, rootRingKind: 1, rootRingIdx: 44 }),
    ]
    let ok = true
    let detail = '7/7 rejected'
    for (let i = 0; i < cases.length; i++) {
      const r = await postSubmit({ cluster: options.cluster, ...cases[i] })
      if (r.status !== 400 || r.json.code !== 'FIREWALL_REJECTED') {
        ok = false
        detail = `case[${i}] got status=${r.status} code=${r.json.code}`
        break
      }
    }
    record(6, 'Mismatched pool/roots/vk_id/root_ring rejected (400 FIREWALL_REJECTED)', ok, detail)
  }

  // Check 7: Full exit & ZERO_OUTPUT read-only roots_acc + note-appending writable + non-duplication
  {
    const fullExit = buildTransactPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      outputMask: 0,
      assetMode: ASSET_MODE_PUBLIC,
      flags: WITHDRAW_FLAG_UNWRAP_WSOL,
      publicAmountOut: 100_000n,
    })
    const badWritable = {
      ...fullExit,
      accounts: fullExit.accounts.map((a, i) => (i === 2 ? { ...a, isWritable: true } : a)),
    }
    const r1 = await postSubmit({ cluster: options.cluster, ...badWritable })
    const dupRootsExec = buildExecEscrowPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      shardId: allowedShard,
      targetProgramId: targetProg,
      routerAccounts: [{ pubkey: rootsPda || fullExit.accounts[2]!.pubkey, isSigner: false, isWritable: false }],
    })
    const r2 = await postSubmit({ cluster: options.cluster, ...dupRootsExec })
    const noteAppendingReadOnly = buildTransactPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      outputMask: 0x03,
    })
    const r3 = await postSubmit({
      cluster: options.cluster,
      ...noteAppendingReadOnly,
      accounts: noteAppendingReadOnly.accounts.map((a, i) => (i === 2 ? { ...a, isWritable: false } : a)),
    })
    const zeroOutBadWritable = buildExecEscrowPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      shardId: allowedShard,
      targetProgramId: targetProg,
      zeroOutput: true,
    })
    const r4 = await postSubmit({
      cluster: options.cluster,
      ...zeroOutBadWritable,
      accounts: zeroOutBadWritable.accounts.map((a, i) => (i === 2 ? { ...a, isWritable: true } : a)),
    })
    const ok =
      r1.status === 400 && r1.json.code === 'FIREWALL_REJECTED' &&
      r2.status === 400 && r2.json.code === 'FIREWALL_REJECTED' &&
      r3.status === 400 && r3.json.code === 'FIREWALL_REJECTED' &&
      r4.status === 400 && r4.json.code === 'FIREWALL_REJECTED'
    record(
      7,
      'GlobalRootHistory read-only full exit / ZERO_OUTPUT, writable append & non-duplication enforced',
      ok,
      `r1=${r1.status}/${r1.json.code} r2=${r2.status}/${r2.json.code} r3=${r3.status}/${r3.json.code} r4=${r4.status}/${r4.json.code}`,
    )
  }

  // Check 8: Mismatched nf0_pda / nf1_pda and invalid / read-only VaultGuard PDAs
  {
    const base = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId, nf0Fill: 15, nf1Fill: 16 })
    const badNf0 = { ...base, accounts: base.accounts.map((a, i) => (i === 3 ? { ...a, pubkey: makeDummyPubkey(93) } : a)) }
    const badNf1 = { ...base, accounts: base.accounts.map((a, i) => (i === 4 ? { ...a, pubkey: makeDummyPubkey(94) } : a)) }
    const pubWithdraw = buildTransactPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      outputMask: 0,
      assetMode: ASSET_MODE_PUBLIC,
      publicAmountOut: 100_000n,
    })
    const badWithdrawVgPda = {
      ...pubWithdraw,
      accounts: pubWithdraw.accounts.map((a, i) => (i === 19 ? { ...a, pubkey: makeDummyPubkey(95) } : a)),
    }
    const badWithdrawVgRo = {
      ...pubWithdraw,
      accounts: pubWithdraw.accounts.map((a, i) => (i === 19 ? { ...a, isWritable: false } : a)),
    }
    const execBase = buildExecEscrowPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      shardId: allowedShard,
      targetProgramId: targetProg,
    })
    const badExecVgPda = {
      ...execBase,
      accounts: execBase.accounts.map((a, i) => (i === 20 ? { ...a, pubkey: makeDummyPubkey(96) } : a)),
    }
    const badExecVgRo = {
      ...execBase,
      accounts: execBase.accounts.map((a, i) => (i === 20 ? { ...a, isWritable: false } : a)),
    }
    const unwrapBase = buildTransactPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      outputMask: 0,
      assetMode: ASSET_MODE_PUBLIC,
      flags: WITHDRAW_FLAG_UNWRAP_WSOL,
      publicAmountOut: 100_000n,
    })
    const badUnwrapRo = {
      ...unwrapBase,
      accounts: unwrapBase.accounts.map((a, i) => (i === 20 ? { ...a, isWritable: false } : a)),
    }
    const r1 = await postSubmit({ cluster: options.cluster, ...badNf0 })
    const r2 = await postSubmit({ cluster: options.cluster, ...badNf1 })
    const r3 = await postSubmit({ cluster: options.cluster, ...badWithdrawVgPda })
    const r4 = await postSubmit({ cluster: options.cluster, ...badWithdrawVgRo })
    const r5 = await postSubmit({ cluster: options.cluster, ...badExecVgPda })
    const r6 = await postSubmit({ cluster: options.cluster, ...badExecVgRo })
    const r7 = await postSubmit({ cluster: options.cluster, ...badUnwrapRo })
    const ok =
      r1.status === 400 && r1.json.code === 'FIREWALL_REJECTED' &&
      r2.status === 400 && r2.json.code === 'FIREWALL_REJECTED' &&
      r3.status === 400 && r3.json.code === 'FIREWALL_REJECTED' &&
      r4.status === 400 && r4.json.code === 'FIREWALL_REJECTED' &&
      r5.status === 400 && r5.json.code === 'FIREWALL_REJECTED' &&
      r6.status === 400 && r6.json.code === 'FIREWALL_REJECTED' &&
      r7.status === 400 && r7.json.code === 'FIREWALL_REJECTED'
    record(
      8,
      'Mismatched nf0_pda / nf1_pda, invalid/read-only VaultGuard & read-only unwrapPda rejected',
      ok,
      `r1=${r1.status} r2=${r2.status} vgPda=${r3.status} vgRo=${r4.status} execVgPda=${r5.status} execVgRo=${r6.status} unwrapRo=${r7.status}`,
    )
  }

  // Check 9: Secondary isSigner: true rejected
  {
    const base = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId })
    const bad = { ...base, accounts: base.accounts.map((a, i) => (i === 5 ? { ...a, isSigner: true } : a)) }
    const r = await postSubmit({ cluster: options.cluster, ...bad })
    const ok = r.status === 400 && r.json.code === 'FIREWALL_REJECTED'
    record(9, 'Secondary isSigner:true rejected (single-signer isolation)', ok, `status=${r.status} code=${r.json.code}`)
  }

  // Check 10: Unauthorized preInstruction, ElGamal target, relayer/feeOwner in router_accounts
  {
    const exec = buildExecEscrowPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      shardId: allowedShard,
      targetProgramId: targetProg,
    })
    const rPre = await postSubmit({
      cluster: options.cluster,
      ...exec,
      preInstructions: [
        { programId: makeDummyPubkey(80), accounts: [], data: toBase64(new Uint8Array([1, 2, 3, 4])) },
      ],
    })
    const rElg = await postSubmit({
      cluster: options.cluster,
      ...buildExecEscrowPayload({
        payerB58: safePayer,
        programId: safeProg,
        poolId,
        vkId: activeVkId,
        shardId: allowedShard,
        targetProgramId: ELGAMAL_REGISTRY_PROGRAM_ID,
      }),
    })
    const rFeeOwner = await postSubmit({
      cluster: options.cluster,
      ...buildExecEscrowPayload({
        payerB58: safePayer,
        programId: safeProg,
        poolId,
        vkId: activeVkId,
        shardId: allowedShard,
        targetProgramId: targetProg,
        routerAccounts: [{ pubkey: safeFeeOwner, isSigner: false, isWritable: true }],
      }),
    })
    const rElgRouter = await postSubmit({
      cluster: options.cluster,
      ...buildExecEscrowPayload({
        payerB58: safePayer,
        programId: safeProg,
        poolId,
        vkId: activeVkId,
        shardId: allowedShard,
        targetProgramId: targetProg,
        routerAccounts: [{ pubkey: ELGAMAL_REGISTRY_PROGRAM_ID, isSigner: false, isWritable: false }],
      }),
    })
    const rSysTarget = await postSubmit({
      cluster: options.cluster,
      ...buildExecEscrowPayload({
        payerB58: safePayer,
        programId: safeProg,
        poolId,
        vkId: activeVkId,
        shardId: allowedShard,
        targetProgramId: SYSTEM_PROGRAM_ID,
      }),
    })
    const guardianPda = deriveGuardianPdaSync(poolId, safeProg).address
    const wsolVaultGuardPda = deriveVaultGuardPdaSync(poolId, WSOL_MINT, safeProg).address
    const rGuardianRouter = await postSubmit({
      cluster: options.cluster,
      ...buildExecEscrowPayload({
        payerB58: safePayer,
        programId: safeProg,
        poolId,
        vkId: activeVkId,
        shardId: allowedShard,
        targetProgramId: targetProg,
        routerAccounts: [{ pubkey: guardianPda, isSigner: false, isWritable: true }],
      }),
    })
    const rVaultGuardRouter = await postSubmit({
      cluster: options.cluster,
      ...buildExecEscrowPayload({
        payerB58: safePayer,
        programId: safeProg,
        poolId,
        vkId: activeVkId,
        shardId: allowedShard,
        targetProgramId: targetProg,
        routerAccounts: [{ pubkey: wsolVaultGuardPda, isSigner: false, isWritable: true }],
      }),
    })
    const ok =
      rPre.status === 400 && rPre.json.code === 'FIREWALL_REJECTED' &&
      rElg.status === 400 && rElg.json.code === 'FIREWALL_REJECTED' &&
      rFeeOwner.status === 400 && rFeeOwner.json.code === 'FIREWALL_REJECTED' &&
      rElgRouter.status === 400 && rElgRouter.json.code === 'FIREWALL_REJECTED' &&
      rSysTarget.status === 400 && rSysTarget.json.code === 'FIREWALL_REJECTED' &&
      rGuardianRouter.status === 400 && rGuardianRouter.json.code === 'FIREWALL_REJECTED' &&
      rVaultGuardRouter.status === 400 && rVaultGuardRouter.json.code === 'FIREWALL_REJECTED'
    record(
      10,
      'Unauthorized preIx, ElGamal target/router, SystemProgram target, PoolGuardian/VaultGuard & feeOwner in router_accounts blocked',
      ok,
      `pre=${rPre.status} elg=${rElg.status} feeOwner=${rFeeOwner.status} elgRouter=${rElgRouter.status} sysTarget=${rSysTarget.status} guardian=${rGuardianRouter.status} vg=${rVaultGuardRouter.status}`,
    )
  }

  // Check 11: setupAtas rules (forbidden on private / unwrapWsol / >5 / unrelated)
  {
    const priv = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId })
    const rPriv = await postSubmit({
      cluster: options.cluster,
      ...priv,
      setupAtas: [{ owner: makeDummyPubkey(40), mint: WSOL_MINT, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID }],
    })
    const unwrap = buildTransactPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      outputMask: 0,
      assetMode: ASSET_MODE_PUBLIC,
      flags: WITHDRAW_FLAG_UNWRAP_WSOL,
      publicAmountOut: 100_000n,
    })
    const rUnwrap = await postSubmit({
      cluster: options.cluster,
      ...unwrap,
      setupAtas: [{ owner: makeDummyPubkey(40), mint: WSOL_MINT, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID }],
    })
    const exec = buildExecEscrowPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      shardId: allowedShard,
      targetProgramId: targetProg,
    })
    const rUnrelated = await postSubmit({
      cluster: options.cluster,
      ...exec,
      setupAtas: [{ owner: makeDummyPubkey(41), mint: WSOL_MINT, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID }],
    })
    const sixSetupAtas = Array.from({ length: 6 }, (_, i) => ({
      owner: makeDummyPubkey(42 + i),
      mint: WSOL_MINT,
      tokenProgram: CLASSIC_TOKEN_PROGRAM_ID,
    }))
    const rTooMany = await postSubmit({
      cluster: options.cluster,
      ...exec,
      setupAtas: sixSetupAtas,
    })
    const guardianPda = deriveGuardianPdaSync(poolId, safeProg).address
    const wsolVaultGuardPda = deriveVaultGuardPdaSync(poolId, WSOL_MINT, safeProg).address
    const rGuardianSetup = await postSubmit({
      cluster: options.cluster,
      ...exec,
      setupAtas: [{ owner: guardianPda, mint: WSOL_MINT, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID }],
    })
    const rVgSetup = await postSubmit({
      cluster: options.cluster,
      ...exec,
      setupAtas: [{ owner: wsolVaultGuardPda, mint: WSOL_MINT, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID }],
    })
    const ok =
      rPriv.status === 400 && rPriv.json.code === 'FIREWALL_REJECTED' &&
      rUnwrap.status === 400 && rUnwrap.json.code === 'FIREWALL_REJECTED' &&
      rUnrelated.status === 400 && rUnrelated.json.code === 'FIREWALL_REJECTED' &&
      rTooMany.status === 400 && rTooMany.json.code === 'FIREWALL_REJECTED' &&
      rGuardianSetup.status === 400 && rGuardianSetup.json.code === 'FIREWALL_REJECTED' &&
      rVgSetup.status === 400 && rVgSetup.json.code === 'FIREWALL_REJECTED'
    record(11, 'setupAtas strictly scoped, <= 5 & forbidden on private/unwrapWsol/PoolGuardian/VaultGuard', ok, `priv=${rPriv.status} unwrap=${rUnwrap.status} unrelated=${rUnrelated.status} six=${rTooMany.status} guardian=${rGuardianSetup.status} vg=${rVgSetup.status}`)
  }

  // Check 12: Multi-ix batch (>2 outputs/ix, mixed single+batch rejected + intra-ix & intra-batch duplicate nullifier)
  {
    const ixThreeOut = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId, nf0Fill: 60, outputMask: 0x07 })
    const ixTwoOut = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId, nf0Fill: 61, outputMask: 0x03 })
    const rOut = await postSubmit({ cluster: options.cluster, instructions: [ixThreeOut, ixTwoOut] })
    const ixDupA = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId, nf0Fill: 62, outputMask: 0x03 })
    const ixDupB = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId, nf0Fill: 62, outputMask: 0x03 })
    const rDup = await postSubmit({ cluster: options.cluster, instructions: [ixDupA, ixDupB] })
    const ixSameNf = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId, nf0Fill: 63, nf1Fill: 63, outputMask: 0x03 })
    const rSameNf = await postSubmit({ cluster: options.cluster, ...ixSameNf })
    const rMixed = await postSubmit({
      cluster: options.cluster,
      ...ixTwoOut,
      instructions: [ixTwoOut],
    })
    const ok =
      rOut.status === 400 && rOut.json.code === 'FIREWALL_REJECTED' &&
      rDup.status === 400 && rDup.json.code === 'DUPLICATE_NULLIFIER' &&
      rSameNf.status === 400 && rSameNf.json.code === 'DUPLICATE_NULLIFIER' &&
      rMixed.status === 400
    record(
      12,
      'Batch output cap, mixed-payload rejection & duplicate nullifiers enforced',
      ok,
      `out=${rOut.status}/${rOut.json.code} dup=${rDup.status}/${rDup.json.code} sameNf=${rSameNf.status}/${rSameNf.json.code} mixed=${rMixed.status}`,
    )
  }

  const isValidSubmitReceipt = (r: { status: number; json: Record<string, unknown>; jsonOk: boolean }) => {
    if (!r.jsonOk || r.json.ok !== true) return false
    const expectedStatus = r.status === 200 ? 'confirmed' : r.status === 202 ? 'sent_unconfirmed' : null
    if (!expectedStatus || r.json.status !== expectedStatus) return false
    if (typeof r.json.signature !== 'string') return false
    try {
      // Codex R10 #23: Enforce exact 64-byte Ed25519 signature decoding (rejects 32-byte pubkeys).
      if (base58Decode(r.json.signature).byteLength !== 64) return false
    } catch {
      return false
    }
    if (r.json.cluster !== options.cluster) return false
    if (typeof r.json.relayerPubkey !== 'string') return false
    try {
      if (base58Decode(r.json.relayerPubkey).byteLength !== 32) return false
    } catch {
      return false
    }
    if (
      typeof r.json.openedPagesCount !== 'number' ||
      !Number.isInteger(r.json.openedPagesCount) ||
      r.json.openedPagesCount < 0
    ) {
      return false
    }
    // Codex R14 #4: Enforce exact receipt contract parity with @audren-xyz/sdk (`relayer.ts:1832-1855`):
    // `idempotentReplay` must be boolean when present, `slot` must be a non-negative safe integer
    // when present, AND fresh HTTP 200 `confirmed` receipts MUST include a valid `slot`.
    if (r.json.idempotentReplay !== undefined && typeof r.json.idempotentReplay !== 'boolean') {
      return false
    }
    if (r.json.idempotentReplay === true && r.json.openedPagesCount !== 0) {
      return false
    }
    if (r.json.warning !== undefined && typeof r.json.warning !== 'string') {
      return false
    }
    const isValidSlot =
      typeof r.json.slot === 'number' && Number.isSafeInteger(r.json.slot) && r.json.slot >= 0
    if (r.json.slot !== undefined && !isValidSlot) {
      return false
    }
    if (r.json.status === 'confirmed' && r.json.idempotentReplay !== true && !isValidSlot) {
      return false
    }
    return (
      r.json.feeMode === 'self_paying' ||
      r.json.feeMode === 'sponsored' ||
      r.json.feeMode === 'exempt'
    )
  }

  const isValidErrorEnvelope = (r: { json: Record<string, unknown>; jsonOk: boolean }) =>
    r.jsonOk &&
    typeof r.json.code === 'string' &&
    r.json.code.length > 0 &&
    typeof r.json.error === 'string' &&
    r.json.error.length > 0

  const VALID_402_CODES = new Set(['FEE_REQUIRED', 'INSUFFICIENT_FEE', 'PAYMENT_REQUIRED'])
  const VALID_422_CODES = new Set(['SIMULATION_FAILED', 'TRANSACTION_REVERTED'])
  const acceptSubmitStatus = (r: { status: number; json: Record<string, unknown>; jsonOk: boolean }) => {
    if (options.expectSyntheticConfirm) {
      // Codex R15 Low #1: Checks labeled "confirmed" MUST require HTTP 200 confirmed receipts.
      return r.status === 200 && isValidSubmitReceipt(r)
    }
    if (r.status === 200 || r.status === 202) {
      return isValidSubmitReceipt(r)
    }
    // Codex R16 Gateway #2: Enforce exact OpenAPI 3.1 status-to-error-code mapping so a generic
    // 402/422 INVALID_REQUEST cannot falsely pass Checks #13/#14/#15 as reaching fee or simulation.
    if (r.status === 402) {
      return isValidErrorEnvelope(r) && VALID_402_CODES.has(String(r.json.code))
    }
    if (r.status === 422) {
      if (!isValidErrorEnvelope(r) || !VALID_422_CODES.has(String(r.json.code))) return false
      // Codex R19 #22: Per gateway-v1.md §5 and OpenAPI 422 schema, `TRANSACTION_REVERTED`
      // MUST carry a valid Base58 Solana transaction signature.
      if (r.json.code === 'TRANSACTION_REVERTED') {
        const sig = r.json.signature
        if (typeof sig !== 'string' || sig.length < 64 || sig.length > 88) return false
        try {
          if (base58Decode(sig, 88).byteLength !== 64) return false
        } catch {
          return false
        }
      }
      return true
    }
    return false
  }

  // Check 13: Firewall-valid Tag 0x14 PRIVATE single + 2-instruction batch
  {
    const single = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId, nf0Fill: 101 })
    const rSingle = await postSubmit({ cluster: options.cluster, ...single })
    const b1 = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId, nf0Fill: 102, outputMask: 0x03 })
    const b2 = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId, nf0Fill: 103, outputMask: 0x03 })
    const rBatch = await postSubmit({ cluster: options.cluster, instructions: [b1, b2] })
    const ok = acceptSubmitStatus(rSingle) && acceptSubmitStatus(rBatch)
    const label13 = options.expectSyntheticConfirm
      ? 'Valid Tag 0x14 PRIVATE single & 2-ix batch confirmed (synthetic RPC)'
      : 'Firewall-valid Tag 0x14 PRIVATE single & 2-ix batch reaches simulation/fee check'
    record(13, label13, ok, `single=${rSingle.status} batch=${rBatch.status}`)
  }

  // Check 14: Firewall-valid Tag 0x14 PUBLIC full exit (SPL + unwrapWsol) with read-only accounts[2]
  {
    const splExit = buildTransactPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      nf0Fill: 104,
      outputMask: 0,
      assetMode: ASSET_MODE_PUBLIC,
      flags: 0,
      publicAmountOut: 1_000_000n,
      relayerFee: 0n,
      feeRecipientB58: deriveAtaB58(safeFeeOwner, WSOL_MINT),
    })
    const unwrapExit = buildTransactPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      nf0Fill: 105,
      outputMask: 0,
      assetMode: ASSET_MODE_PUBLIC,
      flags: WITHDRAW_FLAG_UNWRAP_WSOL,
      publicAmountOut: 1_000_000n,
      relayerFee: 0n,
      feeRecipientB58: safeFeeOwner,
    })
    const rSpl = await postSubmit({ cluster: options.cluster, ...splExit })
    const rUnwrap = await postSubmit({ cluster: options.cluster, ...unwrapExit })
    const ok = acceptSubmitStatus(rSpl) && acceptSubmitStatus(rUnwrap)
    const label14 = options.expectSyntheticConfirm
      ? 'Valid Tag 0x14 PUBLIC full exit (SPL & unwrapWsol, read-only roots) confirmed'
      : 'Firewall-valid Tag 0x14 PUBLIC full exit (SPL & unwrapWsol) reaches simulation/fee check'
    record(14, label14, ok, `spl=${rSpl.status} unwrap=${rUnwrap.status}`)
  }

  // Check 15: Firewall-valid Tag 0x15 ExecViaEscrow (input fee & feeOnOutput)
  {
    const tag6DeniedByPolicy = Array.isArray(allowedTargetPrograms) && allowedTargetPrograms.length === 0
    const exIn = buildExecEscrowPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      shardId: allowedShard,
      nf0Fill: 106,
      targetProgramId: targetProg,
      feeOnOutput: false,
      relayerFee: 0n,
      feeOwnerB58: safeFeeOwner,
    })
    const exOut = buildExecEscrowPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      shardId: allowedShard,
      nf0Fill: 107,
      targetProgramId: targetProg,
      feeOnOutput: true,
      relayerFee: 10_000n,
      feeOwnerB58: safeFeeOwner,
    })
    const r1 = await postSubmit({ cluster: options.cluster, ...exIn })
    const r2 = await postSubmit({ cluster: options.cluster, ...exOut })
    const ok = tag6DeniedByPolicy
      ? r1.status === 400 && r1.json.code === 'FIREWALL_REJECTED' && r2.status === 400 && r2.json.code === 'FIREWALL_REJECTED'
      : acceptSubmitStatus(r1) && acceptSubmitStatus(r2)
    record(
      15,
      tag6DeniedByPolicy
        ? 'Tag 0x15 ExecViaEscrow denied cleanly when ALLOWED_TARGET_PROGRAMS is empty'
        : options.expectSyntheticConfirm
          ? 'Valid Tag 0x15 ExecViaEscrow (input & feeOnOutput) confirmed'
          : 'Firewall-valid Tag 0x15 ExecViaEscrow (input & feeOnOutput) reaches simulation/fee check',
      ok,
      `in=${r1.status} out=${r2.status}`,
    )
  }

  // Check 16: Concurrent duplicate nf0 returns 409 NULLIFIER_IN_FLIGHT with positive integer Retry-After
  {
    const dupPayload = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId, nf0Fill: 108 })
    const [a, b] = await Promise.all([
      postSubmit({ cluster: options.cluster, ...dupPayload }),
      postSubmit({ cluster: options.cluster, ...dupPayload }),
    ])
    const conflict = [a, b].find((r) => r.status === 409 && r.json.code === 'NULLIFIER_IN_FLIGHT')
    const retryHdr = conflict?.headers.get('retry-after') ?? ''
    const retryOk = /^\d+$/.test(retryHdr) && Number(retryHdr) >= 1
    const ok = Boolean(conflict && retryOk)
    record(
      16,
      'Concurrent duplicate nf0 returns 409 NULLIFIER_IN_FLIGHT + Retry-After',
      ok,
      `statuses=${a.status},${b.status} retryAfter=${retryHdr || 'none'}`,
    )
  }

  // Check 17: Corrupted proof returns 422 SIMULATION_FAILED
  {
    const badProof = buildTransactPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      nf0Fill: 109,
      corruptProof: true,
    })
    const r = await postSubmit({ cluster: options.cluster, ...badProof })
    const ok = r.status === 422 && r.json.code === 'SIMULATION_FAILED'
    record(17, 'Corrupted proof returns 422 SIMULATION_FAILED', ok, `status=${r.status} code=${r.json.code}`)
  }

  // Check 18: Premature rollover flag targeting uninitialized next page -> 400 INVALID_PAGE_PDA
  {
    const premature = buildTransactPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      nf0Fill: 110,
      flags: TRANSACT_FLAG_NEXT_BUNDLE, // hasNextBundle pointing to guaranteed non-canonical / uninitialized seq 999,999
      nextBundleSeq: 999_999n,
    })
    const r = await postSubmit({ cluster: options.cluster, ...premature })
    const ok = r.status === 400 && r.json.code === 'INVALID_PAGE_PDA'
    record(18, 'Premature rollover OpenPage returns 400 INVALID_PAGE_PDA', ok, `status=${r.status} code=${r.json.code}`)
  }

  // Check 19: Inflated computeUnitLimit: 1400000 on Tag 0x14 PRIVATE tightly clamped (<= 850_000)
  {
    const payload = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: activeVkId, nf0Fill: 111 })
    const r = await postSubmit({ cluster: options.cluster, ...payload, computeUnitLimit: 1_400_000 })
    const observed = options.inspectLastObservedTx?.() ?? null
    const cuOk =
      observed?.computeUnitLimit !== undefined
        ? observed.computeUnitLimit > 0 && observed.computeUnitLimit <= 850_000
        : true
    const ok = acceptSubmitStatus(r) && cuOk
    record(
      19,
      'Inflated CU on Tag 0x14 PRIVATE clamped (<= 850,000 CU)',
      ok,
      `status=${r.status} observedCu=${observed?.computeUnitLimit ?? 'black-box(accepted; wire check requires mock-RPC inspector)'}`,
    )
  }

  // Check 20: Unaudited Tag 0x15 (ExecViaEscrow) router clamps priorityFeeLamports <= 5,000
  {
    const payload = buildExecEscrowPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      vkId: activeVkId,
      shardId: allowedShard,
      nf0Fill: 112,
      targetProgramId: makeDummyPubkey(177),
    })
    const r = await postSubmit({ cluster: options.cluster, ...payload, priorityFeeLamports: '50000' })
    const observed = options.inspectLastObservedTx?.() ?? null
    const feeOk =
      observed?.priorityFeeLamports !== undefined ? observed.priorityFeeLamports <= 5_000n : true
    const allowedTargetBlocked =
      r.status === 400 && r.json.code === 'FIREWALL_REJECTED'
    const ok = (acceptSubmitStatus(r) || allowedTargetBlocked) && feeOk
    record(
      20,
      'Unaudited Tag 0x15 ExecViaEscrow router clamps priorityFeeLamports <= 5,000',
      ok,
      `status=${r.status} code=${String(r.json.code ?? '')} observedPriority=${observed?.priorityFeeLamports?.toString() ?? 'black-box(accepted; wire check requires mock-RPC inspector)'}`,
    )
  }

  // Check 21: CORS preflight OPTIONS returns 204 with allow/expose headers & methods
  {
    const res = await safeFetch(`${baseUrl}/v1/relay/submit`, { method: 'OPTIONS' })
    const allow = (res.headers.get('access-control-allow-headers') ?? '').toLowerCase()
    const methods = (res.headers.get('access-control-allow-methods') ?? '').toUpperCase()
    const expose = (res.headers.get('access-control-expose-headers') ?? '').toLowerCase()
    const holdingsHeaderOk = !holdingsGate || allow.includes('x-audren-holdings-proof')
    const ok =
      res.status === 204 &&
      methods.includes('GET') &&
      methods.includes('POST') &&
      methods.includes('OPTIONS') &&
      allow.includes('content-type') &&
      allow.includes('authorization') &&
      allow.includes('x-api-key') &&
      holdingsHeaderOk &&
      expose.includes('retry-after') &&
      expose.includes('www-authenticate') &&
      expose.includes('payment-required') &&
      expose.includes('payment-response') &&
      expose.includes('x-audren-holdings-challenge')
    record(
      21,
      'OPTIONS CORS preflight returns 204 with auth, holdings & expose headers',
      ok,
      `status=${res.status} allow=${allow} expose=${expose}`,
    )
  }

  // Check 22: Operator-private GET /v1/stats and POST /v1/admin/refill hidden (404) or admin-gated (401 + WWW-Authenticate)
  {
    const resStats = await safeFetch(`${baseUrl}/v1/stats`)
    const resRefill = await safeFetch(`${baseUrl}/v1/admin/refill`, { method: 'POST' })
    const statsOk =
      resStats.status === 404 ||
      (resStats.status === 401 && Boolean(resStats.headers.get('www-authenticate')))
    const refillOk =
      resRefill.status === 404 ||
      (resRefill.status === 401 && Boolean(resRefill.headers.get('www-authenticate')))
    record(
      22,
      'Operator endpoints (/v1/stats & /v1/admin/refill) hidden (404) or admin-gated (401)',
      statsOk && refillOk,
      `stats=${resStats.status} refill=${resRefill.status}`,
    )
  }

  // Check 23: Auth & Mode 3 Holdings Gate enforcement
  {
    let authCheckOk = true
    const parts: string[] = []
    if (authRequired) {
      const r = await postSubmit({ cluster: options.cluster }, false)
      const okUnauth =
        r.status === 401 && r.json.code === 'AUTH_REQUIRED' && Boolean(r.headers.get('www-authenticate'))
      authCheckOk = authCheckOk && okUnauth
      parts.push(`unauth=${r.status}/${r.json.code}`)
    } else if (authMode !== 'none') {
      const badHdr: Record<string, string> =
        authMode === 'jwt'
          ? { authorization: 'Bearer invalid.jwt.token' }
          : { 'x-api-key': 'invalid-conformance-probe-key' }
      const r = await postSubmit({ cluster: options.cluster }, false, badHdr)
      const okBad =
        r.status === 401 && r.json.code === 'AUTH_REQUIRED' && Boolean(r.headers.get('www-authenticate'))
      authCheckOk = authCheckOk && okBad
      parts.push(`badAuth=${r.status}/${r.json.code}`)
    } else {
      parts.push('auth.required=false')
    }

    if (holdingsGate) {
      const chalHeaderLower = BALANCE_PROOF_CHALLENGE_HTTP_HEADER.toLowerCase()
      const malformedRes = await postSubmit(
        { cluster: options.cluster },
        false,
        {
          ...authHeaders,
          [BALANCE_PROOF_HTTP_HEADER.toLowerCase()]: 'not-a-valid-holdings-proof',
        },
      )
      const malformedChal = malformedRes.headers.get(chalHeaderLower) ?? ''
      const malformedOk =
        malformedRes.status === 403 &&
        malformedRes.json.code === 'INVALID_HOLDINGS_PROOF' &&
        (holdingsGate.challengeBucketSec === null || /^[0-9a-f]{64}$/.test(malformedChal))
      authCheckOk = authCheckOk && malformedOk
      parts.push(`badHoldings=${malformedRes.status}/${malformedRes.json.code}`)

      if (holdingsGate.mode === 'require_proof') {
        const missingRes = await postSubmit({ cluster: options.cluster }, false, authHeaders)
        const missingChal = missingRes.headers.get(chalHeaderLower) ?? ''
        const missingOk =
          missingRes.status === 403 &&
          missingRes.json.code === 'HOLDINGS_PROOF_REQUIRED' &&
          (holdingsGate.challengeBucketSec === null || /^[0-9a-f]{64}$/.test(missingChal))
        authCheckOk = authCheckOk && missingOk
        parts.push(`missingHoldings=${missingRes.status}/${missingRes.json.code}`)
      }
    }
    record(
      23,
      holdingsGate
        ? 'Auth & Mode 3 holdingsGate enforcement (401/403 + challenge)'
        : authRequired
          ? 'AUTH_REQUIRED enforces 401 + WWW-Authenticate'
          : 'Auth mode advertised cleanly (open/optional)',
      authCheckOk,
      parts.join(' '),
    )
  }

  // Check 24: Fee quote & opaque 403 POLICY_DENIED screening
  let screeningStatus: 'verified' | 'disabled' | 'unverified' = screeningEnabled ? 'unverified' : 'disabled'
  {
    let quoteOk = true
    let detail = ''
    if (capabilities.includes('fee-quote')) {
      const candidateMints = Array.from(
        new Set([...(acceptedFeeMints.length > 0 ? acceptedFeeMints : [WSOL_MINT]), WSOL_MINT]),
      )
      const probeAmount = '1000000000000000'
      const pickOpQuote = async (
        pathForMint: (mint: string) => string,
      ): Promise<{ mint: string; res: Response; json: Record<string, unknown>; sawNon429: boolean }> => {
        let first: { mint: string; res: Response; json: Record<string, unknown> } | null = null
        let sawNon429 = false
        for (const m of candidateMints) {
          const res = await safeFetch(pathForMint(m), { headers: submitAuthHeaders }, hasCredentials)
          const json = await readJsonObject(res)
          if (res.status !== 429) sawNon429 = true
          if (!first) first = { mint: m, res, json }
          if (res.status === 200) return { mint: m, res, json, sawNon429 }
          if (res.status !== 402 || json.code !== 'FEE_REQUIRED') {
            return { mint: m, res, json, sawNon429 }
          }
        }
        return { ...first!, sawNon429 }
      }
      const qTransferPick = await pickOpQuote((m) => `${baseUrl}/v1/fee-quote?op=transfer&mint=${m}`)
      const qTransfer = qTransferPick.res
      const qtJson = qTransferPick.json
      const qTransferWithAmt = await safeFetch(
        `${baseUrl}/v1/fee-quote?op=transfer&mint=${qTransferPick.mint}&amount=999000000000`,
        { headers: submitAuthHeaders },
        hasCredentials,
      )
      const qtAmtJson = await readJsonObject(qTransferWithAmt)
      const qWithdrawPick = await pickOpQuote(
        (m) => `${baseUrl}/v1/fee-quote?op=withdraw&mint=${m}&amount=${probeAmount}`,
      )
      const qWithdraw = qWithdrawPick.res
      const qwJson = qWithdrawPick.json
      const qSwapPick = await pickOpQuote(
        (m) =>
          `${baseUrl}/v1/fee-quote?op=exec_escrow&mint=${m}&amount=${probeAmount}&targetProgramId=${targetProg}`,
      )
      const qSwap = qSwapPick.res
      const qsJson = qSwapPick.json
      const qBadOp = await safeFetch(`${baseUrl}/v1/fee-quote?op=invalid_op`, {
        headers: submitAuthHeaders,
      }, hasCredentials)
      const qBadJson = await readJsonObject(qBadOp)
      const hasRequiredQuoteFields = (
        j: Record<string, unknown>,
        expectedOp: 'transfer' | 'withdraw' | 'exec_escrow',
        reqAmt: bigint | null,
        expectedMint: string | null,
      ) => {
        if (!isPlainObj(j)) return false
        if (
          j.ok !== true ||
          j.cluster !== options.cluster ||
          j.op !== expectedOp ||
          !('relayerPubkey' in j) ||
          (j.relayerPubkey !== null && !isValidPubkeyStr(j.relayerPubkey)) ||
          !('feeOwner' in j) ||
          (j.feeOwner !== null && !isValidPubkeyStr(j.feeOwner)) ||
          (j.billingMode !== 'self_paying' && j.billingMode !== 'sponsored') ||
          (j.feeSide !== 'in' && j.feeSide !== 'out' && j.feeSide !== 'shielded_cm2') ||
          !isValidPubkeyStr(j.feeMint) ||
          (expectedMint !== null && j.feeMint !== expectedMint) ||
          !('feeTokenProgram' in j) ||
          (j.feeTokenProgram !== null && !isValidPubkeyStr(j.feeTokenProgram)) ||
          typeof j.feeDecimals !== 'number' ||
          !Number.isInteger(j.feeDecimals) ||
          j.feeDecimals < 0 ||
          j.feeDecimals > 255 ||
          !('feeRecipient' in j) ||
          (j.feeRecipient !== null && !isValidPubkeyStr(j.feeRecipient)) ||
          !('feeShieldedAddress' in j) ||
          (j.feeShieldedAddress !== null &&
            (typeof j.feeShieldedAddress !== 'string' || !isValidAudrenAddress(j.feeShieldedAddress))) ||
          typeof j.feeRecipientExists !== 'boolean' ||
          typeof j.needsFeeAtaSetup !== 'boolean' ||
          typeof j.relayerFee !== 'string' ||
          !/^(0|[1-9]\d*)$/.test(j.relayerFee) ||
          BigInt(j.relayerFee) > 0xffff_ffff_ffff_ffffn ||
          typeof j.minFlatFeeUnits !== 'string' ||
          !/^(0|[1-9]\d*)$/.test(j.minFlatFeeUnits) ||
          BigInt(j.minFlatFeeUnits) > 0xffff_ffff_ffff_ffffn ||
          typeof j.feeBps !== 'number' ||
          !Number.isInteger(j.feeBps) ||
          j.feeBps < 0 ||
          j.feeBps > 10_000 ||
          !('maxFeeBps' in j) ||
          (j.maxFeeBps !== null &&
            (typeof j.maxFeeBps !== 'number' ||
              !Number.isInteger(j.maxFeeBps) ||
              j.maxFeeBps < 0 ||
              j.maxFeeBps > 10_000)) ||
          (typeof j.maxFeeBps === 'number' && j.feeBps > j.maxFeeBps) ||
          typeof j.estimatedRelayCostLamports !== 'string' ||
          !/^(0|[1-9]\d*)$/.test(j.estimatedRelayCostLamports) ||
          BigInt(j.estimatedRelayCostLamports) > 0xffff_ffff_ffff_ffffn ||
          !('estimatedRelayCostUsd' in j) ||
          (j.estimatedRelayCostUsd !== null &&
            (typeof j.estimatedRelayCostUsd !== 'number' ||
              !Number.isFinite(j.estimatedRelayCostUsd) ||
              j.estimatedRelayCostUsd < 0)) ||
          typeof j.validUntilUnix !== 'number' ||
          !Number.isSafeInteger(j.validUntilUnix) ||
          j.validUntilUnix <= 0 ||
          typeof j.reason !== 'string'
        ) {
          return false
        }
        if (
          j.billingMode === 'self_paying' &&
          j.feeSide === 'shielded_cm2' &&
          BigInt(j.relayerFee) > 0n &&
          j.feeShieldedAddress === null
        ) {
          return false
        }
        if ('feeMintTransferFee' in j && j.feeMintTransferFee !== null) {
          const tf = j.feeMintTransferFee as Record<string, unknown>
          if (
            !tf ||
            typeof tf !== 'object' ||
            Array.isArray(tf) ||
            typeof tf.bps !== 'number' ||
            !Number.isInteger(tf.bps) ||
            tf.bps < 0 ||
            tf.bps > 10_000 ||
            typeof tf.maxFee !== 'string' ||
            !/^(0|[1-9]\d*)$/.test(tf.maxFee) ||
            BigInt(tf.maxFee) > 0xffff_ffff_ffff_ffffn
          ) {
            return false
          }
        }
        if (expectedOp !== 'transfer' && reqAmt !== null && reqAmt > 0n) {
          const feeUnits = BigInt(j.relayerFee)
          if (feeUnits >= reqAmt) return false
          if (
            typeof j.maxFeeBps === 'number' &&
            feeUnits * 10_000n > reqAmt * BigInt(j.maxFeeBps)
          ) {
            return false
          }
        }
        return true
      }
      const probeAmtBig = BigInt(probeAmount)
      const transferRequiresFvk =
        !relayerShieldedAddress &&
        (feeModel === 'onchain' || (feeModel === 'hybrid' && !allowPublicOnboardingSubsidy))
      const hasAuthCredentials = Object.keys(submitAuthHeaders).length > 0
      const isValidQuotaExhausted429 = (res: Response, body: Record<string, unknown>): boolean => {
        if (res.status !== 429 || body.code !== 'RATE_LIMITED') return false
        const retryHdr = res.headers.get('retry-after')?.trim() ?? ''
        return /^[1-9]\d*$/.test(retryHdr)
      }
      const allowSponsoredQuota429 = feeModel === 'free'
      // Codex R8 #15: In hybrid mode with public onboarding enabled, an unpriced private transfer
      // (either no RELAYER_FVK_JSON or withdrawal-only pricing where transfer has no payable floor)
      // legitimately returns `429 RATE_LIMITED` + `Retry-After` when onboarding quota is exhausted.
      const transferQuota429 =
        (allowSponsoredQuota429 || (feeModel === 'hybrid' && allowPublicOnboardingSubsidy)) &&
        isValidQuotaExhausted429(qTransfer, qtJson) &&
        isValidQuotaExhausted429(qTransferWithAmt, qtAmtJson)
      // Codex R4 L9: require feeBps === 0 on BOTH amount-free AND amount-bearing private-transfer
      // quotes, plus equality across every amount-independent pricing field.
      const transferValid200 =
        qTransfer.status === 200 &&
        qTransferWithAmt.status === 200 &&
        hasRequiredQuoteFields(qtJson, 'transfer', null, qTransferPick.mint) &&
        hasRequiredQuoteFields(qtAmtJson, 'transfer', null, qTransferPick.mint) &&
        qtJson.billingMode === qtAmtJson.billingMode &&
        qtJson.relayerFee === qtAmtJson.relayerFee &&
        qtJson.minFlatFeeUnits === qtAmtJson.minFlatFeeUnits &&
        qtJson.maxFeeBps === qtAmtJson.maxFeeBps &&
        qtJson.feeBps === 0 &&
        qtAmtJson.feeBps === 0
      const transferFeeReq402 =
        qTransfer.status === 402 &&
        qTransferWithAmt.status === 402 &&
        qtJson.code === 'FEE_REQUIRED' &&
        qtAmtJson.code === 'FEE_REQUIRED'
      const transferPrivacyOk = transferRequiresFvk
        ? transferFeeReq402 ||
          (hasAuthCredentials &&
            transferValid200 &&
            qtJson.billingMode === 'sponsored' &&
            qtJson.relayerFee === '0')
        : transferValid200 ||
          transferQuota429 ||
          ((feeModel === 'onchain' || (feeModel === 'hybrid' && !allowPublicOnboardingSubsidy)) &&
            transferFeeReq402)
      // Codex M14 + Codex R6 L1: Never allow 429 RATE_LIMITED to satisfy withdraw/exec_escrow on
      // self-paying (`onchain`/`hybrid`) gateways, require at least one positive 200 quote overall,
      // and allow documented 402 FEE_REQUIRED when a per-op schedule intentionally prices only a
      // subset of operations (e.g. withdraw-only non-WSOL mint).
      const isPerOpUnpriced402 = (res: Response, body: Record<string, unknown>): boolean =>
        (feeModel === 'onchain' || feeModel === 'hybrid') &&
        res.status === 402 &&
        body.code === 'FEE_REQUIRED'
      const withdrawOk =
        (qWithdraw.status === 200 && hasRequiredQuoteFields(qwJson, 'withdraw', probeAmtBig, qWithdrawPick.mint)) ||
        (allowSponsoredQuota429 && isValidQuotaExhausted429(qWithdraw, qwJson)) ||
        isPerOpUnpriced402(qWithdraw, qwJson)
      const swapDenyAll = Array.isArray(allowedTargetPrograms) && allowedTargetPrograms.length === 0
      const swapOk =
        (swapDenyAll && qSwap.status === 403 && qsJson.code === 'POLICY_DENIED') ||
        (!swapDenyAll &&
          ((qSwap.status === 200 && hasRequiredQuoteFields(qsJson, 'exec_escrow', probeAmtBig, qSwapPick.mint)) ||
            (allowSponsoredQuota429 && isValidQuotaExhausted429(qSwap, qsJson)) ||
            isPerOpUnpriced402(qSwap, qsJson)))
      const observedAnyValid200 =
        transferValid200 ||
        (qWithdraw.status === 200 && hasRequiredQuoteFields(qwJson, 'withdraw', probeAmtBig, qWithdrawPick.mint)) ||
        (qSwap.status === 200 && hasRequiredQuoteFields(qsJson, 'exec_escrow', probeAmtBig, qSwapPick.mint))
      const observedAnyHttp200 =
        qTransfer.status === 200 ||
        qTransferWithAmt.status === 200 ||
        qWithdraw.status === 200 ||
        qSwap.status === 200
      quoteOk =
        observedAnyValid200 &&
        transferPrivacyOk &&
        withdrawOk &&
        swapOk &&
        qBadOp.status === 400 &&
        qBadJson.code === 'INVALID_REQUEST'
      const mintSummary =
        qTransferPick.mint === qWithdrawPick.mint && qWithdrawPick.mint === qSwapPick.mint
          ? `mint=${qTransferPick.mint.slice(0, 6)}...`
          : `mints=${qTransferPick.mint.slice(0, 6)}/${qWithdrawPick.mint.slice(0, 6)}/${qSwapPick.mint.slice(0, 6)}`
      // Codex R18 #24: Only report "all quotes rate-limited" when every probe AND every tried
      // candidate mint returned 429; accurately distinguish partial/mixed 200 outcomes.
      const allRateLimited =
        !observedAnyHttp200 &&
        !qTransferPick.sawNon429 &&
        !qWithdrawPick.sawNon429 &&
        !qSwapPick.sawNon429 &&
        [qTransfer.status, qTransferWithAmt.status, qWithdraw.status, qSwap.status].every((s) => s === 429)
      // Codex R19 #24 / Claude R19 #10: Always report transferWithAmt status and enumerate every
      // failing probe/clause when `!quoteOk` so a failure never prints an identical pass diagnostic.
      const failReasons: string[] = []
      if (!transferPrivacyOk) failReasons.push(`transfer(${qTransfer.status}/${qTransferWithAmt.status})`)
      if (!withdrawOk) failReasons.push(`withdraw(${qWithdraw.status})`)
      if (!swapOk) failReasons.push(`swap(${qSwap.status})`)
      if (!(qBadOp.status === 400 && qBadJson.code === 'INVALID_REQUEST')) {
        failReasons.push(`badOp(${qBadOp.status}/${String(qBadJson.code ?? 'none')})`)
      }
      detail = `quote=${qTransfer.status}(amt:${qTransferWithAmt.status})/${qWithdraw.status}/${qSwap.status} badOp=${qBadOp.status} ${mintSummary}${
        allRateLimited
          ? ' (all quotes rate-limited — re-run from fresh IP or with auth)'
          : !observedAnyHttp200
            ? ' (no valid 200 fee quote observed)'
            : !observedAnyValid200
              ? ` (partial/invalid 200 quote observed; transferWithAmt=${qTransferWithAmt.status})`
              : failReasons.length > 0
                ? ` (failed: ${failReasons.join(', ')})`
                : ''
      }`
    } else {
      detail = 'fee-quote not advertised'
    }

    let screenOk = true
    let screenState:
      | 'disabled'
      | 'verified'
      | 'unverified_no_fixture'
      | 'unverified_pre_sim'
      | 'unverified_opaque_denial'
      | 'unverified_inconclusive'
      | 'failed' = screeningEnabled ? 'unverified_no_fixture' : 'disabled'
    if (screeningEnabled && (options.testBlockedPayload || options.testBlockedAddress)) {
      const blockedPayload =
        options.testBlockedPayload ??
        buildTransactPayload({
          payerB58: safePayer,
          programId: safeProg,
          poolId,
          vkId: activeVkId,
          nf0Fill: 115,
          outputMask: 0,
          assetMode: ASSET_MODE_PUBLIC,
          flags: WITHDRAW_FLAG_UNWRAP_WSOL,
          publicAmountOut: 1_000_000n,
          recipientAccountB58: options.testBlockedAddress,
        })
      const r = await postSubmit({ cluster: options.cluster, ...blockedPayload })
      const rawBody = JSON.stringify(r.json)
      const opaque403 =
        r.status === 403 &&
        r.json.code === 'POLICY_DENIED' &&
        (!options.testBlockedAddress || !rawBody.includes(options.testBlockedAddress))
      if (opaque403) {
        // Differentiate address screening from an unrelated blanket 403 POLICY_DENIED hook
        // by probing an identical payload with an unblocked control recipient.
        const controlRecipient =
          makeDummyPubkey(116) === options.testBlockedAddress
            ? makeDummyPubkey(117)
            : makeDummyPubkey(116)
        const ctrlPayload =
          options.testControlPayload ??
          buildTransactPayload({
            payerB58: safePayer,
            programId: safeProg,
            poolId,
            vkId: activeVkId,
            nf0Fill: 116,
            outputMask: 0,
            assetMode: ASSET_MODE_PUBLIC,
            flags: WITHDRAW_FLAG_UNWRAP_WSOL,
            publicAmountOut: 1_000_000n,
            recipientAccountB58: controlRecipient,
          })
        const ctrl = await postSubmit({ cluster: options.cluster, ...ctrlPayload })
        if (ctrl.status === 403 && ctrl.json.code === 'POLICY_DENIED') {
          screenOk = false
          screenState = 'unverified_opaque_denial'
          detail += ` screen=failed(blanket 403/POLICY_DENIED matched unblocked control too)`
        } else if (ctrl.status === 200 || ctrl.status === 202) {
          // Codex R11 #13 + R15 #4: Reuse shared `isValidSubmitReceipt` so HTTP 202 `slot: -1`,
          // non-zero `openedPagesCount` on replays, and any malformed receipt fields fail uniformly,
          // and reject `idempotentReplay: true` since replays bypass current screening hooks.
          if ((ctrl.json as Record<string, unknown>).idempotentReplay === true) {
            screenOk = false
            screenState = 'unverified_inconclusive'
            detail += ` screen=failed(control ${ctrl.status} returned idempotentReplay receipt; cannot certify current screening policy)`
          } else if (isValidSubmitReceipt(ctrl)) {
            screenOk = true
            screenState = 'verified'
            detail += ` screen=verified(403/POLICY_DENIED vs control ${ctrl.status}/${String(ctrl.json.status ?? 'ok')})`
          } else {
            screenOk = false
            screenState = 'unverified_inconclusive'
            detail += ` screen=failed(control ${ctrl.status} returned non-conforming non-receipt payload)`
          }
        } else {
          screenOk = false
          screenState = 'unverified_inconclusive'
          detail += ` screen=failed(control ${ctrl.status}/${String(ctrl.json.code ?? 'error')} did not reach broadcast)`
        }
      } else if (r.status === 422) {
        screenOk = false
        screenState = 'unverified_pre_sim'
        detail += ` screen=failed(422/${String(r.json.code ?? 'SIMULATION_FAILED')} before post-sim screening; fixture did not prove screening)`
      } else {
        screenOk = false
        screenState = 'failed'
        detail += ` screen=failed(${r.status}/${String(r.json.code ?? '')})`
      }
    } else if (screeningEnabled) {
      detail += ' screen=unverified(no --test-blocked-address fixture)'
    }
    screeningStatus =
      screenState === 'verified'
        ? 'verified'
        : screenState === 'disabled'
          ? 'disabled'
          : 'unverified'
    const check24Label =
      screenState === 'verified'
        ? 'Fee quote schema, transfer privacy & opaque 403 POLICY_DENIED screening'
        : screenState === 'disabled'
          ? 'Fee quote schema & transfer privacy (screening disabled)'
          : 'Fee quote schema & transfer privacy (screening unverified)'
    record(24, check24Label, quoteOk && screenOk, detail)
  }

  const passed = results.filter((r) => r.passed).length
  return {
    url: baseUrl,
    cluster: options.cluster,
    passed,
    total: results.length,
    screeningStatus,
    results,
  }
}

async function main() {
  const args = process.argv.slice(2)
  let url = ''
  let cluster: 'mainnet' | 'devnet' = 'devnet'
  let apiKey: string | undefined
  let bearerToken: string | undefined
  let holdingsProof: string | undefined
  let testBlockedAddress: string | undefined
  let testBlockedPayloadPath: string | undefined
  let testControlPayloadPath: string | undefined
  let jsonOutput = false
  const usage =
    'Usage: audren-gateway-conformance --url <https://...> [--cluster devnet|mainnet] [--api-key <key>] [--bearer <jwt>] [--holdings-proof <header>] [--test-blocked-address <pubkey>] [--test-blocked-payload <json-file> --test-control-payload <json-file>] [--json]'

  const requireArg = (flag: string, idx: number): string => {
    const v = args[idx + 1]
    if (!v || v.startsWith('--')) {
      console.error(`Missing value for ${flag}\n${usage}`)
      process.exit(1)
    }
    return v
  }

  for (let i = 0; i < args.length; i++) {
    const a = args[i]
    if (a === '--help' || a === '-h') {
      console.log(usage)
      console.log('\nRuns all 24 Audren Gateway v1 (audren-gateway/v1) conformance checks against a live gateway URL.')
      process.exit(0)
    }
    if (a === '--url') {
      url = requireArg('--url', i)
      i++
    } else if (a === '--cluster') {
      const c = requireArg('--cluster', i).trim().toLowerCase()
      if (c !== 'mainnet' && c !== 'devnet') {
        console.error(`Invalid --cluster "${c}" (expected "mainnet" or "devnet")\n${usage}`)
        process.exit(1)
      }
      cluster = c
      i++
    } else if (a === '--api-key') {
      apiKey = requireArg('--api-key', i)
      i++
    } else if (a === '--bearer') {
      bearerToken = requireArg('--bearer', i)
      i++
    } else if (a === '--holdings-proof') {
      holdingsProof = requireArg('--holdings-proof', i)
      i++
    } else if (a === '--test-blocked-address') {
      testBlockedAddress = requireArg('--test-blocked-address', i)
      i++
    } else if (a === '--test-blocked-payload') {
      testBlockedPayloadPath = requireArg('--test-blocked-payload', i)
      i++
    } else if (a === '--test-control-payload') {
      testControlPayloadPath = requireArg('--test-control-payload', i)
      i++
    } else if (a === '--json') {
      jsonOutput = true
    } else {
      console.error(`Unknown argument: ${a}\n${usage}`)
      process.exit(1)
    }
  }

  if (!url) {
    console.error(usage)
    process.exit(1)
  }

  if (Boolean(testBlockedPayloadPath) !== Boolean(testControlPayloadPath)) {
    console.error('--test-blocked-payload and --test-control-payload must be supplied together\n' + usage)
    process.exit(1)
  }
  const testBlockedPayload = testBlockedPayloadPath
    ? (JSON.parse(readFileSync(testBlockedPayloadPath, 'utf8')) as Record<string, unknown>)
    : undefined
  const testControlPayload = testControlPayloadPath
    ? (JSON.parse(readFileSync(testControlPayloadPath, 'utf8')) as Record<string, unknown>)
    : undefined

  const report = await runConformanceSuite({
    url,
    cluster,
    apiKey,
    bearerToken,
    holdingsProof,
    testBlockedAddress,
    testBlockedPayload,
    testControlPayload,
  })

  if (jsonOutput) {
    console.log(JSON.stringify(report, null, 2))
  } else {
    console.log(`\nAudren Gateway v1 Conformance (${report.url} · ${report.cluster})`)
    console.log('='.repeat(72))
    for (const r of report.results) {
      const badge = r.passed ? 'PASS' : 'FAIL'
      console.log(`[${badge}] #${String(r.id).padStart(2, '0')} ${r.name} — ${r.detail}`)
    }
    console.log('='.repeat(72))
    console.log(`Result: ${report.passed}/${report.total} checks passed (address screening: ${report.screeningStatus}).\n`)
  }

  if (report.passed !== report.total) {
    process.exit(1)
  }
}

function isDirectEntrypoint(): boolean {
  if (!process.argv[1]) return false
  try {
    return realpathSync(fileURLToPath(import.meta.url)) === realpathSync(process.argv[1])
  } catch {
    return fileURLToPath(import.meta.url) === process.argv[1]
  }
}

if (isDirectEntrypoint()) {
  main().catch((err) => {
    console.error(err)
    process.exit(1)
  })
}
