#!/usr/bin/env node
import { realpathSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_PROGRAM_ID,
  CLASSIC_TOKEN_PROGRAM_ID,
  ELGAMAL_REGISTRY_PROGRAM_ID,
  EXEC_FLAG_FEE_ON_OUTPUT,
  MEMO_ENTRY_WIRE_LEN,
  SYSTEM_PROGRAM_ID,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  TAG_INIT_LANE,
  TAG_INIT_POOL,
  TAG_INIT_ROOT_HISTORY,
  TAG_OPEN_PAGE,
  TAG_SET_PAUSED,
  TAG_TRANSACT,
  TAG_UPDATE_POOL,
  WITHDRAW_FLAG_UNWRAP_WSOL,
  WSOL_MINT,
  base58Decode,
  base58Encode,
  deriveAssociatedTokenAddressSync,
  deriveEscrowPdaSync,
  deriveLanePdaSync,
  deriveLaneRentVaultPdaSync,
  deriveMemoPdaSync,
  deriveNfPagePdaSync,
  deriveNullifierPdaSync,
  derivePoolPdaSync,
  deriveRootsPdaSync,
  deriveSubrootPdaSync,
  deriveSubtreePdaSync,
  deriveUnwrapPdaSync,
  deriveVaultAuthPdaSync,
} from '@audren-xyz/sdk'

const JUPITER_V6_PROGRAM_ID = 'JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4'
const USDC_MINT = 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v'

export interface ConformanceOptions {
  url: string
  cluster: 'mainnet' | 'devnet'
  apiKey?: string
  bearerToken?: string
  testBlockedAddress?: string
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
  results: CheckResult[]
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
  outLaneId?: number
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
  nextSubSeq?: bigint
}) {
  const outLaneId = params.outLaneId ?? 0
  const outputMask = params.outputMask ?? 0x03
  const assetMode = params.assetMode ?? ASSET_MODE_PRIVATE
  const flags = params.flags ?? 0
  const outputCount = (outputMask & 1) + ((outputMask >> 1) & 1) + ((outputMask >> 2) & 1)
  const ixData = new Uint8Array(380 + outputCount * MEMO_ENTRY_WIRE_LEN)
  const dv = new DataView(ixData.buffer)
  ixData[0] = TAG_TRANSACT
  dv.setUint32(1, params.poolId, true)
  ixData[5] = params.vkId ?? 0
  ixData[6] = outLaneId
  ixData[7] = outputMask
  ixData[8] = assetMode
  ixData[9] = flags
  ixData[10] = params.rootRingKind ?? 0
  ixData[11] = params.rootRingIdx ?? 0
  if (params.corruptProof) {
    // Magic sentinel in Groth16 proof bytes [12..204]
    ixData.set(new TextEncoder().encode('CORRUPT_PROOF'), 12)
  }
  const nf0 = new Uint8Array(32).fill(params.nf0Fill ?? 11)
  const nf1 = params.nf1Fill ? new Uint8Array(32).fill(params.nf1Fill) : new Uint8Array(32)
  ixData.set(nf0, 204)
  ixData.set(nf1, 236)
  dv.setBigUint64(364, params.publicAmountOut ?? 0n, true)
  dv.setBigUint64(372, params.relayerFee ?? 0n, true)

  const poolPda = derivePoolPdaSync(params.poolId, params.programId).address
  const rootsPda = deriveRootsPdaSync(params.poolId, params.programId).address
  const nf0Pda = deriveNullifierPdaSync(params.poolId, nf0, params.programId).address
  const nf1Pda = params.nf1Fill
    ? deriveNullifierPdaSync(params.poolId, nf1, params.programId).address
    : SYSTEM_PROGRAM_ID
  const lanePda = deriveLanePdaSync(params.poolId, outLaneId, params.programId).address
  const vaultRentPda = deriveLaneRentVaultPdaSync(params.poolId, outLaneId, params.programId).address
  const subPda = deriveSubtreePdaSync(params.poolId, outLaneId, 0n, params.programId).address
  const srPda = deriveSubrootPdaSync(params.poolId, outLaneId, 0n, params.programId).address
  const memoPda = deriveMemoPdaSync(params.poolId, outLaneId, 0n, params.programId).address
  const nfPagePda = deriveNfPagePdaSync(params.poolId, outLaneId, 0n, params.programId).address

  const accounts = [
    { pubkey: params.payerB58, isSigner: true, isWritable: true },
    { pubkey: poolPda, isSigner: false, isWritable: false },
    { pubkey: rootsPda, isSigner: false, isWritable: outputMask !== 0 },
    { pubkey: nf0Pda, isSigner: false, isWritable: true },
    { pubkey: nf1Pda, isSigner: false, isWritable: Boolean(params.nf1Fill) },
    { pubkey: lanePda, isSigner: false, isWritable: true },
    { pubkey: vaultRentPda, isSigner: false, isWritable: true },
    { pubkey: subPda, isSigner: false, isWritable: true },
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
    )
    if (unwrapWsol) {
      accounts.push({
        pubkey: deriveUnwrapPdaSync(params.poolId, nf0, params.programId).address,
        isSigner: false,
        isWritable: true,
      })
    }
  }

  if ((flags & 0x01) !== 0) {
    accounts.push({
      pubkey: deriveSubtreePdaSync(params.poolId, outLaneId, params.nextSubSeq ?? 1n, params.programId).address,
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
  nf0Fill?: number
  feeOnOutput?: boolean
  relayerFee?: bigint
  feeOwnerB58?: string
  targetProgramId?: string
  routerAccounts?: Array<{ pubkey: string; isSigner: boolean; isWritable: boolean }>
}) {
  const outLaneId = 0
  const shardId = 0
  const changeMask = 0x01
  const routerIx = new Uint8Array([1, 2, 3, 4])
  const ixData = new Uint8Array(560 + routerIx.length + MEMO_ENTRY_WIRE_LEN)
  const dv = new DataView(ixData.buffer)
  ixData[0] = TAG_EXEC_VIA_ESCROW
  dv.setUint32(1, params.poolId, true)
  ixData[5] = 0
  ixData[6] = outLaneId
  ixData[7] = shardId
  ixData[8] = changeMask
  ixData[9] = params.feeOnOutput ? EXEC_FLAG_FEE_ON_OUTPUT : 0
  ixData[10] = 0
  ixData[11] = 0
  const nf0 = new Uint8Array(32).fill(params.nf0Fill ?? 51)
  ixData.set(nf0, 204)
  dv.setBigUint64(364, 1_000_000n, true)
  dv.setBigUint64(372, 900_000n, true)
  dv.setBigUint64(380, params.relayerFee ?? 0n, true)
  ixData.set(new Uint8Array(32).fill(9), 420)
  dv.setUint16(558, routerIx.length, true)
  ixData.set(routerIx, 560)

  const vaultAuth = deriveVaultAuthPdaSync(params.poolId, params.programId).address
  const escrow = deriveEscrowPdaSync(params.poolId, shardId, params.programId).address
  const feeOwner = params.feeOwnerB58 ?? params.payerB58

  const accounts = [
    { pubkey: params.payerB58, isSigner: true, isWritable: true },
    { pubkey: derivePoolPdaSync(params.poolId, params.programId).address, isSigner: false, isWritable: false },
    { pubkey: deriveRootsPdaSync(params.poolId, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveNullifierPdaSync(params.poolId, nf0, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: deriveLanePdaSync(params.poolId, outLaneId, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveLaneRentVaultPdaSync(params.poolId, outLaneId, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveSubtreePdaSync(params.poolId, outLaneId, 0n, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveSubrootPdaSync(params.poolId, outLaneId, 0n, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveMemoPdaSync(params.poolId, outLaneId, 0n, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: deriveNfPagePdaSync(params.poolId, outLaneId, 0n, params.programId).address, isSigner: false, isWritable: true },
    { pubkey: escrow, isSigner: false, isWritable: true },
    { pubkey: params.targetProgramId ?? JUPITER_V6_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: SYSTEM_PROGRAM_ID, isSigner: false, isWritable: false },
    { pubkey: vaultAuth, isSigner: false, isWritable: false },
    { pubkey: WSOL_MINT, isSigner: false, isWritable: false },
    { pubkey: deriveAtaB58(vaultAuth, WSOL_MINT), isSigner: false, isWritable: true },
    { pubkey: deriveAtaB58(escrow, WSOL_MINT), isSigner: false, isWritable: true },
    { pubkey: CLASSIC_TOKEN_PROGRAM_ID, isSigner: false, isWritable: false },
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
  const authHeaders: Record<string, string> = {}
  if (options.apiKey) authHeaders['x-api-key'] = options.apiKey
  if (options.bearerToken) authHeaders.authorization = `Bearer ${options.bearerToken}`

  const postSubmit = async (body: unknown, includeAuth = true) => {
    const res = await fetch(`${baseUrl}/v1/relay/submit`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        ...(includeAuth ? authHeaders : {}),
      },
      body: typeof body === 'string' ? body : JSON.stringify(body),
    })
    let json: Record<string, unknown> = {}
    try {
      json = (await res.json()) as Record<string, unknown>
    } catch {
      // non-json response
    }
    return { status: res.status, headers: res.headers, json }
  }

  const results: CheckResult[] = []
  const record = (id: number, name: string, passed: boolean, detail: string) => {
    results.push({ id, name, passed, detail })
  }

  // Check 1: GET /health
  let programId = ''
  let rootsPda = ''
  try {
    const res = await fetch(`${baseUrl}/health`)
    const json = (await res.json()) as Record<string, unknown>
    programId = String(json.programId ?? '')
    rootsPda = String(json.rootsPda ?? '')
    const ok =
      res.status === 200 &&
      json.ok === true &&
      json.spec === 'audren-gateway/v1' &&
      json.cluster === options.cluster &&
      programId.length >= 32 &&
      rootsPda.length >= 32
    record(1, 'GET /health liveness & spec identity', ok, ok ? `spec=${json.spec} cluster=${json.cluster}` : JSON.stringify(json))
  } catch (err) {
    record(1, 'GET /health liveness & spec identity', false, String(err))
  }

  // Check 2: GET /v1/info
  let relayerPubkey = ''
  let feeOwner = ''
  let poolId = 0
  let authRequired = false
  let capabilities: string[] = []
  let addressScreening = false
  let feeModel = 'free'
  let acceptedFeeMints: string[] = []
  let relayerShieldedAddress: string | null = null
  let allowPublicOnboardingSubsidy = false
  let allowedTargetPrograms: string[] | null = null
  try {
    const res = await fetch(`${baseUrl}/v1/info`, { headers: authHeaders })
    const json = (await res.json()) as Record<string, unknown>
    relayerPubkey = String(json.relayerPubkey ?? '')
    feeOwner = String(json.feeOwner ?? relayerPubkey)
    const allowedPools = Array.isArray(json.allowedPoolIds) ? (json.allowedPoolIds as number[]) : [0]
    poolId = allowedPools[0] ?? 0
    capabilities = Array.isArray(json.capabilities) ? (json.capabilities as string[]) : []
    authRequired = Boolean((json.auth as Record<string, unknown> | undefined)?.required)
    feeModel = typeof json.feeModel === 'string' ? json.feeModel : 'free'
    acceptedFeeMints = Array.isArray(json.acceptedFeeMints)
      ? (json.acceptedFeeMints as string[]).filter((m): m is string => typeof m === 'string' && m.length >= 32)
      : []
    relayerShieldedAddress =
      typeof json.relayerShieldedAddress === 'string' && json.relayerShieldedAddress.length > 0
        ? json.relayerShieldedAddress
        : null
    const pol = (json.policy as Record<string, unknown> | undefined) ?? {}
    addressScreening = Boolean(pol.addressScreening ?? pol.screeningEnabled)
    allowPublicOnboardingSubsidy = Boolean(pol.allowPublicOnboardingSubsidy)
    allowedTargetPrograms = Array.isArray(pol.allowedTargetPrograms)
      ? (pol.allowedTargetPrograms as string[]).filter((p): p is string => typeof p === 'string' && p.length >= 32)
      : null
    const ok =
      res.status === 200 &&
      res.headers.get('x-content-type-options') === 'nosniff' &&
      res.headers.get('cache-control') === 'no-store' &&
      res.headers.get('referrer-policy') === 'no-referrer' &&
      json.spec === 'audren-gateway/v1' &&
      json.cluster === options.cluster &&
      json.configured === true &&
      json.protocolVersion === 1 &&
      json.programId === programId &&
      json.rootsPda === rootsPda &&
      Array.isArray(json.allowedPoolIds) &&
      json.allowedPoolIds.length > 0 &&
      typeof json.feeModel === 'string' &&
      relayerPubkey.length >= 32 &&
      feeOwner.length >= 32 &&
      json.balanceSol === null &&
      Array.isArray(json.acceptedFeeMints) &&
      typeof json.auth === 'object' &&
      typeof json.limits === 'object' &&
      typeof json.policy === 'object' &&
      capabilities.includes('auto-open-page') &&
      !capabilities.includes('checkpoint')
    record(2, 'GET /v1/info schema, security headers & balanceSol:null privacy', ok, ok ? `payer=${relayerPubkey.slice(0, 8)}... feeOwner=${feeOwner.slice(0, 8)}...` : JSON.stringify(json))
  } catch (err) {
    record(2, 'GET /v1/info schema, security headers & balanceSol:null privacy', false, String(err))
  }

  const safePayer = relayerPubkey || makeDummyPubkey(1)
  const safeProg = programId || AUDREN_PROGRAM_ID
  const targetProg = allowedTargetPrograms?.[0] ?? JUPITER_V6_PROGRAM_ID

  // Check 3: Mismatched cluster -> 400 CLUSTER_MISMATCH
  {
    const otherCluster = options.cluster === 'mainnet' ? 'devnet' : 'mainnet'
    const r = await postSubmit({ cluster: otherCluster })
    const ok = r.status === 400 && r.json.code === 'CLUSTER_MISMATCH'
    record(3, 'Mismatched cluster returns 400 CLUSTER_MISMATCH', ok, `status=${r.status} code=${r.json.code}`)
  }

  // Check 4: > 32,768 B payload -> 413 PAYLOAD_TOO_LARGE
  {
    const r = await postSubmit('{"pad":"' + 'a'.repeat(33_000) + '"}')
    const ok = r.status === 413 && r.json.code === 'PAYLOAD_TOO_LARGE'
    record(4, 'Body > 32,768 B returns 413 PAYLOAD_TOO_LARGE', ok, `status=${r.status} code=${r.json.code}`)
  }

  // Check 5: Non-{5,6} tags rejected
  {
    const forbiddenTags = [
      TAG_INIT_POOL,
      TAG_INIT_LANE,
      TAG_OPEN_PAGE,
      TAG_DEPOSIT,
      TAG_INIT_ROOT_HISTORY,
      TAG_SET_PAUSED,
      TAG_UPDATE_POOL,
    ]
    const base = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId })
    let allRejected = true
    let failDetail = 'all rejected'
    for (const tag of forbiddenTags) {
      const data = new Uint8Array(400)
      data[0] = tag
      const r = await postSubmit({ cluster: options.cluster, instructionDataB64: toBase64(data), accounts: base.accounts })
      if (r.status !== 400 || r.json.code !== 'FIREWALL_REJECTED') {
        allRejected = false
        failDetail = `tag=${tag} got status=${r.status} code=${r.json.code}`
        break
      }
    }
    record(5, 'Non-{5,6} instruction tags return 400 FIREWALL_REJECTED', allRejected, failDetail)
  }

  // Check 6: Mismatched pool / roots / vk_id / root_ring bounds
  {
    const base = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId })
    const cases = [
      { ...base, accounts: base.accounts.map((a, i) => (i === 1 ? { ...a, pubkey: makeDummyPubkey(91) } : a)) },
      { ...base, accounts: base.accounts.map((a, i) => (i === 2 ? { ...a, pubkey: makeDummyPubkey(92) } : a)) },
      buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId: 9999 }),
      buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, vkId: 1 }),
      buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, rootRingKind: 2 }),
      buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, rootRingKind: 0, rootRingIdx: 128 }),
      buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, rootRingKind: 1, rootRingIdx: 89 }),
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

  // Check 7: Full exit read-only roots_acc + rootsPda forbidden outside accounts[2]
  {
    const fullExit = buildTransactPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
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
      targetProgramId: targetProg,
      routerAccounts: [{ pubkey: rootsPda || fullExit.accounts[2]!.pubkey, isSigner: false, isWritable: false }],
    })
    const r2 = await postSubmit({ cluster: options.cluster, ...dupRootsExec })
    const ok =
      r1.status === 400 && r1.json.code === 'FIREWALL_REJECTED' &&
      r2.status === 400 && r2.json.code === 'FIREWALL_REJECTED'
    record(7, 'GlobalRootHistory read-only full exit & non-duplication enforced', ok, `r1=${r1.status}/${r1.json.code} r2=${r2.status}/${r2.json.code}`)
  }

  // Check 8: Mismatched nf0_pda / nf1_pda
  {
    const base = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, nf0Fill: 15, nf1Fill: 16 })
    const badNf0 = { ...base, accounts: base.accounts.map((a, i) => (i === 3 ? { ...a, pubkey: makeDummyPubkey(93) } : a)) }
    const badNf1 = { ...base, accounts: base.accounts.map((a, i) => (i === 4 ? { ...a, pubkey: makeDummyPubkey(94) } : a)) }
    const r1 = await postSubmit({ cluster: options.cluster, ...badNf0 })
    const r2 = await postSubmit({ cluster: options.cluster, ...badNf1 })
    const ok =
      r1.status === 400 && r1.json.code === 'FIREWALL_REJECTED' &&
      r2.status === 400 && r2.json.code === 'FIREWALL_REJECTED'
    record(8, 'Mismatched nf0_pda / nf1_pda rejected', ok, `r1=${r1.status} r2=${r2.status}`)
  }

  // Check 9: Secondary isSigner: true rejected
  {
    const base = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId })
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
        targetProgramId: ELGAMAL_REGISTRY_PROGRAM_ID,
      }),
    })
    const rFeeOwner = await postSubmit({
      cluster: options.cluster,
      ...buildExecEscrowPayload({
        payerB58: safePayer,
        programId: safeProg,
        poolId,
        targetProgramId: targetProg,
        routerAccounts: [{ pubkey: feeOwner || safePayer, isSigner: false, isWritable: true }],
      }),
    })
    const ok =
      rPre.status === 400 && rPre.json.code === 'FIREWALL_REJECTED' &&
      rElg.status === 400 && rElg.json.code === 'FIREWALL_REJECTED' &&
      rFeeOwner.status === 400 && rFeeOwner.json.code === 'FIREWALL_REJECTED'
    record(10, 'Unauthorized preIx, ElGamal target & feeOwner in router_accounts blocked', ok, `pre=${rPre.status} elg=${rElg.status} feeOwner=${rFeeOwner.status}`)
  }

  // Check 11: setupAtas rules (forbidden on private / unwrapWsol / >5 / unrelated)
  {
    const priv = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId })
    const rPriv = await postSubmit({
      cluster: options.cluster,
      ...priv,
      setupAtas: [{ owner: makeDummyPubkey(40), mint: WSOL_MINT, tokenProgram: CLASSIC_TOKEN_PROGRAM_ID }],
    })
    const unwrap = buildTransactPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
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
    const ok =
      rPriv.status === 400 && rPriv.json.code === 'FIREWALL_REJECTED' &&
      rUnwrap.status === 400 && rUnwrap.json.code === 'FIREWALL_REJECTED' &&
      rUnrelated.status === 400 && rUnrelated.json.code === 'FIREWALL_REJECTED' &&
      rTooMany.status === 400 && rTooMany.json.code === 'FIREWALL_REJECTED'
    record(11, 'setupAtas strictly scoped, <= 5 & forbidden on private/unwrapWsol', ok, `priv=${rPriv.status} unwrap=${rUnwrap.status} unrelated=${rUnrelated.status} six=${rTooMany.status}`)
  }

  // Check 12: Multi-ix batch (>2 outputs/ix rejected + intra-batch duplicate nullifier)
  {
    const ixThreeOut = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, nf0Fill: 60, outputMask: 0x07 })
    const ixTwoOut = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, nf0Fill: 61, outputMask: 0x03 })
    const rOut = await postSubmit({ cluster: options.cluster, instructions: [ixThreeOut, ixTwoOut] })
    const ixDupA = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, nf0Fill: 62, outputMask: 0x03 })
    const ixDupB = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, nf0Fill: 62, outputMask: 0x03 })
    const rDup = await postSubmit({ cluster: options.cluster, instructions: [ixDupA, ixDupB] })
    const ok =
      rOut.status === 400 && rOut.json.code === 'FIREWALL_REJECTED' &&
      rDup.status === 400 && rDup.json.code === 'DUPLICATE_NULLIFIER'
    record(12, 'Batch output cap & intra-batch duplicate nullifier enforced', ok, `out=${rOut.status}/${rOut.json.code} dup=${rDup.status}/${rDup.json.code}`)
  }

  const acceptSubmitStatus = (r: { status: number; json: Record<string, unknown> }) => {
    if (options.expectSyntheticConfirm) {
      return (
        (r.status === 200 && r.json.status === 'confirmed' && typeof r.json.signature === 'string') ||
        (r.status === 202 && r.json.status === 'sent_unconfirmed' && typeof r.json.signature === 'string')
      )
    }
    return r.status === 200 || r.status === 202 || r.status === 422 || r.status === 402
  }

  // Check 13: Valid Tag 5 PRIVATE single + 2-instruction batch
  {
    const single = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, nf0Fill: 101 })
    const rSingle = await postSubmit({ cluster: options.cluster, ...single })
    const b1 = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, nf0Fill: 102, outputMask: 0x03 })
    const b2 = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, nf0Fill: 103, outputMask: 0x03 })
    const rBatch = await postSubmit({ cluster: options.cluster, instructions: [b1, b2] })
    const ok = acceptSubmitStatus(rSingle) && acceptSubmitStatus(rBatch)
    record(13, 'Valid Tag 5 PRIVATE single & 2-ix batch accepted', ok, `single=${rSingle.status} batch=${rBatch.status}`)
  }

  // Check 14: Valid Tag 5 PUBLIC full exit (SPL + unwrapWsol) with read-only accounts[2]
  {
    const splExit = buildTransactPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      nf0Fill: 104,
      outputMask: 0,
      assetMode: ASSET_MODE_PUBLIC,
      flags: 0,
      publicAmountOut: 1_000_000n,
      relayerFee: 0n,
      feeRecipientB58: deriveAtaB58(feeOwner || safePayer, WSOL_MINT),
    })
    const unwrapExit = buildTransactPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      nf0Fill: 105,
      outputMask: 0,
      assetMode: ASSET_MODE_PUBLIC,
      flags: WITHDRAW_FLAG_UNWRAP_WSOL,
      publicAmountOut: 1_000_000n,
      relayerFee: 0n,
      feeRecipientB58: feeOwner || safePayer,
    })
    const rSpl = await postSubmit({ cluster: options.cluster, ...splExit })
    const rUnwrap = await postSubmit({ cluster: options.cluster, ...unwrapExit })
    const ok = acceptSubmitStatus(rSpl) && acceptSubmitStatus(rUnwrap)
    record(14, 'Valid Tag 5 PUBLIC full exit (SPL & unwrapWsol, read-only roots)', ok, `spl=${rSpl.status} unwrap=${rUnwrap.status}`)
  }

  // Check 15: Valid Tag 6 ExecViaEscrow (input fee & feeOnOutput)
  {
    const tag6DeniedByPolicy = Array.isArray(allowedTargetPrograms) && allowedTargetPrograms.length === 0
    const exIn = buildExecEscrowPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      nf0Fill: 106,
      targetProgramId: targetProg,
      feeOnOutput: false,
      relayerFee: 0n,
      feeOwnerB58: feeOwner || safePayer,
    })
    const exOut = buildExecEscrowPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
      nf0Fill: 107,
      targetProgramId: targetProg,
      feeOnOutput: true,
      relayerFee: 10_000n,
      feeOwnerB58: feeOwner || safePayer,
    })
    const r1 = await postSubmit({ cluster: options.cluster, ...exIn })
    const r2 = await postSubmit({ cluster: options.cluster, ...exOut })
    const ok = tag6DeniedByPolicy
      ? r1.status === 400 && r1.json.code === 'FIREWALL_REJECTED' && r2.status === 400 && r2.json.code === 'FIREWALL_REJECTED'
      : acceptSubmitStatus(r1) && acceptSubmitStatus(r2)
    record(
      15,
      tag6DeniedByPolicy
        ? 'Tag 6 ExecViaEscrow denied cleanly when ALLOWED_TARGET_PROGRAMS is empty'
        : 'Valid Tag 6 ExecViaEscrow (input & feeOnOutput) accepted',
      ok,
      `in=${r1.status} out=${r2.status}`,
    )
  }

  // Check 16: Concurrent duplicate nf0 returns 409 NULLIFIER_IN_FLIGHT with Retry-After
  {
    const dupPayload = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, nf0Fill: 108 })
    const [a, b] = await Promise.all([
      postSubmit({ cluster: options.cluster, ...dupPayload }),
      postSubmit({ cluster: options.cluster, ...dupPayload }),
    ])
    const conflict = [a, b].find((r) => r.status === 409 && r.json.code === 'NULLIFIER_IN_FLIGHT')
    const ok = Boolean(conflict && conflict.headers.get('retry-after'))
    record(16, 'Concurrent duplicate nf0 returns 409 NULLIFIER_IN_FLIGHT + Retry-After', ok, `statuses=${a.status},${b.status}`)
  }

  // Check 17: Corrupted proof returns 422 SIMULATION_FAILED
  {
    const badProof = buildTransactPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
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
      nf0Fill: 110,
      flags: 0x01, // hasNextSub pointing to guaranteed non-canonical / uninitialized seq 999,999
      nextSubSeq: 999_999n,
    })
    const r = await postSubmit({ cluster: options.cluster, ...premature })
    const ok = r.status === 400 && r.json.code === 'INVALID_PAGE_PDA'
    record(18, 'Premature rollover OpenPage returns 400 INVALID_PAGE_PDA', ok, `status=${r.status} code=${r.json.code}`)
  }

  // Check 19: Inflated computeUnitLimit: 1400000 on Tag 5 PRIVATE tightly clamped (<= 280_000)
  {
    const payload = buildTransactPayload({ payerB58: safePayer, programId: safeProg, poolId, nf0Fill: 111 })
    const r = await postSubmit({ cluster: options.cluster, ...payload, computeUnitLimit: 1_400_000 })
    const observed = options.inspectLastObservedTx?.() ?? null
    const cuOk = observed?.computeUnitLimit !== undefined ? observed.computeUnitLimit <= 280_000 : true
    const ok = acceptSubmitStatus(r) && cuOk
    record(
      19,
      'Inflated CU on Tag 5 PRIVATE clamped (<= 280,000 CU)',
      ok,
      `status=${r.status} observedCu=${observed?.computeUnitLimit ?? 'black-box(no-wire-inspector)'}`,
    )
  }

  // Check 20: Unaudited Tag 6 router clamps priorityFeeLamports <= 5,000
  {
    const payload = buildExecEscrowPayload({
      payerB58: safePayer,
      programId: safeProg,
      poolId,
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
      'Unaudited Tag 6 router clamps priorityFeeLamports <= 5,000',
      ok,
      `status=${r.status} code=${String(r.json.code ?? '')} observedPriority=${observed?.priorityFeeLamports?.toString() ?? 'black-box(no-wire-inspector)'}`,
    )
  }

  // Check 21: CORS preflight OPTIONS returns 204 allowing content-type, authorization, x-api-key
  {
    const res = await fetch(`${baseUrl}/v1/relay/submit`, { method: 'OPTIONS' })
    const allow = (res.headers.get('access-control-allow-headers') ?? '').toLowerCase()
    const ok =
      res.status === 204 &&
      allow.includes('content-type') &&
      allow.includes('authorization') &&
      allow.includes('x-api-key')
    record(21, 'OPTIONS CORS preflight returns 204 with auth headers', ok, `status=${res.status} allow=${allow}`)
  }

  // Check 22: GET /v1/stats returns 404 (disabled) or 401 (unauthenticated)
  {
    const res = await fetch(`${baseUrl}/v1/stats`)
    const ok = res.status === 404 || res.status === 401
    record(22, 'GET /v1/stats hidden (404) or admin-gated (401)', ok, `status=${res.status}`)
  }

  // Check 23: Auth enforcement
  {
    if (authRequired) {
      const r = await postSubmit({ cluster: options.cluster }, false)
      const ok = r.status === 401 && r.json.code === 'AUTH_REQUIRED' && Boolean(r.headers.get('www-authenticate'))
      record(23, 'AUTH_REQUIRED enforces 401 + WWW-Authenticate', ok, `status=${r.status} code=${r.json.code}`)
    } else {
      record(23, 'Auth mode advertised cleanly (open/optional)', true, 'auth.required=false')
    }
  }

  // Check 24: Fee quote & opaque 403 POLICY_DENIED screening
  {
    let quoteOk = true
    let detail = ''
    if (capabilities.includes('fee-quote')) {
      const quoteMint = acceptedFeeMints[0] ?? WSOL_MINT
      const probeAmount = '1000000000000000'
      const qTransfer = await fetch(`${baseUrl}/v1/fee-quote?op=transfer&mint=${quoteMint}`, { headers: authHeaders })
      const qTransferWithAmt = await fetch(
        `${baseUrl}/v1/fee-quote?op=transfer&mint=${quoteMint}&amount=999000000000`,
        { headers: authHeaders },
      )
      const qWithdraw = await fetch(
        `${baseUrl}/v1/fee-quote?action=withdraw&mint=${quoteMint}&amount=${probeAmount}`,
        { headers: authHeaders },
      )
      const qSwap = await fetch(
        `${baseUrl}/v1/fee-quote?op=exec_escrow&mint=${quoteMint}&amount=${probeAmount}&targetProgramId=${targetProg}`,
        { headers: authHeaders },
      )
      const qtJson = (await qTransfer.json().catch(() => ({}))) as Record<string, unknown>
      const qtAmtJson = (await qTransferWithAmt.json().catch(() => ({}))) as Record<string, unknown>
      const qwJson = (await qWithdraw.json().catch(() => ({}))) as Record<string, unknown>
      const qsJson = (await qSwap.json().catch(() => ({}))) as Record<string, unknown>
      const hasRequiredQuoteFields = (j: Record<string, unknown>) =>
        j.ok === true &&
        typeof j.billingMode === 'string' &&
        typeof j.feeSide === 'string' &&
        typeof j.relayerFee === 'string' &&
        typeof j.estimatedRelayCostLamports === 'string' &&
        typeof j.validUntilUnix === 'number'
      const transferRequiresFvk =
        !relayerShieldedAddress &&
        (feeModel === 'onchain' || (feeModel === 'hybrid' && !allowPublicOnboardingSubsidy))
      const hasAuthCredentials = Object.keys(authHeaders).length > 0
      const transferValid200 =
        qTransfer.status === 200 &&
        qTransferWithAmt.status === 200 &&
        hasRequiredQuoteFields(qtJson) &&
        qtJson.relayerFee === qtAmtJson.relayerFee &&
        qtJson.feeBps === 0
      const transferPrivacyOk = transferRequiresFvk
        ? (qTransfer.status === 402 &&
            qTransferWithAmt.status === 402 &&
            qtJson.code === 'FEE_REQUIRED' &&
            qtAmtJson.code === 'FEE_REQUIRED') ||
          (hasAuthCredentials &&
            transferValid200 &&
            qtJson.billingMode === 'sponsored' &&
            qtJson.relayerFee === '0')
        : transferValid200
      quoteOk =
        transferPrivacyOk &&
        qWithdraw.status === 200 &&
        hasRequiredQuoteFields(qwJson) &&
        qSwap.status === 200 &&
        hasRequiredQuoteFields(qsJson)
      detail = `quote=${qTransfer.status}/${qWithdraw.status}/${qSwap.status} mint=${quoteMint.slice(0, 6)}...`
    } else {
      detail = 'fee-quote not advertised'
    }

    let screenOk = true
    if (addressScreening && options.testBlockedAddress) {
      const blockedPayload = buildTransactPayload({
        payerB58: safePayer,
        programId: safeProg,
        poolId,
        nf0Fill: 115,
        outputMask: 0,
        assetMode: ASSET_MODE_PUBLIC,
        flags: WITHDRAW_FLAG_UNWRAP_WSOL,
        publicAmountOut: 1_000_000n,
        recipientAccountB58: options.testBlockedAddress,
      })
      const r = await postSubmit({ cluster: options.cluster, ...blockedPayload })
      const rawBody = JSON.stringify(r.json)
      if (options.expectSyntheticConfirm) {
        screenOk =
          r.status === 403 &&
          r.json.code === 'POLICY_DENIED' &&
          !rawBody.includes(options.testBlockedAddress)
      } else {
        // Against a live RPC without a real Groth16 proof, simulation fails (422) before post-sim screening (403)
        screenOk =
          (r.status === 403 &&
            r.json.code === 'POLICY_DENIED' &&
            !rawBody.includes(options.testBlockedAddress)) ||
          r.status === 422
      }
      detail += ` screen=${r.status}/${r.json.code}`
    }
    record(24, 'Fee quote schema, transfer privacy & opaque 403 POLICY_DENIED screening', quoteOk && screenOk, detail)
  }

  const passed = results.filter((r) => r.passed).length
  return {
    url: baseUrl,
    cluster: options.cluster,
    passed,
    total: results.length,
    results,
  }
}

async function main() {
  const args = process.argv.slice(2)
  let url = ''
  let cluster: 'mainnet' | 'devnet' = 'devnet'
  let apiKey: string | undefined
  let bearerToken: string | undefined
  let testBlockedAddress: string | undefined
  let jsonOutput = false
  const usage =
    'Usage: audren-gateway-conformance --url <https://...> [--cluster devnet|mainnet] [--api-key <key>] [--bearer <jwt>] [--test-blocked-address <pubkey>] [--json]'

  for (let i = 0; i < args.length; i++) {
    const a = args[i]
    if (a === '--help' || a === '-h') {
      console.log(usage)
      console.log('\nRuns all 24 Audren Gateway v1 (audren-gateway/v1) conformance checks against a live gateway URL.')
      process.exit(0)
    }
    if (a === '--url' && args[i + 1]) url = args[++i]!
    else if (a === '--cluster' && args[i + 1]) cluster = args[++i] === 'mainnet' ? 'mainnet' : 'devnet'
    else if (a === '--api-key' && args[i + 1]) apiKey = args[++i]
    else if (a === '--bearer' && args[i + 1]) bearerToken = args[++i]
    else if (a === '--test-blocked-address' && args[i + 1]) testBlockedAddress = args[++i]
    else if (a === '--json') jsonOutput = true
  }

  if (!url) {
    console.error(usage)
    process.exit(1)
  }

  const report = await runConformanceSuite({
    url,
    cluster,
    apiKey,
    bearerToken,
    testBlockedAddress,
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
    console.log(`Result: ${report.passed}/${report.total} checks passed.\n`)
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
