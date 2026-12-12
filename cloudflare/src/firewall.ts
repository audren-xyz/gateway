import type { FullViewingKey } from '@audren-xyz/sdk'
import {
  ELGAMAL_REGISTRY_PROGRAM_ID,
  type GatewayConfig,
  type PreIxRule,
} from './config'
import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  CU_LIMIT_EXEC_VIA_ESCROW_BASE,
  CU_LIMIT_TRANSACT_FULL_EXIT,
  CU_LIMIT_TRANSACT_PRIVATE,
  CU_LIMIT_TRANSACT_WITHDRAW,
  CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
  TAG_ARCHIVE_ROOT,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  TAG_REGISTER_KEM_KEY,
  TAG_TRANSACT,
  TAG_TRIP_SOUNDNESS_CANARY,
  VK_ID_DEFAULT,
  deriveGuardianPda,
  derivePoolPda,
  deriveRootsPda,
  deriveVaultAuthPda,
  deriveVaultGuardPda,
  extractNullifierPdas,
  parseExecEscrowMeta,
  parseTransactMeta,
  verifyShieldedCm2RelayerFee,
  type ParsedExecEscrowMeta,
  type ParsedPageAccounts,
  type ParsedTransactMeta,
} from './solana/audren'
import {
  ASSOCIATED_TOKEN_PROGRAM_ID_STR,
  CLASSIC_TOKEN_PROGRAM_ID,
  CLASSIC_TOKEN_PROGRAM_ID_STR,
  SYSTEM_PROGRAM_ID,
  SYSTEM_PROGRAM_ID_STR,
  TOKEN_2022_PROGRAM_ID_STR,
  WSOL_MINT,
  base58Decode,
  base58Encode,
  bytesEqual,
  deriveAta,
  fromBase64,
  isValidBase58PubkeyLen,
} from './solana/codec'
import type {
  AudrenOpKind,
  RelayInstructionPayload,
  RelaySubmitRequest,
  SolanaAccountMeta,
  SolanaInstruction,
} from './types'

export function validateTargetProgramAdmission(
  cfg: GatewayConfig,
  targetProgramId: string,
): { ok: true } | { ok: false; reason: string } {
  if (targetProgramId === ELGAMAL_REGISTRY_PROGRAM_ID) {
    return { ok: false, reason: 'ElGamal Registry Program is unconditionally blocked' }
  }
  const FORBIDDEN_TARGET_PROGS = new Set([
    cfg.programId,
    SYSTEM_PROGRAM_ID_STR,
    CLASSIC_TOKEN_PROGRAM_ID_STR,
    TOKEN_2022_PROGRAM_ID_STR,
    ASSOCIATED_TOKEN_PROGRAM_ID_STR,
  ])
  if (FORBIDDEN_TARGET_PROGS.has(targetProgramId)) {
    return { ok: false, reason: `Target program ${targetProgramId} is unconditionally blocked` }
  }
  if (cfg.allowedTargetPrograms && !cfg.allowedTargetPrograms.has(targetProgramId)) {
    return {
      ok: false,
      reason: `Target program ${targetProgramId} is not in ALLOWED_TARGET_PROGRAMS`,
    }
  }
  return { ok: true }
}

export class FirewallError extends Error {
  readonly status: number
  readonly code: string
  constructor(message: string, status = 400, code = 'FIREWALL_REJECTED') {
    super(message)
    this.name = 'FirewallError'
    this.status = status
    this.code = code
  }
}

export type SetupAtaRole =
  | 'vault_or_escrow'
  | 'intermediate_escrow'
  | 'withdraw_recipient'
  | 'relayer_fee'

export interface ValidatedSetupAta {
  owner: Uint8Array
  mint: Uint8Array
  tokenProgram: Uint8Array
  ata: Uint8Array
  role: SetupAtaRole
  isWithdrawRecipientAta?: boolean
}

export interface ShieldedCm2Fee {
  mint: string
  amount: bigint
}

export interface ValidatedAudrenInstruction {
  opKind: AudrenOpKind
  tag: number
  vkId: number
  ixData: Uint8Array
  decodedAccounts: SolanaAccountMeta[]
  nullifiers: string[]
  poolId: number
  outLaneId: number
  outputCount: number
  /** Mandatory outputs unconditionally emitted on-chain (excludes conditional `REFUND_LEFTOVER` note). */
  minOutputCount: number
  kemCount: number
  pages: ParsedPageAccounts
  transactMeta: ParsedTransactMeta | null
  execMeta: ParsedExecEscrowMeta | null
  shieldedCm2Fee: ShieldedCm2Fee | null
}

export interface FirewallVerdict {
  isBatch: boolean
  audrenInstructions: ValidatedAudrenInstruction[]
  opKind: AudrenOpKind
  tag: number
  ixData: Uint8Array
  decodedAccounts: SolanaAccountMeta[]
  nullifiers: string[]
  poolId: number
  outLaneId: number
  pages: ParsedPageAccounts
  setupAtas: ValidatedSetupAta[]
  preInstructions: SolanaInstruction[]
  transactMeta: ParsedTransactMeta | null
  execMeta: ParsedExecEscrowMeta | null
  shieldedCm2Fee: ShieldedCm2Fee | null
  shieldedCm2Fees: ShieldedCm2Fee[]
  watchedRelayerFeeAta: string | null
  watchedRelayerFeeMint: string | null
  nativeSolFeeToRelayer: bigint
  nativeSolFeeRecipient: string | null
  hasUntrustedCpiTarget: boolean
}

export const MAX_BATCH_INSTRUCTIONS = 2
export const MAX_BATCH_OUTPUTS_PER_IX = 2
export const MAX_SETUP_ATAS = 5
export const MAX_INTERMEDIATE_ESCROW_SETUP_ATAS = 2
export const MAX_PRE_INSTRUCTIONS = 2
const MAX_PRE_IX_DATA_BYTES = 512
const MAX_PRE_IX_DATA_B64_CHARS = 700
const MAX_PRE_IX_ACCOUNTS = 24

export const MAX_CU_SINGLE_PRIVATE = 850_000
export const MAX_CU_FULL_EXIT = 280_000
export const MAX_CU_WITHDRAW = 900_000
export const MAX_CU_WITHDRAW_T22_HOOK = 1_000_000
export const MAX_CU_TX_CEILING = 1_400_000
export const CU_LIMIT_SETUP_ATA_CLASSIC = 30_000
export const CU_LIMIT_SETUP_ATA_TOKEN_2022 = 45_000

export function resolveShieldedCm2Fees(
  verdict: FirewallVerdict,
  relayerFvk: FullViewingKey | null,
): void {
  const fees: ShieldedCm2Fee[] = []
  for (const ix of verdict.audrenInstructions) {
    if (ix.transactMeta && ix.transactMeta.assetMode === ASSET_MODE_PRIVATE && relayerFvk) {
      ix.shieldedCm2Fee = verifyShieldedCm2RelayerFee(relayerFvk, ix.transactMeta)
      if (ix.shieldedCm2Fee) fees.push(ix.shieldedCm2Fee)
    } else {
      ix.shieldedCm2Fee = null
    }
  }
  verdict.shieldedCm2Fees = fees
  verdict.shieldedCm2Fee = fees[0] ?? null
}

/**
 * Calibrated tight per-op Compute Unit bounds, keeping scheduler reservation overhead lean on
 * Pool #0's shared `TreeState` / `RentVault` writable locks (complementing Agave v4.5 dynamic CU
 * reconciliation) while granting full headroom for multi-hop `ExecViaEscrow` routes, `OpenPage`
 * bumps, and `setupAtas`.
 */
export function computeCalibratedAudrenCu(
  verdict: FirewallVerdict,
  requestedRawCu: number | undefined,
): { baseCu: number; maxAudrenCu: number; minAudrenCuFloor: number } {
  let minFloor: number
  let maxCap: number

  if (verdict.isBatch && verdict.audrenInstructions.length > 1) {
    minFloor = Math.min(MAX_CU_TX_CEILING, verdict.audrenInstructions.length * CU_LIMIT_TRANSACT_PRIVATE)
    maxCap = Math.min(MAX_CU_TX_CEILING, verdict.audrenInstructions.length * MAX_CU_SINGLE_PRIVATE)
  } else if (verdict.execMeta) {
    const em = verdict.execMeta
    const v15Extra =
      (em.nativeSolIn ? 15_000 : 0) +
      (em.nativeSolOut ? 15_000 : 0) +
      (em.refundLeftover ? 25_000 : 0) +
      (em.tokenProgIn === TOKEN_2022_PROGRAM_ID_STR ||
      em.tokenProgOut === TOKEN_2022_PROGRAM_ID_STR
        ? 25_000
        : 0)
    minFloor = CU_LIMIT_EXEC_VIA_ESCROW_BASE + v15Extra
    maxCap = MAX_CU_TX_CEILING
  } else if (verdict.transactMeta) {
    const m = verdict.transactMeta
    if (m.assetMode === ASSET_MODE_PRIVATE) {
      minFloor = CU_LIMIT_TRANSACT_PRIVATE
      maxCap = MAX_CU_SINGLE_PRIVATE
    } else if (m.outputMask === 0 && !m.hasTrailingHookAccounts) {
      // Match Rust (`instructions.rs:482`) & TypeScript (`instructions.ts:627`): hook-free full
      // exits (classic SPL, native WSOL unwrap, and hook-free Token-2022) start at 200,000 CU.
      minFloor = CU_LIMIT_TRANSACT_FULL_EXIT
      maxCap = m.tokenProgram === TOKEN_2022_PROGRAM_ID_STR ? MAX_CU_WITHDRAW_T22_HOOK : MAX_CU_FULL_EXIT
    } else if (m.hasTrailingHookAccounts || m.tokenProgram === TOKEN_2022_PROGRAM_ID_STR) {
      minFloor = m.hasTrailingHookAccounts ? CU_LIMIT_TRANSACT_WITHDRAW_HOOK : CU_LIMIT_TRANSACT_WITHDRAW
      maxCap = MAX_CU_WITHDRAW_T22_HOOK
    } else {
      minFloor = CU_LIMIT_TRANSACT_WITHDRAW
      maxCap = MAX_CU_WITHDRAW
    }
  } else {
    minFloor = CU_LIMIT_TRANSACT_PRIVATE
    maxCap = MAX_CU_SINGLE_PRIVATE
  }

  const defaultCu = verdict.execMeta ? Math.min(maxCap, minFloor + 200_000) : minFloor
  const parsed =
    typeof requestedRawCu === 'number' && Number.isFinite(requestedRawCu) && requestedRawCu > 0
      ? Math.trunc(requestedRawCu)
      : defaultCu
  const baseCu = Math.min(maxCap, Math.max(minFloor, parsed))
  return { baseCu, maxAudrenCu: maxCap, minAudrenCuFloor: minFloor }
}

function matchesPreIxRule(programId: string, data: Uint8Array, rules: readonly PreIxRule[]): boolean {
  for (const rule of rules) {
    if (rule.programId !== programId) continue
    if (data.byteLength > rule.maxDataLen || data.byteLength < rule.discriminatorBytes.byteLength) {
      continue
    }
    let matched = true
    for (let i = 0; i < rule.discriminatorBytes.byteLength; i++) {
      if (data[i] !== rule.discriminatorBytes[i]) {
        matched = false
        break
      }
    }
    if (matched) return true
  }
  return false
}

function validateSingleAudrenPayload(
  payload: RelayInstructionPayload,
  relayerPubkey: Uint8Array,
  relayerB58: string,
  cfg: GatewayConfig,
  relayerFvk: FullViewingKey | null,
  requirePrivateTransact: boolean,
  maxOutputCount: number,
  deferVkIdCheck: boolean,
  labelPrefix = '',
): ValidatedAudrenInstruction {
  if (
    !payload ||
    typeof payload.instructionDataB64 !== 'string' ||
    payload.instructionDataB64.length === 0 ||
    payload.instructionDataB64.length > 5_400
  ) {
    throw new FirewallError(`${labelPrefix}Invalid or missing instructionDataB64`)
  }
  if (!Array.isArray(payload.accounts) || payload.accounts.length < 13 || payload.accounts.length > 96) {
    throw new FirewallError(`${labelPrefix}Invalid Audren account count (${payload.accounts?.length ?? 0})`)
  }

  let ixData: Uint8Array
  try {
    ixData = fromBase64(payload.instructionDataB64)
  } catch {
    throw new FirewallError(`${labelPrefix}instructionDataB64 must be valid base64`)
  }
  if (ixData.length === 0) throw new FirewallError(`${labelPrefix}Audren instruction payload is empty`)

  const tag = ixData[0]!
  if (tag === TAG_DEPOSIT) {
    throw new FirewallError(
      `${labelPrefix}Deposits (Tag 0x12) are public and must be signed directly by the depositor.`,
    )
  }
  if (tag === TAG_REGISTER_KEM_KEY) {
    throw new FirewallError(
      `${labelPrefix}RegisterKemKey (Tag 0x13) must be signed directly by the recipient.`,
    )
  }
  if (tag === TAG_TRIP_SOUNDNESS_CANARY) {
    throw new FirewallError(
      `${labelPrefix}TripSoundnessCanary (Tag 0x18) is a permissionless emergency instruction and is not permitted on this gateway.`,
    )
  }
  if (tag === TAG_ARCHIVE_ROOT) {
    throw new FirewallError(`${labelPrefix}ArchiveRoot (Tag 0x19) is not permitted on this gateway.`)
  }
  if (requirePrivateTransact) {
    if (tag !== TAG_TRANSACT) {
      throw new FirewallError(
        `${labelPrefix}Multi-instruction batches permit ONLY private Transact (Tag 0x14); got tag 0x${tag.toString(16)}.`,
      )
    }
  } else if (tag !== TAG_TRANSACT && tag !== TAG_EXEC_VIA_ESCROW) {
    throw new FirewallError(
      `${labelPrefix}Instruction tag 0x${tag.toString(16)} is not permitted. Allowed: Transact (0x14), ExecViaEscrow (0x15).`,
    )
  }
  if (ixData.length < 412) {
    throw new FirewallError(`${labelPrefix}Audren instruction payload too short`)
  }

  const decodedAccounts: SolanaAccountMeta[] = payload.accounts.map((a, idx) => {
    if (!a || typeof a.pubkey !== 'string' || !isValidBase58PubkeyLen(a.pubkey)) {
      throw new FirewallError(`${labelPrefix}Invalid pubkey at accounts[${idx}]`)
    }
    let pubkey: Uint8Array
    try {
      pubkey = base58Decode(a.pubkey, 44)
    } catch {
      throw new FirewallError(`${labelPrefix}Invalid base58 pubkey at accounts[${idx}]`)
    }
    if (pubkey.length !== 32) {
      throw new FirewallError(`${labelPrefix}Account #${idx} is not a 32-byte Solana pubkey`)
    }
    if (idx === 0) {
      if (!bytesEqual(pubkey, relayerPubkey) || !a.isSigner || !a.isWritable) {
        throw new FirewallError(
          `${labelPrefix}accounts[0] must be gateway fee payer ${relayerB58} (writable signer)`,
        )
      }
    } else if (a.isSigner) {
      throw new FirewallError(
        `${labelPrefix}Unexpected extra signer at accounts[${idx}]. Only accounts[0] may sign.`,
      )
    }
    return { pubkey, isSigner: Boolean(a.isSigner), isWritable: Boolean(a.isWritable) }
  })

  const nullifiers = extractNullifierPdas(tag, decodedAccounts)
  if (nullifiers.length === 0) {
    throw new FirewallError(`${labelPrefix}Could not extract nullifier PDA from Audren accounts`)
  }
  if (nullifiers.length === 2 && nullifiers[0] === nullifiers[1]) {
    throw new FirewallError(`${labelPrefix}Duplicate nullifier PDA within instruction`, 400, 'DUPLICATE_NULLIFIER')
  }

  const transactMeta = tag === TAG_TRANSACT ? parseTransactMeta(ixData, decodedAccounts, cfg.programId) : null
  if (tag === TAG_TRANSACT && !transactMeta) {
    throw new FirewallError(`${labelPrefix}Malformed Transact (Tag 0x14) instruction or accounts`)
  }

  const execMeta =
    tag === TAG_EXEC_VIA_ESCROW ? parseExecEscrowMeta(ixData, decodedAccounts, cfg.programId) : null
  if (tag === TAG_EXEC_VIA_ESCROW && !execMeta) {
    throw new FirewallError(`${labelPrefix}Malformed ExecViaEscrow (Tag 0x15) instruction or accounts`)
  }

  const poolId = execMeta ? execMeta.poolId : transactMeta!.poolId
  if (!cfg.allowedPoolIds.has(poolId)) {
    throw new FirewallError(`${labelPrefix}Pool #${poolId} is not permitted on this gateway`)
  }
  const expectedPoolPda = derivePoolPda(poolId, cfg.programId).address
  const expectedRootsPda = deriveRootsPda(poolId, cfg.programId).address
  if (!bytesEqual(decodedAccounts[1]!.pubkey, expectedPoolPda)) {
    throw new FirewallError(`${labelPrefix}accounts[1] must match canonical Pool #${poolId} PDA`)
  }
  if (!bytesEqual(decodedAccounts[2]!.pubkey, expectedRootsPda)) {
    throw new FirewallError(`${labelPrefix}accounts[2] must match canonical GlobalRootHistory PDA`)
  }

  if (transactMeta) {
    if (!deferVkIdCheck && transactMeta.vkId !== VK_ID_DEFAULT) {
      throw new FirewallError(`${labelPrefix}Unsupported vk_id ${transactMeta.vkId} (expected 0)`)
    }
    if (transactMeta.outputMask === 0) {
      if (decodedAccounts[2]!.isWritable) {
        throw new FirewallError(
          `${labelPrefix}Full exit (outputMask === 0) must mark accounts[2] (GlobalRootHistory) read-only`,
        )
      }
    } else if (!decodedAccounts[2]!.isWritable) {
      throw new FirewallError(
        `${labelPrefix}Transact with outputs must mark accounts[2] (GlobalRootHistory) writable`,
      )
    }
    for (let i = 0; i < decodedAccounts.length; i++) {
      if (i !== 2 && bytesEqual(decodedAccounts[i]!.pubkey, expectedRootsPda)) {
        throw new FirewallError(
          `${labelPrefix}GlobalRootHistory cannot appear outside accounts[2] (found at accounts[${i}])`,
        )
      }
    }
    if (
      transactMeta.unwrapWsol &&
      transactMeta.recipientAccount === relayerB58
    ) {
      throw new FirewallError(
        `${labelPrefix}Transact unwrapWsol recipient cannot equal gateway fee payer`,
      )
    }
    if (
      transactMeta.hasTrailingHookAccounts &&
      !(
        transactMeta.assetMode === ASSET_MODE_PUBLIC &&
        !transactMeta.unwrapWsol &&
        transactMeta.tokenProgram === TOKEN_2022_PROGRAM_ID_STR
      )
    ) {
      throw new FirewallError(
        `${labelPrefix}Transact trailing accounts are only permitted for Token-2022 public withdrawals`,
      )
    }
    if (requirePrivateTransact && transactMeta.assetMode !== ASSET_MODE_PRIVATE) {
      throw new FirewallError(`${labelPrefix}Multi-instruction batches permit ONLY private Transact`)
    }
    if (transactMeta.outputCount > maxOutputCount) {
      throw new FirewallError(
        `${labelPrefix}Multi-instruction batches allow at most ${maxOutputCount} outputs per instruction`,
      )
    }
  }

  if (execMeta) {
    if (!deferVkIdCheck && execMeta.vkId !== VK_ID_DEFAULT) {
      throw new FirewallError(`${labelPrefix}Unsupported vk_id ${execMeta.vkId} (expected 0)`)
    }
    if (!cfg.allowedEscrowShards.has(execMeta.shardId)) {
      throw new FirewallError(
        `${labelPrefix}ExecViaEscrow escrow shard ${execMeta.shardId} is not permitted on this gateway`,
      )
    }
    if (execMeta.needsRootWrite) {
      if (!decodedAccounts[2]!.isWritable) {
        throw new FirewallError(
          `${labelPrefix}ExecViaEscrow must mark accounts[2] (GlobalRootHistory) writable`,
        )
      }
    } else if (decodedAccounts[2]!.isWritable) {
      throw new FirewallError(
        `${labelPrefix}ExecViaEscrow with ZERO_OUTPUT, no change, and no refund must mark accounts[2] (GlobalRootHistory) read-only`,
      )
    }
    const targetCheck = validateTargetProgramAdmission(cfg, execMeta.targetProgramId)
    if (!targetCheck.ok) {
      throw new FirewallError(`${labelPrefix}${targetCheck.reason}`)
    }
    const programIdBytes = base58Decode(cfg.programId)
    const elgamalBytes = base58Decode(ELGAMAL_REGISTRY_PROGRAM_ID)
    const expectedVaultAuthPda = deriveVaultAuthPda(poolId, cfg.programId).address
    const expectedGuardianPda = deriveGuardianPda(poolId, cfg.programId).address
    const vaultInBytes = base58Decode(execMeta.vaultIn)
    const vaultOutBytes = base58Decode(execMeta.vaultOut)
    const vaultGuardInBytes = base58Decode(execMeta.vaultGuardIn)
    const vaultGuardOutBytes = deriveVaultGuardPda(poolId, execMeta.mintOut, cfg.programId).address
    const forbiddenRouterAccounts: Uint8Array[] = [
      programIdBytes,
      expectedPoolPda,
      expectedVaultAuthPda,
      expectedGuardianPda,
      vaultInBytes,
      vaultOutBytes,
      vaultGuardInBytes,
      vaultGuardOutBytes,
    ]
    if (execMeta.kemPage) forbiddenRouterAccounts.push(base58Decode(execMeta.kemPage))
    if (execMeta.nextBundle) forbiddenRouterAccounts.push(base58Decode(execMeta.nextBundle))
    if (execMeta.nextSibling) forbiddenRouterAccounts.push(base58Decode(execMeta.nextSibling))
    if (execMeta.nextMemo) forbiddenRouterAccounts.push(base58Decode(execMeta.nextMemo))
    if (execMeta.nextKem) forbiddenRouterAccounts.push(base58Decode(execMeta.nextKem))
    if (execMeta.nextNf) forbiddenRouterAccounts.push(base58Decode(execMeta.nextNf))
    if (execMeta.nativeSolIn) {
      forbiddenRouterAccounts.push(base58Decode(execMeta.escrowIn))
    }
    if (execMeta.relayerFee > 0n && execMeta.feeRecipient) {
      forbiddenRouterAccounts.push(base58Decode(execMeta.feeRecipient))
    }
    for (let k = 3; k <= 11; k++) {
      const corePk = decodedAccounts[k]!.pubkey
      if (k === 4 && bytesEqual(corePk, SYSTEM_PROGRAM_ID)) continue
      forbiddenRouterAccounts.push(corePk)
    }
    for (let i = 0; i < decodedAccounts.length; i++) {
      const pk = decodedAccounts[i]!.pubkey
      if (i !== 2 && bytesEqual(pk, expectedRootsPda)) {
        throw new FirewallError(
          `${labelPrefix}GlobalRootHistory cannot appear outside accounts[2] (found at accounts[${i}])`,
        )
      }
      if (i >= execMeta.routerAccountsStartIdx) {
        if (bytesEqual(pk, elgamalBytes)) {
          throw new FirewallError(
            `${labelPrefix}ExecViaEscrow trailing accounts (accounts[${i}]) cannot reference ElGamal Registry Program`,
          )
        }
        if (forbiddenRouterAccounts.some((fk) => bytesEqual(pk, fk))) {
          throw new FirewallError(
            `${labelPrefix}ExecViaEscrow trailing accounts (accounts[${i}]) cannot reference Audren custody or forbidden program accounts`,
          )
        }
      }
    }
  }

  const opKind: AudrenOpKind = execMeta ? 'exec_escrow' : transactMeta!.opKind
  const vkId = execMeta ? execMeta.vkId : transactMeta!.vkId
  const outLaneId = execMeta ? execMeta.outLaneId : transactMeta!.outLaneId
  const outputCount = execMeta ? execMeta.outputCount : transactMeta!.outputCount
  const minOutputCount = execMeta ? execMeta.minOutputCount : transactMeta!.outputCount
  const kemCount = execMeta ? execMeta.kemCount : transactMeta!.kemCount
  const pageSrc = execMeta ?? transactMeta!
  const pages: ParsedPageAccounts = {
    bundlePage: pageSrc.bundlePage,
    siblingPage: pageSrc.siblingPage,
    subrootPage: pageSrc.subrootPage,
    memoPage: pageSrc.memoPage,
    nfPage: pageSrc.nfPage,
    kemPage: pageSrc.kemPage,
    nextBundle: pageSrc.nextBundle,
    nextSibling: pageSrc.nextSibling,
    nextMemo: pageSrc.nextMemo,
    nextKem: pageSrc.nextKem,
    nextNf: pageSrc.nextNf,
  }

  let shieldedCm2Fee: ShieldedCm2Fee | null = null
  if (transactMeta && transactMeta.assetMode === ASSET_MODE_PRIVATE && relayerFvk) {
    shieldedCm2Fee = verifyShieldedCm2RelayerFee(relayerFvk, transactMeta)
  }

  return {
    opKind,
    tag,
    vkId,
    ixData,
    decodedAccounts,
    nullifiers,
    poolId,
    outLaneId,
    outputCount,
    minOutputCount,
    kemCount,
    pages,
    transactMeta,
    execMeta,
    shieldedCm2Fee,
  }
}

export interface FirewallOptions {
  relayerPoolPubkeys?: readonly Uint8Array[]
  deferCm2Verification?: boolean
  deferVkIdCheck?: boolean
}

/**
 * Non-overridable 15-invariant Audren Gateway v1 Core Firewall.
 */
export function validateGatewaySubmission(
  body: RelaySubmitRequest,
  relayerPubkey: Uint8Array,
  cfg: GatewayConfig,
  relayerFvk: FullViewingKey | null = null,
  options?: FirewallOptions,
): FirewallVerdict {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new FirewallError('Invalid JSON request body', 400, 'INVALID_REQUEST')
  }

  const relayerB58 = base58Encode(relayerPubkey)
  const hotPoolPubkeys: Uint8Array[] = []
  const hotPoolB58Set = new Set<string>()
  const addHot = (pk: Uint8Array) => {
    const b58 = base58Encode(pk)
    if (!hotPoolB58Set.has(b58)) {
      hotPoolB58Set.add(b58)
      hotPoolPubkeys.push(pk)
    }
  }
  addHot(relayerPubkey)
  for (const pk of options?.relayerPoolPubkeys ?? []) addHot(pk)

  // Authorized fee-receiving owners: cold `FEE_OWNER_PUBKEY` when set, otherwise any hot fee payer.
  const feeOwnerPubkeys: Uint8Array[] = cfg.feeOwnerPubkey
    ? [base58Decode(cfg.feeOwnerPubkey)]
    : hotPoolPubkeys
  const feeOwnerB58Set = new Set<string>(feeOwnerPubkeys.map((pk) => base58Encode(pk)))

  // Protected identities forbidden from preInstructions and ExecViaEscrow router_accounts
  const protectedPubkeys: Uint8Array[] = [...hotPoolPubkeys]
  if (cfg.feeOwnerPubkey && !hotPoolB58Set.has(cfg.feeOwnerPubkey)) {
    protectedPubkeys.push(base58Decode(cfg.feeOwnerPubkey))
  }
  const protectedWsolAtas = protectedPubkeys.map((pk) =>
    deriveAta(pk, CLASSIC_TOKEN_PROGRAM_ID, WSOL_MINT),
  )

  const activeFvk = options?.deferCm2Verification ? null : relayerFvk
  const deferVkIdCheck = Boolean(options?.deferVkIdCheck)

  // Batch path: 1..=2 private `Transact` merge instructions
  if (body.instructions !== undefined) {
    if (body.instructionDataB64 !== undefined || body.accounts !== undefined) {
      throw new FirewallError(
        'Cannot combine batched instructions with top-level instructionDataB64/accounts',
      )
    }
    if (!Array.isArray(body.instructions) || body.instructions.length === 0) {
      throw new FirewallError(
        `instructions batch must contain 1 to ${MAX_BATCH_INSTRUCTIONS} private Transact instructions`,
      )
    }
    if (body.instructions.length > MAX_BATCH_INSTRUCTIONS) {
      throw new FirewallError(
        `instructions batch supports at most ${MAX_BATCH_INSTRUCTIONS} instructions (got ${body.instructions.length})`,
      )
    }
    if (Array.isArray(body.preInstructions) && body.preInstructions.length > 0) {
      throw new FirewallError('preInstructions are not permitted on multi-instruction batches')
    }
    if (Array.isArray(body.setupAtas) && body.setupAtas.length > 0) {
      throw new FirewallError('setupAtas are not permitted on private Transact batches')
    }

    const audrenInstructions: ValidatedAudrenInstruction[] = []
    const allNullifiers: string[] = []
    const seenNullifiers = new Set<string>()
    const shieldedCm2Fees: ShieldedCm2Fee[] = []
    const maxOutputsForBatch = body.instructions.length > 1 ? MAX_BATCH_OUTPUTS_PER_IX : 3

    for (let i = 0; i < body.instructions.length; i++) {
      const validated = validateSingleAudrenPayload(
        body.instructions[i]!,
        relayerPubkey,
        relayerB58,
        cfg,
        activeFvk,
        true,
        maxOutputsForBatch,
        deferVkIdCheck,
        `instructions[${i}]: `,
      )
      for (const nf of validated.nullifiers) {
        if (seenNullifiers.has(nf)) {
          throw new FirewallError(
            `Duplicate nullifier PDA across batch at instructions[${i}]`,
            400,
            'DUPLICATE_NULLIFIER',
          )
        }
        seenNullifiers.add(nf)
        allNullifiers.push(nf)
      }
      if (audrenInstructions.length > 0 && validated.poolId !== audrenInstructions[0]!.poolId) {
        throw new FirewallError(
          `Multi-instruction batches must target a single poolId (got ${validated.poolId} vs ${audrenInstructions[0]!.poolId})`,
        )
      }
      if (validated.shieldedCm2Fee) shieldedCm2Fees.push(validated.shieldedCm2Fee)
      audrenInstructions.push(validated)
    }

    const first = audrenInstructions[0]!
    return {
      isBatch: true,
      audrenInstructions,
      opKind: 'transfer',
      tag: TAG_TRANSACT,
      ixData: first.ixData,
      decodedAccounts: first.decodedAccounts,
      nullifiers: allNullifiers,
      poolId: first.poolId,
      outLaneId: first.outLaneId,
      pages: first.pages,
      setupAtas: [],
      preInstructions: [],
      transactMeta: first.transactMeta,
      execMeta: null,
      shieldedCm2Fee: shieldedCm2Fees[0] ?? null,
      shieldedCm2Fees,
      watchedRelayerFeeAta: null,
      watchedRelayerFeeMint: null,
      nativeSolFeeToRelayer: 0n,
      nativeSolFeeRecipient: null,
      hasUntrustedCpiTarget: false,
    }
  }

  // Single-instruction path
  const single = validateSingleAudrenPayload(
    {
      instructionDataB64: body.instructionDataB64 as string,
      accounts: body.accounts as RelayInstructionPayload['accounts'],
    },
    relayerPubkey,
    relayerB58,
    cfg,
    activeFvk,
    false,
    3,
    deferVkIdCheck,
  )

  const { tag, transactMeta, execMeta, poolId } = single
  const poolPda = derivePoolPda(poolId, cfg.programId).address
  const rootsPda = deriveRootsPda(poolId, cfg.programId).address
  const vaultAuthPda = deriveVaultAuthPda(poolId, cfg.programId).address
  const guardianPda = deriveGuardianPda(poolId, cfg.programId).address
  const vaultAuthB58 = base58Encode(vaultAuthPda)
  const transactVaultGuardBytes = transactMeta?.vaultGuard ? base58Decode(transactMeta.vaultGuard) : null
  const execVaultGuardInBytes = execMeta ? base58Decode(execMeta.vaultGuardIn) : null
  const execVaultGuardOutBytes = execMeta
    ? deriveVaultGuardPda(poolId, execMeta.mintOut, cfg.programId).address
    : null

  const protectedExecInAtas = execMeta
    ? protectedPubkeys.map((pk) =>
        deriveAta(pk, base58Decode(execMeta.tokenProgIn), base58Decode(execMeta.mintIn)),
      )
    : []
  const protectedExecOutAtas = execMeta
    ? protectedPubkeys.map((pk) =>
        deriveAta(pk, base58Decode(execMeta.tokenProgOut), base58Decode(execMeta.mintOut)),
      )
    : []

  const elgamalProgramBytes = base58Decode(ELGAMAL_REGISTRY_PROGRAM_ID)

  // Forbid hot fee payers, feeOwner (and their ATAs), and ElGamal Registry inside ExecViaEscrow router_accounts
  if (execMeta) {
    for (let i = execMeta.routerAccountsStartIdx; i < single.decodedAccounts.length; i++) {
      const pk = single.decodedAccounts[i]!.pubkey
      if (bytesEqual(pk, elgamalProgramBytes)) {
        throw new FirewallError(
          `ExecViaEscrow router_accounts[${i - execMeta.routerAccountsStartIdx}] cannot reference ElGamal Registry Program`,
        )
      }
      if (
        protectedPubkeys.some((p) => bytesEqual(pk, p)) ||
        protectedWsolAtas.some((ata) => bytesEqual(pk, ata)) ||
        protectedExecInAtas.some((ata) => bytesEqual(pk, ata)) ||
        protectedExecOutAtas.some((ata) => bytesEqual(pk, ata))
      ) {
        throw new FirewallError(
          `ExecViaEscrow router_accounts[${i - execMeta.routerAccountsStartIdx}] cannot reference gateway fee payer or fee owner accounts`,
        )
      }
    }
  }

  // Forbid Audren program, custody/page/nullifier PDAs, hot fee payers, feeOwner (and their ATAs),
  // and ElGamal Registry inside Transact trailingHookAccounts (Spec Invariant 10)
  if (transactMeta && transactMeta.hasTrailingHookAccounts) {
    const programBytes = base58Decode(cfg.programId)
    const withdrawVaultBytes = transactMeta.vaultAta ? base58Decode(transactMeta.vaultAta) : null
    const fixedProtocolPdas: Uint8Array[] = [
      programBytes,
      poolPda,
      rootsPda,
      vaultAuthPda,
      guardianPda,
      ...(withdrawVaultBytes ? [withdrawVaultBytes] : []),
      ...(transactVaultGuardBytes ? [transactVaultGuardBytes] : []),
      ...(transactMeta.relayerFee > 0n && transactMeta.feeRecipient
        ? [base58Decode(transactMeta.feeRecipient)]
        : []),
      ...(transactMeta.kemPage ? [base58Decode(transactMeta.kemPage)] : []),
      ...(transactMeta.nextBundle ? [base58Decode(transactMeta.nextBundle)] : []),
      ...(transactMeta.nextSibling ? [base58Decode(transactMeta.nextSibling)] : []),
      ...(transactMeta.nextMemo ? [base58Decode(transactMeta.nextMemo)] : []),
      ...(transactMeta.nextKem ? [base58Decode(transactMeta.nextKem)] : []),
      ...(transactMeta.nextNf ? [base58Decode(transactMeta.nextNf)] : []),
    ]
    for (let k = 3; k <= 11 && k < single.decodedAccounts.length; k++) {
      const corePk = single.decodedAccounts[k]!.pubkey
      if (k === 4 && bytesEqual(corePk, SYSTEM_PROGRAM_ID)) continue
      fixedProtocolPdas.push(corePk)
    }
    const protectedWithdrawAtas =
      transactMeta.mint && transactMeta.tokenProgram
        ? protectedPubkeys.map((pk) =>
            deriveAta(pk, base58Decode(transactMeta.tokenProgram!), base58Decode(transactMeta.mint!)),
          )
        : []
    for (let i = transactMeta.trailingHookAccountsStartIdx; i < single.decodedAccounts.length; i++) {
      const pk = single.decodedAccounts[i]!.pubkey
      if (bytesEqual(pk, elgamalProgramBytes)) {
        throw new FirewallError(
          `Transact trailingHookAccounts[${i - transactMeta.trailingHookAccountsStartIdx}] cannot reference ElGamal Registry Program`,
        )
      }
      if (fixedProtocolPdas.some((p) => bytesEqual(pk, p))) {
        throw new FirewallError(
          `Transact trailingHookAccounts[${i - transactMeta.trailingHookAccountsStartIdx}] cannot reference Audren program, custody, or pool/page PDAs`,
        )
      }
      if (
        protectedPubkeys.some((p) => bytesEqual(pk, p)) ||
        protectedWsolAtas.some((ata) => bytesEqual(pk, ata)) ||
        protectedWithdrawAtas.some((ata) => bytesEqual(pk, ata))
      ) {
        throw new FirewallError(
          `Transact trailingHookAccounts[${i - transactMeta.trailingHookAccountsStartIdx}] cannot reference gateway fee payer or fee owner accounts`,
        )
      }
    }
  }

  // Validate discriminator-locked zero-signer preInstructions (max 2, Tag 0x15 ExecViaEscrow only)
  const FORBIDDEN_PRE_IX_PROGRAMS = new Set([
    cfg.programId,
    SYSTEM_PROGRAM_ID_STR,
    CLASSIC_TOKEN_PROGRAM_ID_STR,
    TOKEN_2022_PROGRAM_ID_STR,
    ASSOCIATED_TOKEN_PROGRAM_ID_STR,
    ELGAMAL_REGISTRY_PROGRAM_ID,
  ])
  const execVaultInBytes = execMeta ? base58Decode(execMeta.vaultIn) : null
  const execVaultOutBytes = execMeta ? base58Decode(execMeta.vaultOut) : null
  const preInstructions: SolanaInstruction[] = []
  if (Array.isArray(body.preInstructions) && body.preInstructions.length > 0) {
    if (tag !== TAG_EXEC_VIA_ESCROW) {
      throw new FirewallError('preInstructions are only permitted immediately before ExecViaEscrow (Tag 0x15)')
    }
    if (body.preInstructions.length > MAX_PRE_INSTRUCTIONS) {
      throw new FirewallError(`At most ${MAX_PRE_INSTRUCTIONS} preInstructions are permitted`)
    }
    for (let i = 0; i < body.preInstructions.length; i++) {
      const pre = body.preInstructions[i]
      if (
        !pre ||
        typeof pre.programId !== 'string' ||
        typeof pre.data !== 'string' ||
        !Array.isArray(pre.accounts)
      ) {
        throw new FirewallError(`Malformed preInstructions[${i}]`)
      }
      if (FORBIDDEN_PRE_IX_PROGRAMS.has(pre.programId) || !isValidBase58PubkeyLen(pre.programId)) {
        throw new FirewallError(`preInstructions[${i}] program ${pre.programId} is not permitted`)
      }
      if (pre.data.length === 0 || pre.data.length > MAX_PRE_IX_DATA_B64_CHARS) {
        throw new FirewallError(`Invalid data length in preInstructions[${i}]`)
      }
      let progBytes: Uint8Array
      let dataBytes: Uint8Array
      try {
        progBytes = base58Decode(pre.programId, 44)
        dataBytes = fromBase64(pre.data)
      } catch {
        throw new FirewallError(`Invalid encoding in preInstructions[${i}]`)
      }
      if (progBytes.length !== 32 || dataBytes.length === 0 || dataBytes.length > MAX_PRE_IX_DATA_BYTES) {
        throw new FirewallError(`Invalid programId or data length in preInstructions[${i}]`)
      }
      if (!matchesPreIxRule(pre.programId, dataBytes, cfg.allowedPreIxRules)) {
        throw new FirewallError(
          `preInstructions[${i}] does not match any ALLOWED_PRE_IX_RULES_JSON discriminator rule`,
        )
      }
      if (pre.accounts.length > MAX_PRE_IX_ACCOUNTS) {
        throw new FirewallError(`Too many accounts in preInstructions[${i}]`)
      }
      const preAccounts: SolanaAccountMeta[] = pre.accounts.map((acc, j) => {
        if (!acc || typeof acc.pubkey !== 'string' || !isValidBase58PubkeyLen(acc.pubkey)) {
          throw new FirewallError(`Invalid pubkey at preInstructions[${i}].accounts[${j}]`)
        }
        let pk: Uint8Array
        try {
          pk = base58Decode(acc.pubkey, 44)
        } catch {
          throw new FirewallError(`Invalid pubkey at preInstructions[${i}].accounts[${j}]`)
        }
        if (pk.length !== 32) {
          throw new FirewallError(`Invalid pubkey length at preInstructions[${i}].accounts[${j}]`)
        }
        if (acc.isSigner) {
          throw new FirewallError(`preInstructions[${i}].accounts[${j}] must NOT require a signer`)
        }
        const preForbiddenProtocolPdas: Uint8Array[] = [
          elgamalProgramBytes,
          base58Decode(cfg.programId),
          poolPda,
          rootsPda,
          vaultAuthPda,
          guardianPda,
          ...(execVaultInBytes !== null ? [execVaultInBytes] : []),
          ...(execVaultOutBytes !== null ? [execVaultOutBytes] : []),
          ...(execVaultGuardInBytes !== null ? [execVaultGuardInBytes] : []),
          ...(execVaultGuardOutBytes !== null ? [execVaultGuardOutBytes] : []),
          ...(execMeta?.kemPage ? [base58Decode(execMeta.kemPage)] : []),
          ...(execMeta?.nextBundle ? [base58Decode(execMeta.nextBundle)] : []),
          ...(execMeta?.nextSibling ? [base58Decode(execMeta.nextSibling)] : []),
          ...(execMeta?.nextMemo ? [base58Decode(execMeta.nextMemo)] : []),
          ...(execMeta?.nextKem ? [base58Decode(execMeta.nextKem)] : []),
          ...(execMeta?.nextNf ? [base58Decode(execMeta.nextNf)] : []),
          ...(execMeta?.nativeSolIn ? [base58Decode(execMeta.escrowIn)] : []),
          ...(execMeta && execMeta.relayerFee > 0n && execMeta.feeRecipient
            ? [base58Decode(execMeta.feeRecipient)]
            : []),
        ]
        for (let k = 3; k <= 11 && k < single.decodedAccounts.length; k++) {
          const corePk = single.decodedAccounts[k]!.pubkey
          if (k === 4 && bytesEqual(corePk, SYSTEM_PROGRAM_ID)) continue
          preForbiddenProtocolPdas.push(corePk)
        }
        if (
          protectedPubkeys.some((p) => bytesEqual(pk, p)) ||
          preForbiddenProtocolPdas.some((p) => bytesEqual(pk, p)) ||
          protectedWsolAtas.some((ata) => bytesEqual(pk, ata)) ||
          protectedExecInAtas.some((ata) => bytesEqual(pk, ata)) ||
          protectedExecOutAtas.some((ata) => bytesEqual(pk, ata))
        ) {
          throw new FirewallError(
            `preInstructions[${i}] cannot reference gateway fee payer, fee owner, ElGamal Registry, or Audren PDAs`,
          )
        }
        return { pubkey: pk, isSigner: false, isWritable: Boolean(acc.isWritable) }
      })
      preInstructions.push({ programId: progBytes, accounts: preAccounts, data: dataBytes })
    }
  }

  // Validate setupAtas (max 5; forbidden on Tag 0x14 PRIVATE and Tag 0x14 unwrapWsol)
  const setupAtas: ValidatedSetupAta[] = []
  const seenSetupAtas = new Set<string>()
  if (Array.isArray(body.setupAtas) && body.setupAtas.length > 0) {
    if (body.setupAtas.length > MAX_SETUP_ATAS) {
      throw new FirewallError(`setupAtas supports at most ${MAX_SETUP_ATAS} entries`)
    }
    const isTokenWithdraw =
      transactMeta !== null && transactMeta.assetMode === ASSET_MODE_PUBLIC && !transactMeta.unwrapWsol
    if (!isTokenWithdraw && !execMeta) {
      throw new FirewallError(
        'setupAtas are only permitted for ExecViaEscrow (Tag 0x15) or SPL/Token-2022 Withdraw (Tag 0x14)',
      )
    }
    const writableExecRouterPubkeys = new Set<string>()
    if (execMeta) {
      for (let i = execMeta.routerAccountsStartIdx; i < execMeta.routerAccountsEndIdx; i++) {
        const acc = single.decodedAccounts[i]!
        if (acc.isWritable) {
          writableExecRouterPubkeys.add(base58Encode(acc.pubkey))
        }
      }
    }
    let intermediateEscrowAtaCount = 0

    for (const req of body.setupAtas) {
      if (
        !req ||
        (req.tokenProgram !== CLASSIC_TOKEN_PROGRAM_ID_STR &&
          req.tokenProgram !== TOKEN_2022_PROGRAM_ID_STR) ||
        !isValidBase58PubkeyLen(req.owner) ||
        !isValidBase58PubkeyLen(req.mint)
      ) {
        throw new FirewallError('Invalid setupAtas entry')
      }
      let ownerBytes: Uint8Array
      let mintBytes: Uint8Array
      let tpBytes: Uint8Array
      try {
        ownerBytes = base58Decode(req.owner, 44)
        mintBytes = base58Decode(req.mint, 44)
        tpBytes = base58Decode(req.tokenProgram, 44)
      } catch {
        throw new FirewallError('Invalid base58 pubkey in setupAtas')
      }
      if (ownerBytes.length !== 32 || mintBytes.length !== 32 || tpBytes.length !== 32) {
        throw new FirewallError('Invalid pubkey length in setupAtas')
      }
      const ata = deriveAta(ownerBytes, tpBytes, mintBytes)
      const ataB58 = base58Encode(ata)
      const forbiddenSetupPdas: Uint8Array[] = [
        rootsPda,
        guardianPda,
        ...(transactVaultGuardBytes ? [transactVaultGuardBytes] : []),
        ...(execVaultGuardInBytes ? [execVaultGuardInBytes] : []),
        ...(execVaultGuardOutBytes ? [execVaultGuardOutBytes] : []),
      ]
      if (
        forbiddenSetupPdas.some(
          (pda) => bytesEqual(ownerBytes, pda) || bytesEqual(mintBytes, pda) || bytesEqual(ata, pda),
        )
      ) {
        throw new FirewallError('setupAtas cannot reference GlobalRootHistory, PoolGuardian, or VaultGuard PDAs')
      }
      if (seenSetupAtas.has(ataB58)) continue

      const ownerIsFeeOwner = feeOwnerPubkeys.some((p) => bytesEqual(ownerBytes, p))
      const matchesExecInMintAndProg =
        execMeta !== null &&
        req.mint === execMeta.mintIn &&
        req.tokenProgram === execMeta.tokenProgIn
      const matchesExecOutMintAndProg =
        execMeta !== null &&
        req.mint === execMeta.mintOut &&
        req.tokenProgram === execMeta.tokenProgOut
      const isAllowedPda =
        execMeta !== null &&
        ((req.owner === vaultAuthB58 &&
          (matchesExecInMintAndProg || matchesExecOutMintAndProg)) ||
          (req.owner === execMeta.escrowPda &&
            ((matchesExecInMintAndProg && !execMeta.nativeSolIn && ataB58 === execMeta.escrowIn) ||
              (matchesExecOutMintAndProg && !execMeta.nativeSolOut && ataB58 === execMeta.escrowOut))))
      const isIntermediateEscrowAta =
        execMeta !== null &&
        req.owner === execMeta.escrowPda &&
        req.mint !== execMeta.mintIn &&
        req.mint !== execMeta.mintOut &&
        writableExecRouterPubkeys.has(ataB58)
      if (isIntermediateEscrowAta) {
        intermediateEscrowAtaCount += 1
        if (intermediateEscrowAtaCount > MAX_INTERMEDIATE_ESCROW_SETUP_ATAS) {
          throw new FirewallError(
            `At most ${MAX_INTERMEDIATE_ESCROW_SETUP_ATAS} intermediate-hop escrow setupAtas are permitted`,
          )
        }
      }
      const isWithdrawRecipientAta =
        isTokenWithdraw &&
        ataB58 === transactMeta!.recipientAccount &&
        req.mint === transactMeta!.mint &&
        req.tokenProgram === transactMeta!.tokenProgram
      const isFeeWithdrawAta =
        isTokenWithdraw &&
        transactMeta!.relayerFee > 0n &&
        ownerIsFeeOwner &&
        cfg.acceptedFeeMints.has(req.mint) &&
        ataB58 === transactMeta!.feeRecipient &&
        req.mint === transactMeta!.mint &&
        req.tokenProgram === transactMeta!.tokenProgram
      const isFeeExecAta =
        execMeta !== null &&
        execMeta.relayerFee > 0n &&
        ownerIsFeeOwner &&
        cfg.acceptedFeeMints.has(req.mint) &&
        req.mint === execMeta.feeMint &&
        req.tokenProgram === execMeta.feeTokenProg &&
        ataB58 === execMeta.feeRecipient

      if (
        !isAllowedPda &&
        !isIntermediateEscrowAta &&
        !isWithdrawRecipientAta &&
        !isFeeWithdrawAta &&
        !isFeeExecAta
      ) {
        throw new FirewallError(
          'setupAtas only allowed for active ExecViaEscrow vault/escrow ATAs (including writable intermediate-hop escrow ATAs), allowlisted fee owner ATA, or SPL/Token-2022 Withdraw recipient ATA',
        )
      }
      let role: SetupAtaRole = 'vault_or_escrow'
      if (isWithdrawRecipientAta) {
        role = 'withdraw_recipient'
      } else if (isIntermediateEscrowAta) {
        role = 'intermediate_escrow'
      } else if (isFeeWithdrawAta || isFeeExecAta) {
        role = 'relayer_fee'
      }
      seenSetupAtas.add(ataB58)
      setupAtas.push({
        owner: ownerBytes,
        mint: mintBytes,
        tokenProgram: tpBytes,
        ata,
        role,
        ...(isWithdrawRecipientAta ? { isWithdrawRecipientAta: true } : {}),
      })
    }
  }

  // Verify protocol-enforced fee channels (honoring cold FEE_OWNER_PUBKEY when configured)
  let watchedRelayerFeeAta: string | null = null
  let watchedRelayerFeeMint: string | null = null
  let nativeSolFeeToRelayer = 0n
  let nativeSolFeeRecipient: string | null = null

  if (transactMeta && transactMeta.assetMode === ASSET_MODE_PUBLIC && transactMeta.relayerFee > 0n) {
    if (transactMeta.unwrapWsol) {
      if (!transactMeta.feeRecipient || !feeOwnerB58Set.has(transactMeta.feeRecipient)) {
        throw new FirewallError(
          'Withdraw (unwrapWsol) relayer_fee > 0 requires feeRecipient to match configured fee owner',
        )
      }
      nativeSolFeeToRelayer = transactMeta.relayerFee
      nativeSolFeeRecipient = transactMeta.feeRecipient
    } else if (transactMeta.mint && transactMeta.tokenProgram) {
      const tpBytes = base58Decode(transactMeta.tokenProgram)
      const mintBytes = base58Decode(transactMeta.mint)
      const matched = feeOwnerPubkeys
        .map((pk) => base58Encode(deriveAta(pk, tpBytes, mintBytes)))
        .find((ata) => ata === transactMeta.feeRecipient)
      if (!matched) {
        throw new FirewallError(
          'SPL/Token-2022 Withdraw relayer_fee > 0 requires feeRecipient to match configured fee owner ATA',
        )
      }
      watchedRelayerFeeAta = matched
      watchedRelayerFeeMint = transactMeta.mint
    }
  } else if (execMeta && execMeta.relayerFee > 0n) {
    const feeTpBytes = base58Decode(execMeta.feeTokenProg)
    const feeMintBytes = base58Decode(execMeta.feeMint)
    const matched = feeOwnerPubkeys
      .map((pk) => base58Encode(deriveAta(pk, feeTpBytes, feeMintBytes)))
      .find((ata) => ata === execMeta.feeRecipient)
    if (!matched) {
      throw new FirewallError(
        'ExecViaEscrow relayer_fee > 0 requires feeRecipient to match configured fee owner ATA',
      )
    }
    watchedRelayerFeeAta = matched
    watchedRelayerFeeMint = execMeta.feeMint
  }

  // Untrusted CPI classification: unaudited Tag 0x15 router, Token-2022 TransferHook, or non-allowlisted T22 leg/setupAta
  const hasUntrustedCpiTarget = Boolean(
    (execMeta &&
      (!cfg.auditedSwapRouters.has(execMeta.targetProgramId) ||
        execMeta.hasTrailingHookAccounts ||
        (execMeta.tokenProgIn === TOKEN_2022_PROGRAM_ID_STR && !cfg.acceptedFeeMints.has(execMeta.mintIn)) ||
        (execMeta.tokenProgOut === TOKEN_2022_PROGRAM_ID_STR && !cfg.acceptedFeeMints.has(execMeta.mintOut)))) ||
      setupAtas.some(
        (s) =>
          base58Encode(s.tokenProgram) === TOKEN_2022_PROGRAM_ID_STR &&
          !cfg.acceptedFeeMints.has(base58Encode(s.mint)),
      ) ||
      (transactMeta &&
        transactMeta.assetMode === ASSET_MODE_PUBLIC &&
        (transactMeta.hasTrailingHookAccounts ||
          (transactMeta.tokenProgram === TOKEN_2022_PROGRAM_ID_STR &&
            transactMeta.mint !== null &&
            !cfg.acceptedFeeMints.has(transactMeta.mint)))),
  )

  return {
    isBatch: false,
    audrenInstructions: [single],
    opKind: single.opKind,
    tag: single.tag,
    ixData: single.ixData,
    decodedAccounts: single.decodedAccounts,
    nullifiers: single.nullifiers,
    poolId: single.poolId,
    outLaneId: single.outLaneId,
    pages: single.pages,
    setupAtas,
    preInstructions,
    transactMeta,
    execMeta,
    shieldedCm2Fee: single.shieldedCm2Fee,
    shieldedCm2Fees: single.shieldedCm2Fee ? [single.shieldedCm2Fee] : [],
    watchedRelayerFeeAta,
    watchedRelayerFeeMint,
    nativeSolFeeToRelayer,
    nativeSolFeeRecipient,
    hasUntrustedCpiTarget,
  }
}
