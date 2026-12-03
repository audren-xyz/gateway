import {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUDREN_PROGRAM_ID as DEFAULT_AUDREN_PROGRAM_ID_STR,
  AUTO_OPEN_MEMO_REM_THRESHOLD,
  AUTO_OPEN_NF_REM_THRESHOLD,
  AUTO_OPEN_SUBROOT_SLOT_THRESHOLD,
  AUTO_OPEN_SUBTREE_REM_THRESHOLD,
  CU_LIMIT_EXEC_VIA_ESCROW_BASE,
  CU_LIMIT_OPEN_PAGE,
  CU_LIMIT_TRANSACT_FULL_EXIT,
  CU_LIMIT_TRANSACT_PRIVATE,
  CU_LIMIT_TRANSACT_WITHDRAW,
  CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
  CU_LIMIT_TRIP_SOUNDNESS_CANARY,
  EPOCH_RING_LEN,
  EXEC_EXT_FLAG_NATIVE_SOL_OUT,
  EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS,
  EXEC_FLAG_EXTENDED,
  EXEC_FLAG_FEE_ON_OUTPUT,
  EXEC_FLAG_NATIVE_SOL_IN,
  EXEC_FLAG_REFUND_LEFTOVER,
  EXEC_FLAG_ZERO_OUTPUT,
  MAX_ROOT_EPOCH_INTERVAL,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  NF_PAGE_LEN,
  NF_PER_PAGE,
  NUM_ESCROW_SHARDS,
  NUM_LANES,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SUBROOT,
  OPEN_PAGE_KIND_SUBTREE,
  OPEN_PAGE_MEMO_LOOKAHEAD_SLOT,
  OPEN_PAGE_WIRE_LEN,
  PAUSE_HARD_FREEZE,
  PAUSE_OPEN,
  PAUSE_SOFT,
  PROTOCOL_VERSION,
  ROOTS_MAGIC,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  RT_OFF_BUMP,
  RT_OFF_EPOCH_COUNT,
  RT_OFF_EPOCH_CURSOR,
  RT_OFF_EPOCH_INTERVAL,
  RT_OFF_LATEST_SLOT,
  RT_OFF_POOL_ID,
  RT_OFF_SAME_SLOT_BUMPED,
  RT_OFF_SLOT_COUNT,
  RT_OFF_SLOT_CURSOR,
  RT_OFF_STABLE_EPOCH_ID,
  RT_OFF_STABLE_SLOT,
  RT_OFF_VERSION,
  SLOT_RING_LEN,
  SUBROOTS_PER_PAGE,
  SUBROOT_PAGE_LEN,
  SUBTREE_LEAVES,
  SUBTREE_PAGE_LEN,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  TAG_INIT_ROOT_HISTORY,
  TAG_OPEN_PAGE,
  TAG_TRANSACT,
  TAG_TRIP_SOUNDNESS_CANARY,
  VK_ID_DEFAULT,
  WITHDRAW_FLAG_UNWRAP_WSOL,
  buildOpenPageInstruction,
  decodeLaneHeader,
  decodePoolGuardian,
  decodePoolState,
  decodeVaultGuard,
  decayedVaultGuardUsed,
  deriveEscrowPdaSync,
  deriveGuardianPdaSync,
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
  deriveVaultGuardPdaSync,
  deterministicNoteRentFee,
  evaluateVaultGuardOutflow,
  inspectToken2022UnsafeSelfPay,
  planAutoOpenPages,
  tryDecryptAndVerifyX25519StaticMemo,
  type DecodedLaneHeader,
  type DecodedPoolState,
  type FullViewingKey,
} from '@audren-xyz/sdk'
import { TRUSTED_FREEZE_AUTHORITY_MINTS } from '../config'
import type { SolanaAccountMeta, SolanaInstruction } from '../types'
import {
  CLASSIC_TOKEN_PROGRAM_ID_STR,
  SYSTEM_PROGRAM_ID,
  TOKEN_2022_PROGRAM_ID_STR,
  WSOL_MINT_STR,
  base58Decode,
  base58Encode,
  bytesEqual,
  deriveAta,
  readU16le,
  readU32le,
  readU64le,
} from './codec'

export {
  ASSET_MODE_PRIVATE,
  ASSET_MODE_PUBLIC,
  AUTO_OPEN_MEMO_REM_THRESHOLD,
  AUTO_OPEN_NF_REM_THRESHOLD,
  AUTO_OPEN_SUBROOT_SLOT_THRESHOLD,
  AUTO_OPEN_SUBTREE_REM_THRESHOLD,
  CU_LIMIT_EXEC_VIA_ESCROW_BASE,
  CU_LIMIT_OPEN_PAGE,
  CU_LIMIT_TRANSACT_FULL_EXIT,
  CU_LIMIT_TRANSACT_PRIVATE,
  CU_LIMIT_TRANSACT_WITHDRAW,
  CU_LIMIT_TRANSACT_WITHDRAW_HOOK,
  CU_LIMIT_TRIP_SOUNDNESS_CANARY,
  DEFAULT_AUDREN_PROGRAM_ID_STR,
  EPOCH_RING_LEN,
  EXEC_EXT_FLAG_NATIVE_SOL_OUT,
  EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS,
  EXEC_FLAG_EXTENDED,
  EXEC_FLAG_FEE_ON_OUTPUT,
  EXEC_FLAG_NATIVE_SOL_IN,
  EXEC_FLAG_REFUND_LEFTOVER,
  EXEC_FLAG_ZERO_OUTPUT,
  MEMO_ENTRY_WIRE_LEN,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  NF_PAGE_LEN,
  NF_PER_PAGE,
  NUM_ESCROW_SHARDS,
  NUM_LANES,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SUBROOT,
  OPEN_PAGE_KIND_SUBTREE,
  OPEN_PAGE_MEMO_LOOKAHEAD_SLOT,
  OPEN_PAGE_WIRE_LEN,
  PAUSE_HARD_FREEZE,
  PAUSE_OPEN,
  PAUSE_SOFT,
  PROTOCOL_VERSION,
  ROOT_RING_EPOCH,
  ROOT_RING_SLOT,
  SLOT_RING_LEN,
  SUBROOTS_PER_PAGE,
  SUBROOT_PAGE_LEN,
  SUBTREE_LEAVES,
  SUBTREE_PAGE_LEN,
  TAG_DEPOSIT,
  TAG_EXEC_VIA_ESCROW,
  TAG_INIT_ROOT_HISTORY,
  TAG_OPEN_PAGE,
  TAG_TRANSACT,
  TAG_TRIP_SOUNDNESS_CANARY,
  VK_ID_DEFAULT,
  WITHDRAW_FLAG_UNWRAP_WSOL,
  decodeLaneHeader,
  decodePoolGuardian,
  decodePoolState,
  decodeVaultGuard,
  decayedVaultGuardUsed,
  deterministicNoteRentFee,
  evaluateVaultGuardOutflow,
  planAutoOpenPages,
  type DecodedLaneHeader,
  type DecodedPoolState,
}

const toPdaBytes = (derived: { addressBytes: Uint8Array; bump: number }) => ({
  address: derived.addressBytes,
  bump: derived.bump,
})

export const derivePoolPda = (poolId: number, programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR) =>
  toPdaBytes(derivePoolPdaSync(poolId, programId))
export const deriveVaultAuthPda = (poolId: number, programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR) =>
  toPdaBytes(deriveVaultAuthPdaSync(poolId, programId))
export const deriveLanePda = (
  poolId: number,
  laneId: number,
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
) => toPdaBytes(deriveLanePdaSync(poolId, laneId, programId))
export const deriveLaneRentVaultPda = (
  poolId: number,
  laneId: number,
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
) => toPdaBytes(deriveLaneRentVaultPdaSync(poolId, laneId, programId))
export const deriveSubtreePda = (
  poolId: number,
  laneId: number,
  seq: bigint,
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
) => toPdaBytes(deriveSubtreePdaSync(poolId, laneId, seq, programId))
export const deriveSubrootPda = (
  poolId: number,
  laneId: number,
  seq: bigint,
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
) => toPdaBytes(deriveSubrootPdaSync(poolId, laneId, seq, programId))
export const deriveMemoPda = (
  poolId: number,
  laneId: number,
  seq: bigint,
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
) => toPdaBytes(deriveMemoPdaSync(poolId, laneId, seq, programId))
export const deriveNfPagePda = (
  poolId: number,
  laneId: number,
  seq: bigint,
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
) => toPdaBytes(deriveNfPagePdaSync(poolId, laneId, seq, programId))
export const deriveRootsPda = (poolId: number, programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR) =>
  toPdaBytes(deriveRootsPdaSync(poolId, programId))
export const deriveNullifierPda = (
  poolId: number,
  nf32: Uint8Array,
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
) => toPdaBytes(deriveNullifierPdaSync(poolId, nf32, programId))
export const deriveEscrowPda = (
  poolId: number,
  shardId: number,
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
) => toPdaBytes(deriveEscrowPdaSync(poolId, shardId, programId))
export const deriveUnwrapPda = (
  poolId: number,
  nf0: Uint8Array,
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
) => toPdaBytes(deriveUnwrapPdaSync(poolId, nf0, programId))
export const deriveGuardianPda = (
  poolId: number,
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
) => toPdaBytes(deriveGuardianPdaSync(poolId, programId))
export const deriveVaultGuardPda = (
  poolId: number,
  mint: string | Uint8Array,
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
) => toPdaBytes(deriveVaultGuardPdaSync(poolId, mint, programId))

export interface DecodedGlobalRootHistoryHeader {
  version: number
  bump: number
  slotCursor: number
  poolId: number
  epochCursor: number
  slotCount: number
  epochCount: number
  sameSlotBumped: boolean
  latestSlot: bigint
  stableEpochId: bigint
  stableSlot: bigint
  epochInterval: bigint
}

const ASCII_DECODER = new TextDecoder('ascii')

export function decodeGlobalRootHistoryHeader(data: Uint8Array): DecodedGlobalRootHistoryHeader {
  if (data.byteLength < 64 || ASCII_DECODER.decode(data.subarray(0, 8)) !== ROOTS_MAGIC) {
    throw new Error(`Invalid GlobalRootHistory header (len=${data.byteLength})`)
  }
  const version = data[RT_OFF_VERSION]!
  if (version !== PROTOCOL_VERSION) {
    throw new Error(`Invalid GlobalRootHistory version=${version}`)
  }
  const dv = new DataView(data.buffer, data.byteOffset, data.byteLength)
  const slotCursor = dv.getUint16(RT_OFF_SLOT_CURSOR, true)
  const epochCursor = dv.getUint16(RT_OFF_EPOCH_CURSOR, true)
  const slotCount = dv.getUint16(RT_OFF_SLOT_COUNT, true)
  const epochCount = dv.getUint16(RT_OFF_EPOCH_COUNT, true)
  const sameSlotBumpedRaw = data[RT_OFF_SAME_SLOT_BUMPED]!
  const epochInterval = dv.getBigUint64(RT_OFF_EPOCH_INTERVAL, true)
  if (
    slotCount < 1 ||
    slotCount > SLOT_RING_LEN ||
    slotCursor >= slotCount ||
    epochCount < 1 ||
    epochCount > EPOCH_RING_LEN ||
    epochCursor >= epochCount ||
    sameSlotBumpedRaw > 1 ||
    epochInterval < 1n ||
    epochInterval > MAX_ROOT_EPOCH_INTERVAL
  ) {
    throw new Error('Malformed GlobalRootHistory header counters')
  }
  return {
    version,
    bump: data[RT_OFF_BUMP]!,
    slotCursor,
    poolId: dv.getUint32(RT_OFF_POOL_ID, true),
    epochCursor,
    slotCount,
    epochCount,
    sameSlotBumped: sameSlotBumpedRaw !== 0,
    latestSlot: dv.getBigUint64(RT_OFF_LATEST_SLOT, true),
    stableEpochId: dv.getBigUint64(RT_OFF_STABLE_EPOCH_ID, true),
    stableSlot: dv.getBigUint64(RT_OFF_STABLE_SLOT, true),
    epochInterval,
  }
}

export const CLASSIC_SPL_ATA_LEN = 165
export const TOKEN_2022_BASE_ATA_LEN = 170

const TOKEN_2022_ACCOUNT_TYPE_OFFSET = 165
const TOKEN_2022_ACCOUNT_TYPE_MINT = 1
const TOKEN_2022_TLV_START = 166
const TOKEN_2022_EXT_TRANSFER_FEE_CONFIG = 1
const TOKEN_2022_EXT_DEFAULT_ACCOUNT_STATE = 6
const TOKEN_2022_EXT_NON_TRANSFERABLE = 9
const TOKEN_2022_EXT_INTEREST_BEARING_CONFIG = 10
const TOKEN_2022_EXT_TRANSFER_HOOK = 14
const TOKEN_2022_EXT_SCALED_UI_AMOUNT = 25
const TOKEN_2022_EXT_PAUSABLE = 26

export interface MintSafetyInfo {
  safeForSelfPay: boolean
  hasFreezeAuthority: boolean
  hasUntrustedFreezeAuthority: boolean
  hasPausableExt: boolean
  hasMutableTransferFeeAuthority: boolean
  hasUnsafeToken2022Ext: boolean
  hasTransferFeeConfigExt: boolean
  ataByteLen: number
  reason: string | null
}

function isSupportedTokenProgram(programB58: string): boolean {
  return programB58 === CLASSIC_TOKEN_PROGRAM_ID_STR || programB58 === TOKEN_2022_PROGRAM_ID_STR
}

export function computeToken2022AtaByteLen(
  tokenProgram: string | null | undefined,
  mintBytes: Uint8Array | null | undefined,
): number {
  if (tokenProgram !== TOKEN_2022_PROGRAM_ID_STR) return CLASSIC_SPL_ATA_LEN
  if (
    !mintBytes ||
    mintBytes.byteLength <= TOKEN_2022_TLV_START ||
    mintBytes[TOKEN_2022_ACCOUNT_TYPE_OFFSET] !== TOKEN_2022_ACCOUNT_TYPE_MINT
  ) {
    return TOKEN_2022_BASE_ATA_LEN
  }
  let hasTransferFee = false
  let hasNonTransferable = false
  let hasTransferHook = false
  let hasPausable = false
  const dv = new DataView(mintBytes.buffer, mintBytes.byteOffset, mintBytes.byteLength)
  let pos = TOKEN_2022_TLV_START
  while (pos + 4 <= mintBytes.byteLength) {
    const extType = dv.getUint16(pos, true)
    if (extType === 0) break
    const extLen = dv.getUint16(pos + 2, true)
    const valEnd = pos + 4 + extLen
    if (valEnd > mintBytes.byteLength) break
    if (extType === TOKEN_2022_EXT_TRANSFER_FEE_CONFIG && extLen >= 108) hasTransferFee = true
    else if (extType === TOKEN_2022_EXT_NON_TRANSFERABLE) hasNonTransferable = true
    else if (extType === TOKEN_2022_EXT_TRANSFER_HOOK && extLen >= 64) hasTransferHook = true
    else if (extType === TOKEN_2022_EXT_PAUSABLE) hasPausable = true
    pos = valEnd
  }
  return (
    TOKEN_2022_BASE_ATA_LEN +
    (hasTransferFee ? 12 : 0) +
    (hasNonTransferable ? 4 : 0) +
    (hasTransferHook ? 5 : 0) +
    (hasPausable ? 4 : 0)
  )
}

/**
 * Inspect raw SPL / Token-2022 mint bytes to verify self-pay fee safety:
 * rejects untrusted FreezeAuthority, Pausable, DefaultAccountState=Frozen, mutable TransferFeeConfig
 * authority, TransferFeeConfig > 500 bps, PermanentDelegate, NonTransferable, TransferHook,
 * ScaledUiAmount, and InterestBearingConfig (TLV 10).
 */
export function parseMintSafetyInfo(
  mint: string,
  tokenProgram: string,
  mintBytes: Uint8Array | null | undefined,
  trustedFreezeMints: ReadonlySet<string> = TRUSTED_FREEZE_AUTHORITY_MINTS,
): MintSafetyInfo {
  if (mint === WSOL_MINT_STR) {
    return {
      safeForSelfPay: true,
      hasFreezeAuthority: false,
      hasUntrustedFreezeAuthority: false,
      hasPausableExt: false,
      hasMutableTransferFeeAuthority: false,
      hasUnsafeToken2022Ext: false,
      hasTransferFeeConfigExt: false,
      ataByteLen: CLASSIC_SPL_ATA_LEN,
      reason: null,
    }
  }
  const defaultAtaByteLen =
    tokenProgram === TOKEN_2022_PROGRAM_ID_STR ? TOKEN_2022_BASE_ATA_LEN : CLASSIC_SPL_ATA_LEN
  if (!isSupportedTokenProgram(tokenProgram) || !mintBytes || mintBytes.byteLength < 82 || mintBytes[45] !== 1) {
    return {
      safeForSelfPay: false,
      hasFreezeAuthority: false,
      hasUntrustedFreezeAuthority: false,
      hasPausableExt: false,
      hasMutableTransferFeeAuthority: false,
      hasUnsafeToken2022Ext: true,
      hasTransferFeeConfigExt: false,
      ataByteLen: defaultAtaByteLen,
      reason: 'Invalid or uninitialized mint account',
    }
  }
  if (tokenProgram === CLASSIC_TOKEN_PROGRAM_ID_STR && mintBytes.byteLength !== 82) {
    return {
      safeForSelfPay: false,
      hasFreezeAuthority: false,
      hasUntrustedFreezeAuthority: false,
      hasPausableExt: false,
      hasMutableTransferFeeAuthority: false,
      hasUnsafeToken2022Ext: true,
      hasTransferFeeConfigExt: false,
      ataByteLen: CLASSIC_SPL_ATA_LEN,
      reason: 'Invalid classic SPL mint account length',
    }
  }
  const freezeOpt = readU32le(mintBytes, 46)
  if (freezeOpt !== 0 && freezeOpt !== 1) {
    return {
      safeForSelfPay: false,
      hasFreezeAuthority: true,
      hasUntrustedFreezeAuthority: true,
      hasPausableExt: false,
      hasMutableTransferFeeAuthority: false,
      hasUnsafeToken2022Ext: true,
      hasTransferFeeConfigExt: false,
      ataByteLen: defaultAtaByteLen,
      reason: 'Malformed SPL freeze_authority option tag',
    }
  }
  const hasFreezeAuthority = freezeOpt === 1
  const hasUntrustedFreezeAuthority = hasFreezeAuthority && !trustedFreezeMints.has(mint)

  let hasPausableExt = false
  let hasMutableTransferFeeAuthority = false
  let hasUnsafeToken2022Ext = false
  let hasTransferFeeConfigExt = false

  if (tokenProgram === TOKEN_2022_PROGRAM_ID_STR && mintBytes.byteLength !== 82) {
    if (
      mintBytes.byteLength <= TOKEN_2022_ACCOUNT_TYPE_OFFSET ||
      mintBytes[TOKEN_2022_ACCOUNT_TYPE_OFFSET] !== TOKEN_2022_ACCOUNT_TYPE_MINT ||
      !mintBytes.subarray(82, TOKEN_2022_ACCOUNT_TYPE_OFFSET).every((b) => b === 0)
    ) {
      hasUnsafeToken2022Ext = true
    } else {
      hasUnsafeToken2022Ext = inspectToken2022UnsafeSelfPay(mintBytes)
      const dv = new DataView(mintBytes.buffer, mintBytes.byteOffset, mintBytes.byteLength)
      let pos = TOKEN_2022_TLV_START
      while (pos + 4 <= mintBytes.byteLength) {
        const extType = dv.getUint16(pos, true)
        if (extType === 0) break
        const extLen = dv.getUint16(pos + 2, true)
        const valStart = pos + 4
        const valEnd = valStart + extLen
        if (valEnd > mintBytes.byteLength) {
          hasUnsafeToken2022Ext = true
          break
        }
        if (extType === TOKEN_2022_EXT_PAUSABLE) {
          hasPausableExt = true
        } else if (extType === TOKEN_2022_EXT_DEFAULT_ACCOUNT_STATE) {
          if (extLen < 1 || mintBytes[valStart] === 2) hasUnsafeToken2022Ext = true
        } else if (
          extType === TOKEN_2022_EXT_SCALED_UI_AMOUNT ||
          extType === TOKEN_2022_EXT_INTEREST_BEARING_CONFIG
        ) {
          hasUnsafeToken2022Ext = true
        } else if (extType === TOKEN_2022_EXT_TRANSFER_HOOK) {
          if (extLen < 64) {
            hasUnsafeToken2022Ext = true
          } else {
            for (let i = 0; i < 64; i++) {
              if (mintBytes[valStart + i] !== 0) {
                hasUnsafeToken2022Ext = true
                break
              }
            }
          }
        } else if (extType === TOKEN_2022_EXT_TRANSFER_FEE_CONFIG) {
          if (extLen < 108) {
            hasUnsafeToken2022Ext = true
          } else {
            hasTransferFeeConfigExt = true
            for (let i = 0; i < 32; i++) {
              if (mintBytes[valStart + i] !== 0) {
                hasMutableTransferFeeAuthority = true
                break
              }
            }
          }
        }
        pos = valEnd
      }
    }
  }

  let reason: string | null = null
  if (hasPausableExt) reason = 'Token-2022 mint carries Pausable extension'
  else if (hasMutableTransferFeeAuthority) reason = 'Token-2022 mint carries mutable transfer_fee_config_authority'
  else if (hasUntrustedFreezeAuthority) reason = 'Mint carries untrusted FreezeAuthority'
  else if (hasUnsafeToken2022Ext) reason = 'Token-2022 mint carries extensions excluded from self-pay fee credit'

  return {
    safeForSelfPay: reason === null,
    hasFreezeAuthority,
    hasUntrustedFreezeAuthority,
    hasPausableExt,
    hasMutableTransferFeeAuthority,
    hasUnsafeToken2022Ext,
    hasTransferFeeConfigExt,
    ataByteLen: computeToken2022AtaByteLen(tokenProgram, mintBytes),
    reason,
  }
}

export const OPEN_PAGE_BUMP_PADDING_THRESHOLD = 240
export const OPEN_PAGE_CU_PER_BUMP_RETRY = 1_500

export function computeOpenPageCuLimitForBump(bump: number): number {
  const clamped = Math.max(0, Math.min(255, Math.trunc(bump)))
  return (
    CU_LIMIT_OPEN_PAGE +
    (clamped < OPEN_PAGE_BUMP_PADDING_THRESHOLD
      ? (OPEN_PAGE_BUMP_PADDING_THRESHOLD - clamped) * OPEN_PAGE_CU_PER_BUMP_RETRY
      : 0)
  )
}

export function deriveOpenPageBumpFromIx(
  openIx: SolanaInstruction,
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
): number {
  if (openIx.data.length !== OPEN_PAGE_WIRE_LEN || openIx.data[0] !== TAG_OPEN_PAGE) return 255
  const pageKind = openIx.data[1]!
  const poolId = readU32le(openIx.data, 2)
  const laneId = openIx.data[6]!
  const pageSeq = readU64le(openIx.data, 7)
  if (pageKind === OPEN_PAGE_KIND_SUBTREE) return deriveSubtreePda(poolId, laneId, pageSeq, programId).bump
  if (pageKind === OPEN_PAGE_KIND_SUBROOT) return deriveSubrootPda(poolId, laneId, pageSeq, programId).bump
  if (pageKind === OPEN_PAGE_KIND_MEMO) return deriveMemoPda(poolId, laneId, pageSeq, programId).bump
  if (pageKind === OPEN_PAGE_KIND_NULLIFIER) return deriveNfPagePda(poolId, laneId, pageSeq, programId).bump
  return 255
}

export function computeOpenPageIxCuLimit(
  openIx: SolanaInstruction,
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
): number {
  return computeOpenPageCuLimitForBump(deriveOpenPageBumpFromIx(openIx, programId))
}

export function buildOpenPageSolanaIx(params: {
  payer: string
  pageKind: number
  poolId: number
  laneId: number
  pageSeq: bigint
  maxPayerDeficit?: bigint
  programId?: string
}): SolanaInstruction {
  const ix = buildOpenPageInstruction({
    payer: params.payer,
    pageKind: params.pageKind,
    poolId: params.poolId,
    laneId: params.laneId,
    pageSeq: params.pageSeq,
    maxPayerDeficit: params.maxPayerDeficit,
    programId: params.programId,
  })
  return {
    programId: base58Decode(ix.programId),
    accounts: ix.accounts.map((a) => ({
      pubkey: base58Decode(a.pubkey),
      isSigner: a.isSigner,
      isWritable: a.isWritable,
    })),
    data: ix.data,
  }
}

function popcount3(mask: number): number {
  return (mask & 1) + ((mask >> 1) & 1) + ((mask >> 2) & 1)
}

function isAllZero32(b: Uint8Array): boolean {
  for (let i = 0; i < 32; i++) if (b[i] !== 0) return false
  return true
}

function isValidRootRing(rootRingKind: number, rootRingIdx: number): boolean {
  if (rootRingKind === ROOT_RING_SLOT) return rootRingIdx < SLOT_RING_LEN
  if (rootRingKind === ROOT_RING_EPOCH) return rootRingIdx < EPOCH_RING_LEN
  return false
}

export function extractNullifierPdas(tag: number, accounts: SolanaAccountMeta[]): string[] {
  if ((tag !== TAG_TRANSACT && tag !== TAG_EXEC_VIA_ESCROW) || accounts.length < 12) return []
  const out = [base58Encode(accounts[3]!.pubkey)]
  if (!bytesEqual(accounts[4]!.pubkey, SYSTEM_PROGRAM_ID)) {
    out.push(base58Encode(accounts[4]!.pubkey))
  }
  return out
}

export interface ParsedPageAccounts {
  outSub: string
  outRoot: string
  outMemo: string
  nfPage: string
  nextSub: string | null
  nextMemo: string | null
  nextNf: string | null
}

export interface ParsedTransactMeta extends ParsedPageAccounts {
  poolId: number
  vkId: number
  outLaneId: number
  outputMask: number
  outputCount: number
  assetMode: number
  flags: number
  rootRingKind: number
  rootRingIdx: number
  unwrapWsol: boolean
  opKind: 'transfer' | 'withdraw'
  nf0: Uint8Array
  nf1: Uint8Array
  cm0: Uint8Array
  cm1: Uint8Array
  cm2: Uint8Array
  publicAmountOut: bigint
  relayerFee: bigint
  mint: string | null
  vaultAta: string | null
  tokenProgram: string | null
  recipientAccount: string | null
  feeRecipient: string | null
  vaultGuard: string | null
  hasTrailingHookAccounts: boolean
  trailingHookAccountsStartIdx: number
  cm2Memo: Uint8Array | null
}

export function parseTransactMeta(
  ixData: Uint8Array,
  accounts: SolanaAccountMeta[],
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
): ParsedTransactMeta | null {
  const FIXED_LEN = 380
  if (ixData.length < FIXED_LEN || ixData[0] !== TAG_TRANSACT || accounts.length < 12) return null
  const poolId = readU32le(ixData, 1)
  const vkId = ixData[5]!
  const outLaneId = ixData[6]!
  const outputMask = ixData[7]!
  const assetMode = ixData[8]!
  const flags = ixData[9]!
  const rootRingKind = ixData[10]!
  const rootRingIdx = ixData[11]!
  if (
    outLaneId >= NUM_LANES ||
    (outputMask & ~0x07) !== 0 ||
    (assetMode !== ASSET_MODE_PRIVATE && assetMode !== ASSET_MODE_PUBLIC) ||
    (flags & ~(0x07 | WITHDRAW_FLAG_UNWRAP_WSOL)) !== 0 ||
    !isValidRootRing(rootRingKind, rootRingIdx)
  ) {
    return null
  }
  const outputCount = popcount3(outputMask)
  if (ixData.length !== FIXED_LEN + outputCount * MEMO_ENTRY_WIRE_LEN) return null

  const unwrapWsol = (flags & WITHDRAW_FLAG_UNWRAP_WSOL) !== 0
  if (unwrapWsol && assetMode !== ASSET_MODE_PUBLIC) return null

  const nf0 = ixData.subarray(204, 236)
  const nf1 = ixData.subarray(236, 268)
  const cm0 = ixData.subarray(268, 300)
  const cm1 = ixData.subarray(300, 332)
  const cm2 = ixData.subarray(332, 364)
  const publicAmountOut = readU64le(ixData, 364)
  const relayerFee = readU64le(ixData, 372)

  if (unwrapWsol && publicAmountOut === 0n) return null
  if (assetMode === ASSET_MODE_PRIVATE && (publicAmountOut !== 0n || relayerFee !== 0n)) return null
  if (assetMode === ASSET_MODE_PUBLIC && publicAmountOut === 0n) return null

  if (isAllZero32(nf0)) return null
  if (!bytesEqual(accounts[1]!.pubkey, derivePoolPda(poolId, programId).address)) return null
  if (!bytesEqual(accounts[2]!.pubkey, deriveRootsPda(poolId, programId).address)) return null
  if (!bytesEqual(accounts[3]!.pubkey, deriveNullifierPda(poolId, nf0, programId).address)) return null
  if (isAllZero32(nf1)) {
    if (!bytesEqual(accounts[4]!.pubkey, SYSTEM_PROGRAM_ID)) return null
  } else {
    if (bytesEqual(nf0, nf1)) return null
    if (!bytesEqual(accounts[4]!.pubkey, deriveNullifierPda(poolId, nf1, programId).address)) return null
  }
  if (!bytesEqual(accounts[5]!.pubkey, deriveLanePda(poolId, outLaneId, programId).address)) return null
  if (!bytesEqual(accounts[6]!.pubkey, deriveLaneRentVaultPda(poolId, outLaneId, programId).address)) {
    return null
  }
  if (!bytesEqual(accounts[11]!.pubkey, SYSTEM_PROGRAM_ID)) return null

  const outSub = base58Encode(accounts[7]!.pubkey)
  const outRoot = base58Encode(accounts[8]!.pubkey)
  const outMemo = base58Encode(accounts[9]!.pubkey)
  const nfPage = base58Encode(accounts[10]!.pubkey)

  let cm2Memo: Uint8Array | null = null
  if ((outputMask & 0x04) !== 0) {
    const idx = (outputMask & 1) + ((outputMask >> 1) & 1)
    const off = FIXED_LEN + idx * MEMO_ENTRY_WIRE_LEN
    cm2Memo = ixData.subarray(off, off + MEMO_ENTRY_WIRE_LEN)
  }

  let mint: string | null = null
  let vaultAta: string | null = null
  let tokenProgram: string | null = null
  let recipientAccount: string | null = null
  let feeRecipient: string | null = null
  let vaultGuard: string | null = null
  let cursor = 12

  if (assetMode === ASSET_MODE_PUBLIC) {
    const minAccs = unwrapWsol ? 20 : 19
    if (accounts.length < minAccs) return null
    const expectedVaultAuth = deriveVaultAuthPda(poolId, programId).address
    if (!bytesEqual(accounts[12]!.pubkey, expectedVaultAuth)) return null
    const mintBytes = accounts[13]!.pubkey
    const vaultAtaBytes = accounts[14]!.pubkey
    const tokenProgBytes = accounts[15]!.pubkey
    mint = base58Encode(mintBytes)
    tokenProgram = base58Encode(tokenProgBytes)
    if (!isSupportedTokenProgram(tokenProgram)) return null
    const expectedVaultAta = deriveAta(expectedVaultAuth, tokenProgBytes, mintBytes)
    if (!bytesEqual(vaultAtaBytes, expectedVaultAta)) return null
    vaultAta = base58Encode(vaultAtaBytes)
    recipientAccount = base58Encode(accounts[16]!.pubkey)
    feeRecipient = base58Encode(accounts[17]!.pubkey)
    const expectedVaultGuard = deriveVaultGuardPda(poolId, mintBytes, programId).address
    if (!bytesEqual(accounts[18]!.pubkey, expectedVaultGuard) || !accounts[18]!.isWritable) {
      return null
    }
    vaultGuard = base58Encode(expectedVaultGuard)
    if (unwrapWsol) {
      if (mint !== WSOL_MINT_STR || tokenProgram !== CLASSIC_TOKEN_PROGRAM_ID_STR) return null
      if (
        !bytesEqual(accounts[19]!.pubkey, deriveUnwrapPda(poolId, nf0, programId).address) ||
        !accounts[19]!.isWritable
      ) {
        return null
      }
    }
    cursor = minAccs
  }

  const hasNextSub = (flags & 0x01) !== 0
  const hasNextMemo = (flags & 0x02) !== 0
  const hasNextNf = (flags & 0x04) !== 0
  const rolloverCount = (hasNextSub ? 1 : 0) + (hasNextMemo ? 1 : 0) + (hasNextNf ? 1 : 0)
  if (accounts.length < cursor + rolloverCount) return null
  const nextSub = hasNextSub ? base58Encode(accounts[cursor++]!.pubkey) : null
  const nextMemo = hasNextMemo ? base58Encode(accounts[cursor++]!.pubkey) : null
  const nextNf = hasNextNf ? base58Encode(accounts[cursor++]!.pubkey) : null
  const hasTrailingHookAccounts = accounts.length > cursor

  return {
    poolId,
    vkId,
    outLaneId,
    outputMask,
    outputCount,
    assetMode,
    flags,
    rootRingKind,
    rootRingIdx,
    unwrapWsol,
    opKind: assetMode === ASSET_MODE_PRIVATE ? 'transfer' : 'withdraw',
    nf0,
    nf1,
    cm0,
    cm1,
    cm2,
    publicAmountOut,
    relayerFee,
    mint,
    vaultAta,
    tokenProgram,
    recipientAccount,
    feeRecipient,
    vaultGuard,
    hasTrailingHookAccounts,
    trailingHookAccountsStartIdx: cursor,
    cm2Memo,
    outSub,
    outRoot,
    outMemo,
    nfPage,
    nextSub,
    nextMemo,
    nextNf,
  }
}

export function verifyShieldedCm2RelayerFee(
  fvk: FullViewingKey,
  meta: ParsedTransactMeta,
): { mint: string; amount: bigint } | null {
  if (meta.assetMode !== ASSET_MODE_PRIVATE || !meta.cm2Memo) return null
  const dec = tryDecryptAndVerifyX25519StaticMemo(fvk, meta.cm2Memo, meta.cm2)
  if (!dec || dec.amount <= 0n || isAllZero32(dec.mint)) return null
  return {
    mint: base58Encode(dec.mint),
    amount: dec.amount,
  }
}

export interface ParsedExecEscrowMeta extends ParsedPageAccounts {
  poolId: number
  vkId: number
  outLaneId: number
  shardId: number
  changeMask: number
  outputCount: number
  flags: number
  extFlags: number
  rootRingKind: number
  rootRingIdx: number
  feeOnOutput: boolean
  refundLeftover: boolean
  zeroOutput: boolean
  nativeSolIn: boolean
  nativeSolOut: boolean
  separateHookAccounts: boolean
  needsRootWrite: boolean
  amountIn: bigint
  minAmountOut: bigint
  relayerFee: bigint
  mintIn: string
  vaultIn: string
  escrowIn: string
  tokenProgIn: string
  vaultGuardIn: string
  mintOut: string
  vaultOut: string
  escrowOut: string
  tokenProgOut: string
  targetProgramId: string
  feeRecipient: string | null
  feeMint: string
  feeTokenProg: string
  escrowPda: string
  routerAccountsStartIdx: number
  routerAccountsEndIdx: number
  hasTrailingHookAccounts: boolean
}

export function parseExecEscrowMeta(
  ixData: Uint8Array,
  accounts: SolanaAccountMeta[],
  programId: string | Uint8Array = DEFAULT_AUDREN_PROGRAM_ID_STR,
): ParsedExecEscrowMeta | null {
  const BASE_HEADER_LEN = 560
  if (ixData.length < BASE_HEADER_LEN || ixData[0] !== TAG_EXEC_VIA_ESCROW || accounts.length < 26) {
    return null
  }
  const poolId = readU32le(ixData, 1)
  const vkId = ixData[5]!
  const outLaneId = ixData[6]!
  const shardId = ixData[7]!
  const changeMask = ixData[8]!
  const flags = ixData[9]!
  const rootRingKind = ixData[10]!
  const rootRingIdx = ixData[11]!
  const ALLOWED_FLAGS =
    0x07 |
    EXEC_FLAG_FEE_ON_OUTPUT |
    EXEC_FLAG_REFUND_LEFTOVER |
    EXEC_FLAG_ZERO_OUTPUT |
    EXEC_FLAG_NATIVE_SOL_IN |
    EXEC_FLAG_EXTENDED
  if (
    outLaneId >= NUM_LANES ||
    shardId >= NUM_ESCROW_SHARDS ||
    (changeMask & ~0x03) !== 0 ||
    (flags & ~ALLOWED_FLAGS) !== 0 ||
    !isValidRootRing(rootRingKind, rootRingIdx)
  ) {
    return null
  }
  const feeOnOutput = (flags & EXEC_FLAG_FEE_ON_OUTPUT) !== 0
  const refundLeftover = (flags & EXEC_FLAG_REFUND_LEFTOVER) !== 0
  const zeroOutput = (flags & EXEC_FLAG_ZERO_OUTPUT) !== 0
  const nativeSolIn = (flags & EXEC_FLAG_NATIVE_SOL_IN) !== 0
  const hasExtended = (flags & EXEC_FLAG_EXTENDED) !== 0

  let extFlags = 0
  let headerLen = BASE_HEADER_LEN
  if (hasExtended) {
    if (ixData.length < headerLen + 1) return null
    extFlags = ixData[headerLen++]!
    const ALLOWED_EXT_FLAGS =
      EXEC_EXT_FLAG_NATIVE_SOL_OUT | EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS
    if (extFlags === 0 || (extFlags & ~ALLOWED_EXT_FLAGS) !== 0) return null
  }
  const nativeSolOut = (extFlags & EXEC_EXT_FLAG_NATIVE_SOL_OUT) !== 0
  const separateHookAccounts = (extFlags & EXEC_EXT_FLAG_SEPARATE_HOOK_ACCOUNTS) !== 0

  let explicitRouterAccCount = 0
  if (separateHookAccounts) {
    if (ixData.length < headerLen + 1) return null
    explicitRouterAccCount = ixData[headerLen++]!
    if (explicitRouterAccCount < 1 || explicitRouterAccCount > 64) return null
  }

  const routerIxLen = readU16le(ixData, 558)
  const changeCount = (changeMask & 1) + ((changeMask >> 1) & 1)
  if (ixData.length !== headerLen + routerIxLen + changeCount * MEMO_ENTRY_WIRE_LEN) return null

  const nf0 = ixData.subarray(204, 236)
  const nf1 = ixData.subarray(236, 268)
  const outBlinding = ixData.subarray(420, 452)
  if (isAllZero32(nf0)) return null
  if (!(zeroOutput && !refundLeftover) && isAllZero32(outBlinding)) return null
  if (!bytesEqual(accounts[1]!.pubkey, derivePoolPda(poolId, programId).address)) return null
  if (!bytesEqual(accounts[2]!.pubkey, deriveRootsPda(poolId, programId).address)) return null
  if (!bytesEqual(accounts[3]!.pubkey, deriveNullifierPda(poolId, nf0, programId).address)) return null
  if (isAllZero32(nf1)) {
    if (!bytesEqual(accounts[4]!.pubkey, SYSTEM_PROGRAM_ID)) return null
  } else {
    if (bytesEqual(nf0, nf1)) return null
    if (!bytesEqual(accounts[4]!.pubkey, deriveNullifierPda(poolId, nf1, programId).address)) return null
  }
  if (!bytesEqual(accounts[5]!.pubkey, deriveLanePda(poolId, outLaneId, programId).address)) return null
  if (!bytesEqual(accounts[6]!.pubkey, deriveLaneRentVaultPda(poolId, outLaneId, programId).address)) {
    return null
  }
  if (!bytesEqual(accounts[13]!.pubkey, SYSTEM_PROGRAM_ID)) return null

  const outSub = base58Encode(accounts[7]!.pubkey)
  const outRoot = base58Encode(accounts[8]!.pubkey)
  const outMemo = base58Encode(accounts[9]!.pubkey)
  const nfPage = base58Encode(accounts[10]!.pubkey)

  const amountIn = readU64le(ixData, 364)
  const minAmountOut = readU64le(ixData, 372)
  const relayerFee = readU64le(ixData, 380)
  if (amountIn === 0n) return null
  if (feeOnOutput && relayerFee === 0n) return null
  if (zeroOutput && (feeOnOutput || minAmountOut > 0n || nativeSolOut)) return null

  const expectedVaultAuth = deriveVaultAuthPda(poolId, programId).address
  const expectedEscrow = deriveEscrowPda(poolId, shardId, programId).address
  if (!bytesEqual(accounts[11]!.pubkey, expectedEscrow)) return null
  if ((nativeSolIn || nativeSolOut) && !accounts[11]!.isWritable) return null
  const targetProgramId = base58Encode(accounts[12]!.pubkey)

  let cursor = 14
  let feeRecipient: string | null = null

  if (cursor + 6 > accounts.length) return null
  const vaInBytes = accounts[cursor++]!.pubkey
  const mintInBytes = accounts[cursor++]!.pubkey
  const vaultInBytes = accounts[cursor++]!.pubkey
  const escrowInAcc = accounts[cursor++]!
  const escrowInBytes = escrowInAcc.pubkey
  const tokenProgInBytes = accounts[cursor++]!.pubkey
  const vaultGuardInAcc = accounts[cursor++]!
  const tokenProgIn = base58Encode(tokenProgInBytes)
  const mintIn = base58Encode(mintInBytes)
  if (!bytesEqual(vaInBytes, expectedVaultAuth) || !isSupportedTokenProgram(tokenProgIn)) return null
  if (!bytesEqual(vaultInBytes, deriveAta(expectedVaultAuth, tokenProgInBytes, mintInBytes))) return null
  const expectedVaultGuardIn = deriveVaultGuardPda(poolId, mintInBytes, programId).address
  if (!bytesEqual(vaultGuardInAcc.pubkey, expectedVaultGuardIn) || !vaultGuardInAcc.isWritable) {
    return null
  }
  const vaultGuardIn = base58Encode(expectedVaultGuardIn)
  if (nativeSolIn) {
    if (mintIn !== WSOL_MINT_STR || tokenProgIn !== CLASSIC_TOKEN_PROGRAM_ID_STR) return null
    if (!escrowInAcc.isWritable) return null
    if (!bytesEqual(escrowInBytes, deriveUnwrapPda(poolId, nf0, programId).address)) return null
  } else if (!bytesEqual(escrowInBytes, deriveAta(expectedEscrow, tokenProgInBytes, mintInBytes))) {
    return null
  }
  const vaultIn = base58Encode(vaultInBytes)
  const escrowIn = base58Encode(escrowInBytes)

  if (relayerFee > 0n && !feeOnOutput) {
    if (cursor >= accounts.length) return null
    feeRecipient = base58Encode(accounts[cursor++]!.pubkey)
  }

  if (cursor + 5 > accounts.length) return null
  const vaOutBytes = accounts[cursor++]!.pubkey
  const mintOutBytes = accounts[cursor++]!.pubkey
  const vaultOutBytes = accounts[cursor++]!.pubkey
  const escrowOutBytes = accounts[cursor++]!.pubkey
  const tokenProgOutBytes = accounts[cursor++]!.pubkey
  const tokenProgOut = base58Encode(tokenProgOutBytes)
  const mintOut = base58Encode(mintOutBytes)
  if (!bytesEqual(vaOutBytes, expectedVaultAuth) || !isSupportedTokenProgram(tokenProgOut)) return null
  if (!bytesEqual(vaultOutBytes, deriveAta(expectedVaultAuth, tokenProgOutBytes, mintOutBytes))) return null
  if (nativeSolOut) {
    if (mintOut !== WSOL_MINT_STR || tokenProgOut !== CLASSIC_TOKEN_PROGRAM_ID_STR) return null
    if (!bytesEqual(escrowOutBytes, expectedEscrow)) return null
  } else if (zeroOutput && nativeSolIn && mintOut === mintIn) {
    if (!bytesEqual(escrowOutBytes, escrowInBytes) && !bytesEqual(escrowOutBytes, expectedEscrow)) {
      return null
    }
  } else if (!bytesEqual(escrowOutBytes, deriveAta(expectedEscrow, tokenProgOutBytes, mintOutBytes))) {
    return null
  }
  const sameMint = mintIn === mintOut
  const escrowAliases = sameMint && nativeSolIn === nativeSolOut
  if (escrowAliases && !zeroOutput && refundLeftover) return null
  const vaultOut = base58Encode(vaultOutBytes)
  const escrowOut = base58Encode(escrowOutBytes)

  if (relayerFee > 0n && feeOnOutput) {
    if (cursor >= accounts.length) return null
    feeRecipient = base58Encode(accounts[cursor++]!.pubkey)
  }

  const hasNextSub = (flags & 0x01) !== 0
  const hasNextMemo = (flags & 0x02) !== 0
  const hasNextNf = (flags & 0x04) !== 0
  const rolloverCount = (hasNextSub ? 1 : 0) + (hasNextMemo ? 1 : 0) + (hasNextNf ? 1 : 0)
  const routerAccountsStartIdx = cursor + rolloverCount
  const routerAccountsEndIdx = separateHookAccounts
    ? routerAccountsStartIdx + explicitRouterAccCount
    : accounts.length
  const routerCount = routerAccountsEndIdx - routerAccountsStartIdx
  if (routerAccountsEndIdx > accounts.length || routerCount < 1 || routerCount > 64) return null
  if (separateHookAccounts && accounts.length - routerAccountsEndIdx > 64) return null
  const nextSub = hasNextSub ? base58Encode(accounts[cursor++]!.pubkey) : null
  const nextMemo = hasNextMemo ? base58Encode(accounts[cursor++]!.pubkey) : null
  const nextNf = hasNextNf ? base58Encode(accounts[cursor++]!.pubkey) : null

  const needsRootWrite = !(zeroOutput && changeMask === 0 && !refundLeftover)
  const outputCount = changeCount + (zeroOutput ? 0 : 1) + (refundLeftover ? 1 : 0)

  return {
    poolId,
    vkId,
    outLaneId,
    shardId,
    changeMask,
    outputCount,
    flags,
    extFlags,
    rootRingKind,
    rootRingIdx,
    feeOnOutput,
    refundLeftover,
    zeroOutput,
    nativeSolIn,
    nativeSolOut,
    separateHookAccounts,
    needsRootWrite,
    amountIn,
    minAmountOut,
    relayerFee,
    mintIn,
    vaultIn,
    escrowIn,
    tokenProgIn,
    vaultGuardIn,
    mintOut,
    vaultOut,
    escrowOut,
    tokenProgOut,
    targetProgramId,
    feeRecipient,
    feeMint: feeOnOutput ? mintOut : mintIn,
    feeTokenProg: feeOnOutput ? tokenProgOut : tokenProgIn,
    escrowPda: base58Encode(expectedEscrow),
    routerAccountsStartIdx,
    routerAccountsEndIdx,
    hasTrailingHookAccounts: accounts.length > routerAccountsEndIdx,
    outSub,
    outRoot,
    outMemo,
    nfPage,
    nextSub,
    nextMemo,
    nextNf,
  }
}

export type PageSlotName =
  | 'outSub'
  | 'outRoot'
  | 'outMemo'
  | 'nfPage'
  | 'nextSub'
  | 'nextMemo'
  | 'nextNf'

export interface PageSlotEntry {
  slot: PageSlotName
  pda: string
}

export function listReferencedPageSlots(pages: ParsedPageAccounts): PageSlotEntry[] {
  const slots: PageSlotEntry[] = [
    { slot: 'outSub', pda: pages.outSub },
    { slot: 'outRoot', pda: pages.outRoot },
    { slot: 'outMemo', pda: pages.outMemo },
    { slot: 'nfPage', pda: pages.nfPage },
  ]
  if (pages.nextSub) slots.push({ slot: 'nextSub', pda: pages.nextSub })
  if (pages.nextMemo) slots.push({ slot: 'nextMemo', pda: pages.nextMemo })
  if (pages.nextNf) slots.push({ slot: 'nextNf', pda: pages.nextNf })
  return slots
}
