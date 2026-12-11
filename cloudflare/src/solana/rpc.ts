import {
  computeToken2022NetAmount,
  parseToken2022TransferFeeConfig,
  type Token2022TransferFee,
} from '@audren-xyz/sdk'
import {
  CONFIRM_POLL_INTERVAL_MS,
  CONFIRM_TIMEOUT_MS,
  RENT_CACHE_TTL_MS,
  getTrustedFreezeAuthorityMints,
} from '../config'
import type { Cluster } from '../types'
import {
  CLASSIC_TOKEN_PROGRAM_ID_STR,
  TOKEN_2022_PROGRAM_ID_STR,
  base58Decode,
  fromBase64,
  toBase64,
} from './codec'
import {
  BUNDLES_PER_PAGE,
  BUNDLE_PAGE_LEN,
  CLASSIC_SPL_ATA_LEN,
  KEMS_PER_PAGE,
  KEM_PAGE_LEN,
  MEMO_NOTES_PER_PAGE,
  MEMO_PAGE_LEN,
  NF_PAGE_LEN,
  NF_PER_PAGE,
  PAUSE_OPEN,
  SIBLINGS_PER_PAGE,
  SIBLING_PAGE_LEN,
  SUBROOTS_PER_PAGE,
  SUBROOT_CHUNK_BUNDLES,
  SUBROOT_PAGE_LEN,
  TOKEN_2022_BASE_ATA_LEN,
  decodePoolState,
  derivePoolPda,
  parseMintSafetyInfo,
  type MintSafetyInfo,
} from './audren'
import { base58Encode } from './codec'

export class SolanaRpcJsonError extends Error {
  readonly code?: number
  readonly data?: unknown
  constructor(message: string, code?: number, data?: unknown) {
    super(message)
    this.name = 'SolanaRpcJsonError'
    this.code = code
    this.data = data
  }
}

function isAlreadyProcessedData(data: unknown): boolean {
  if (!data) return false
  if (typeof data === 'string') return /already\s*been\s*processed|alreadyprocessed/i.test(data)
  if (typeof data !== 'object') return false
  const rec = data as { err?: unknown }
  if (typeof rec.err === 'string') {
    return /already\s*been\s*processed|alreadyprocessed/i.test(rec.err)
  }
  if (rec.err && typeof rec.err === 'object' && 'AlreadyProcessed' in (rec.err as Record<string, unknown>)) {
    return true
  }
  return false
}

function isBlockhashNotFoundData(data: unknown): boolean {
  if (!data) return false
  if (typeof data === 'string') return /blockhash\s*not\s*found|blockhashnotfound/i.test(data)
  if (typeof data !== 'object') return false
  const rec = data as { err?: unknown }
  if (typeof rec.err === 'string') {
    return /blockhash\s*not\s*found|blockhashnotfound/i.test(rec.err)
  }
  if (rec.err && typeof rec.err === 'object' && 'BlockhashNotFound' in (rec.err as Record<string, unknown>)) {
    return true
  }
  return false
}

/**
 * Returns `true` when `sendTransaction` preflight rejected solely because the Gateway-selected
 * recent blockhash was not recognized by the send RPC node (upstream RPC skew — NOT a caller fault).
 */
export function isSendBlockhashNotFoundError(err: unknown): boolean {
  if (!(err instanceof SolanaRpcJsonError)) return false
  if (/already been processed|alreadyprocessed/i.test(err.message) || isAlreadyProcessedData(err.data)) {
    return false
  }
  return /blockhash\s*not\s*found|blockhashnotfound/i.test(err.message) || isBlockhashNotFoundData(err.data)
}

/**
 * Returns `true` ONLY when `sendTransaction` returned a definite JSON-RPC preflight/format rejection
 * meaning the transaction was definitely NOT accepted into the validator/RPC broadcast pipeline.
 * All transport errors, HTTP 5xx responses, `AlreadyProcessed` responses (string or structured `data.err`),
 * and ambiguous JSON-RPC codes (e.g. `-32005` node unhealthy / rate limited) return `false` so callers
 * preserve lock grace / pending reconciliation.
 */
export function isDefiniteSendPreflightRejection(err: unknown): boolean {
  if (!(err instanceof SolanaRpcJsonError)) return false
  if (/already been processed|alreadyprocessed/i.test(err.message) || isAlreadyProcessedData(err.data)) {
    return false
  }
  if (err.code === -32002 || err.code === -32003 || err.code === -32600 || err.code === -32602) {
    return true
  }
  return /blockhash not found|simulation failed|invalid transaction|insufficient funds/i.test(
    err.message,
  )
}

const SYSVAR_RENT_PUBKEY_STR = 'SysvarRent111111111111111111111111111111111'
const SYSVAR_OWNER_STR = 'Sysvar1111111111111111111111111111111111111'
const RPC_U64_MAX = 0xffff_ffff_ffff_ffffn

/**
 * Parse a Solana JSON-RPC response while preserving bare JSON integer literals under `"lamports"`
 * (including unicode-escaped keys) as decimal strings so values above `Number.MAX_SAFE_INTEGER`
 * (`2^53 - 1`, e.g. `9007199254740993`) NEVER lose precision before BigInt conversion.
 */
function parseRpcJsonLosslessLamports(rawText: string, preserveScalarResult = false): unknown {
  // Validate strict RFC 8259 JSON syntax first before lexical rewriting.
  JSON.parse(rawText)
  let out = ''
  let i = 0
  const n = rawText.length
  while (i < n) {
    const ch = rawText[i]!
    if (ch === '"') {
      const start = i
      i++
      while (i < n) {
        const c = rawText[i]!
        if (c === '\\') {
          i += 2
        } else if (c === '"') {
          i++
          break
        } else {
          i++
        }
      }
      const keyToken = rawText.slice(start, i)
      out += keyToken
      let j = i
      while (j < n && (rawText[j] === ' ' || rawText[j] === '\t' || rawText[j] === '\n' || rawText[j] === '\r')) {
        j++
      }
      if (j < n && rawText[j] === ':') {
        const decodedKey = keyToken.includes('\\')
          ? (JSON.parse(keyToken) as string)
          : keyToken.slice(1, -1)
        if (decodedKey === 'lamports' || (preserveScalarResult && decodedKey === 'result')) {
          j++
          while (j < n && (rawText[j] === ' ' || rawText[j] === '\t' || rawText[j] === '\n' || rawText[j] === '\r')) {
            j++
          }
          const numStart = j
          if (j < n && (rawText[j] === '-' || (rawText[j]! >= '0' && rawText[j]! <= '9'))) {
            if (rawText[j] === '-') j++
            while (j < n && rawText[j]! >= '0' && rawText[j]! <= '9') j++
            if (j < n && rawText[j] === '.') {
              j++
              while (j < n && rawText[j]! >= '0' && rawText[j]! <= '9') j++
            }
            if (j < n && (rawText[j] === 'e' || rawText[j] === 'E')) {
              j++
              if (j < n && (rawText[j] === '+' || rawText[j] === '-')) j++
              while (j < n && rawText[j]! >= '0' && rawText[j]! <= '9') j++
            }
            out += rawText.slice(i, numStart) + '"' + rawText.slice(numStart, j) + '"'
            i = j
          }
        }
      }
    } else {
      out += ch
      i++
    }
  }
  return JSON.parse(out) as unknown
}

function parseRpcU64Lamports(raw: unknown): bigint {
  let bi: bigint
  if (typeof raw === 'string') {
    if (!/^(?:0|[1-9]\d*)$/.test(raw)) {
      throw new Error('Solana RPC returned malformed lamports value')
    }
    bi = BigInt(raw)
  } else if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 0) {
      throw new Error('Solana RPC returned unsafe or non-integer lamports value')
    }
    bi = BigInt(raw)
  } else {
    throw new Error('Solana RPC returned missing or malformed lamports value')
  }
  if (bi > RPC_U64_MAX) {
    throw new Error('Solana RPC returned out-of-range u64 lamports value')
  }
  return bi
}

export async function rpcCall<T>(
  rpcUrl: string,
  method: string,
  params: unknown[],
  timeoutMs = 15_000,
  extraHeaders?: Readonly<Record<string, string>>,
): Promise<T> {
  const clampedTimeout = Math.max(50, Math.min(15_000, Math.trunc(timeoutMs)))
  const rpcDeadline = Date.now() + clampedTimeout
  const payload = JSON.stringify({ jsonrpc: '2.0', id: 1, method, params })
  const headers: Record<string, string> = extraHeaders
    ? { ...extraHeaders, 'content-type': 'application/json' }
    : { 'content-type': 'application/json' }
  let res: Response | null = null
  for (let attempt = 0; attempt < 2; attempt++) {
    const attemptTimeout = Math.max(50, rpcDeadline - Date.now())
    res = await fetch(rpcUrl, {
      method: 'POST',
      headers,
      body: payload,
      redirect: 'manual',
      signal: AbortSignal.timeout(attemptTimeout),
    })
    if (res.status === 429 && attempt === 0 && rpcDeadline - Date.now() > 400) {
      await res.body?.cancel?.().catch(() => {})
      await new Promise((r) => setTimeout(r, 350))
      continue
    }
    break
  }
  if (!res || res.type === 'opaqueredirect' || (res.status >= 300 && res.status < 400)) {
    await res?.body?.cancel?.().catch(() => {})
    throw new Error(`Solana RPC unexpected HTTP ${res?.status ?? 0} redirect`)
  }
  if (!res.ok) {
    await res.body?.cancel?.().catch(() => {})
    throw new Error(`Solana RPC HTTP ${res.status}`)
  }
  const rawText = await res.text()
  const body = parseRpcJsonLosslessLamports(
    rawText,
    method === 'getMinimumBalanceForRentExemption',
  ) as {
    result?: T
    error?: { message?: string; code?: number; data?: unknown }
  }
  if (body.error) {
    const baseMsg = body.error.message ?? `Solana RPC error ${body.error.code ?? ''}`.trim()
    throw new SolanaRpcJsonError(baseMsg, body.error.code, body.error.data)
  }
  return body.result as T
}

export const MAINNET_GENESIS_HASH = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d'
export const DEVNET_GENESIS_HASH = 'EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG'
const GENESIS_HASH_CACHE_TTL_MS = 15 * 60_000
const genesisHashCache = new Map<string, number>()

export class RpcClusterMismatchError extends Error {
  constructor(message: string) {
    super(message)
    this.name = 'RpcClusterMismatchError'
  }
}

export function clearGenesisHashCacheForTests(): void {
  genesisHashCache.clear()
}

/**
 * Returns `true` if `rpcUrl` has a fresh verified genesis-hash match for `cluster`.
 * Used by `/v1/info` to ensure cached PoolState / `vkId` metadata is NEVER published for an
 * RPC endpoint whose cluster genesis has not been verified.
 */
export function hasVerifiedRpcGenesis(rpcUrl: string, cluster: Cluster): boolean {
  const cacheKey = `${cluster}|${rpcUrl}|read`
  const cachedAt = genesisHashCache.get(cacheKey)
  return cachedAt !== undefined && Date.now() - cachedAt < GENESIS_HASH_CACHE_TTL_MS
}

export async function verifyRpcGenesisHash(
  rpcUrl: string,
  cluster: Cluster,
  opts?: {
    extraHeaders?: Readonly<Record<string, string>>
    allowMethodNotFound?: boolean
    timeoutMs?: number
  },
): Promise<void> {
  const expected = cluster === 'mainnet' ? MAINNET_GENESIS_HASH : DEVNET_GENESIS_HASH
  const cacheKey = `${cluster}|${rpcUrl}|${opts?.allowMethodNotFound ? 'send' : 'read'}`
  const now = Date.now()
  const cachedAt = genesisHashCache.get(cacheKey)
  if (cachedAt !== undefined && now - cachedAt < GENESIS_HASH_CACHE_TTL_MS) {
    return
  }
  let actual: string
  try {
    actual = await rpcCall<string>(
      rpcUrl,
      'getGenesisHash',
      [],
      opts?.timeoutMs ?? 8_000,
      opts?.extraHeaders,
    )
  } catch (err) {
    // Dedicated send-only SWQoS endpoints may not expose `getGenesisHash` (`-32601 Method not found`).
    // Allow fallback ONLY when caller explicitly verified the primary read/blockhash RPC already.
    if (opts?.allowMethodNotFound && err instanceof SolanaRpcJsonError && err.code === -32601) {
      if (genesisHashCache.size >= 64) genesisHashCache.clear()
      genesisHashCache.set(cacheKey, now)
      return
    }
    throw err
  }
  if (typeof actual !== 'string' || actual !== expected) {
    throw new RpcClusterMismatchError(
      `Configured ${cluster} RPC returned unexpected genesis hash (${typeof actual === 'string' ? actual.slice(0, 16) : 'invalid'}…). Refusing to sign or broadcast.`,
    )
  }
  if (genesisHashCache.size >= 64) {
    genesisHashCache.clear()
  }
  genesisHashCache.set(cacheKey, now)
}

export interface RpcAccountInfo {
  bytes: Uint8Array
  lamports: bigint
  owner: string
}

export interface MultipleAccountsContextResult {
  slot: number | null
  accounts: Array<RpcAccountInfo | null>
}

export async function fetchMultipleAccountsWithContext(
  rpcUrl: string,
  addresses: string[],
  opts?: { dataSlice?: { offset: number; length: number }; commitment?: 'processed' | 'confirmed' },
): Promise<MultipleAccountsContextResult> {
  if (addresses.length === 0) return { slot: null, accounts: [] }
  const out: Array<RpcAccountInfo | null> = []
  let contextSlot: number | null = null
  let slotMismatch = false
  for (let offset = 0; offset < addresses.length; offset += 100) {
    const chunk = addresses.slice(offset, offset + 100)
    const res = await rpcCall<{
      context?: { slot?: number }
      value: Array<{ data: [string, string]; lamports: string | number; owner: string } | null>
    }>(rpcUrl, 'getMultipleAccounts', [
      chunk,
      {
        encoding: 'base64',
        commitment: opts?.commitment ?? 'confirmed',
        ...(opts?.dataSlice ? { dataSlice: opts.dataSlice } : {}),
      },
    ])
    const chunkSlot =
      typeof res.context?.slot === 'number' &&
      Number.isSafeInteger(res.context.slot) &&
      res.context.slot >= 0
        ? res.context.slot
        : null
    if (offset === 0) contextSlot = chunkSlot
    else if (chunkSlot !== contextSlot) slotMismatch = true
    if (!Array.isArray(res.value) || res.value.length !== chunk.length) {
      throw new Error('Solana RPC getMultipleAccounts returned mismatched account count')
    }
    for (const acc of res.value) {
      if (acc === null) {
        out.push(null)
      } else {
        if (
          typeof acc !== 'object' ||
          Array.isArray(acc) ||
          !Array.isArray(acc.data) ||
          acc.data.length !== 2 ||
          typeof acc.data[0] !== 'string' ||
          acc.data[1] !== 'base64' ||
          typeof acc.owner !== 'string' ||
          acc.owner.length < 32 ||
          acc.owner.length > 44
        ) {
          throw new Error('Solana RPC getMultipleAccounts returned malformed account row')
        }
        try {
          if (base58Decode(acc.owner, 44).byteLength !== 32) {
            throw new Error('non-32-byte owner')
          }
        } catch {
          throw new Error('Solana RPC getMultipleAccounts returned malformed account owner pubkey')
        }
        out.push({
          bytes: fromBase64(acc.data[0]),
          lamports: parseRpcU64Lamports(acc.lamports),
          owner: acc.owner,
        })
      }
    }
  }
  return { slot: slotMismatch ? null : contextSlot, accounts: out }
}

export async function fetchMultipleAccounts(
  rpcUrl: string,
  addresses: string[],
  opts?: { dataSlice?: { offset: number; length: number }; commitment?: 'processed' | 'confirmed' },
): Promise<Array<RpcAccountInfo | null>> {
  const res = await fetchMultipleAccountsWithContext(rpcUrl, addresses, opts)
  return res.accounts
}

export interface OnChainMintMeta {
  mint: string
  tokenProgram: string
  decimals: number
  isValidMint: boolean
  hasUnsafeSelfPayExt: boolean
  safety: MintSafetyInfo
}

export interface OnChainMintMetaWithData {
  meta: OnChainMintMeta
  rawBytes: Uint8Array | null
}

const MINT_META_CACHE = new Map<string, { entry: OnChainMintMetaWithData; fetchedAt: number }>()
const MINT_META_TTL_MS = 60_000
const MINT_META_MAX_ENTRIES = 512

export async function fetchMintMetasWithData(
  rpcUrl: string,
  mints: string[],
  cluster: Cluster = 'mainnet',
): Promise<Record<string, OnChainMintMetaWithData>> {
  const now = Date.now()
  const out: Record<string, OnChainMintMetaWithData> = {}
  const missing: string[] = []
  const trustedFreezeMints = getTrustedFreezeAuthorityMints(cluster)
  for (const m of mints) {
    const key = `${cluster}:${rpcUrl}:${m}`
    const cached = MINT_META_CACHE.get(key)
    if (cached && now - cached.fetchedAt < MINT_META_TTL_MS) {
      out[m] = cached.entry
    } else {
      if (cached) MINT_META_CACHE.delete(key)
      if (!missing.includes(m)) missing.push(m)
    }
  }
  if (missing.length > 0) {
    const infos = await fetchMultipleAccounts(rpcUrl, missing)
    missing.forEach((mint, idx) => {
      const info = infos[idx]
      const isClassic = info?.owner === CLASSIC_TOKEN_PROGRAM_ID_STR
      const isT22 = info?.owner === TOKEN_2022_PROGRAM_ID_STR
      const bytes = info?.bytes ?? null
      const isValidClassic = Boolean(isClassic && bytes && bytes.length === 82 && bytes[45] === 1)
      const isValidT22 = Boolean(
        isT22 &&
          bytes &&
          bytes.length >= 82 &&
          bytes[45] === 1 &&
          (bytes.length === 82 ||
            (bytes.length > 165 &&
              bytes[165] === 1 &&
              bytes.subarray(82, 165).every((b) => b === 0))),
      )
      const isValidMint = isValidClassic || isValidT22
      const tokenProgram = isT22 ? TOKEN_2022_PROGRAM_ID_STR : CLASSIC_TOKEN_PROGRAM_ID_STR
      const decimals = isValidMint ? bytes![44]! : 0
      const safety = isValidMint
        ? parseMintSafetyInfo(mint, tokenProgram, bytes, trustedFreezeMints)
        : {
            safeForSelfPay: false,
            hasFreezeAuthority: false,
            hasUntrustedFreezeAuthority: false,
            hasPausableExt: false,
            hasMutableTransferFeeAuthority: false,
            hasUnsafeToken2022Ext: true,
            hasTransferFeeConfigExt: false,
            ataByteLen: isT22 ? TOKEN_2022_BASE_ATA_LEN : CLASSIC_SPL_ATA_LEN,
            reason: 'Invalid or uninitialized mint account',
          }
      const entry: OnChainMintMetaWithData = {
        meta: {
          mint,
          tokenProgram,
          decimals,
          isValidMint,
          hasUnsafeSelfPayExt: !safety.safeForSelfPay,
          safety,
        },
        rawBytes: isValidMint ? bytes : null,
      }
      if (isValidMint) {
        if (MINT_META_CACHE.size >= MINT_META_MAX_ENTRIES) {
          const oldest = MINT_META_CACHE.keys().next().value
          if (oldest !== undefined) MINT_META_CACHE.delete(oldest)
        }
        MINT_META_CACHE.set(`${cluster}:${rpcUrl}:${mint}`, { entry, fetchedAt: now })
      }
      out[mint] = entry
    })
  }
  return out
}

const EPOCH_CACHE = new Map<string, { epoch: bigint; fetchedAt: number }>()

export async function fetchCurrentEpoch(rpcUrl: string): Promise<bigint> {
  const now = Date.now()
  const cached = EPOCH_CACHE.get(rpcUrl)
  if (cached && now - cached.fetchedAt < 60_000) return cached.epoch
  const info = await rpcCall<{ epoch: number }>(rpcUrl, 'getEpochInfo', [{ commitment: 'confirmed' }])
  const epoch = BigInt(info.epoch)
  EPOCH_CACHE.set(rpcUrl, { epoch, fetchedAt: now })
  return epoch
}

/**
 * Extract conservative worst-case Token-2022 `TransferFeeConfig` across current and upcoming
 * epochs so `getEpochInfo` outages (`currentEpoch === null`) or imminent epoch transitions
 * cannot under-collect Token-2022 transfer fee haircuts.
 */
export function parseWorstCaseToken2022TransferFee(
  mintData: Uint8Array | null | undefined,
  currentEpoch: bigint | number | null,
): Token2022TransferFee | null {
  if (!mintData || mintData.byteLength <= 166) return null
  // Check epoch 0 (older_transfer_fee) and u64::MAX (newer_transfer_fee)
  const older = parseToken2022TransferFeeConfig(mintData, 0n)
  const newer = parseToken2022TransferFeeConfig(mintData, 0xffff_ffff_ffff_ffffn)
  if (!older && !newer) return null
  if (currentEpoch === null) {
    // Unknown epoch: fail conservatively by taking the higher fee schedule
    if (!older) return newer
    if (!newer) return older
    return {
      epoch: newer.epoch >= older.epoch ? newer.epoch : older.epoch,
      bps: older.bps > newer.bps ? older.bps : newer.bps,
      maxFee: older.maxFee > newer.maxFee ? older.maxFee : newer.maxFee,
    }
  }
  const active = parseToken2022TransferFeeConfig(mintData, currentEpoch)
  if (!active) return newer ?? older
  if (!newer) return active
  // Take conservative max(active, newer) so an imminent next-epoch spike before liquidation is priced
  return {
    epoch: newer.epoch >= active.epoch ? newer.epoch : active.epoch,
    bps: active.bps > newer.bps ? active.bps : newer.bps,
    maxFee: active.maxFee > newer.maxFee ? active.maxFee : newer.maxFee,
  }
}

/**
 * Apply active Token-2022 `TransferFeeConfig` haircut at submit time:
 *   - `hops = 2` (shielded `cm2` transfer fee notes): deducts receipt + liquidation hops.
 *   - `hops = 1` (public withdraw & `ExecViaEscrow` post-sim ATA balance deltas): already net of receipt hop, deducts liquidation hop.
 */
export function applyToken2022FeeHaircut(params: {
  tokenProgram: string
  mintData: Uint8Array | null | undefined
  currentEpoch: bigint | number | null
  grossAmount: bigint
  hops?: 1 | 2
}): { netAmount: bigint; activeTransferFeeBps: number; haircutAmount: bigint } {
  const { tokenProgram, mintData, currentEpoch, grossAmount, hops = 2 } = params
  if (
    tokenProgram !== TOKEN_2022_PROGRAM_ID_STR ||
    !mintData ||
    mintData.byteLength <= 166 ||
    grossAmount <= 0n
  ) {
    return {
      netAmount: grossAmount > 0n ? grossAmount : 0n,
      activeTransferFeeBps: 0,
      haircutAmount: 0n,
    }
  }
  const activeFee = parseWorstCaseToken2022TransferFee(mintData, currentEpoch)
  if (!activeFee || activeFee.bps <= 0n) {
    return { netAmount: grossAmount, activeTransferFeeBps: 0, haircutAmount: 0n }
  }
  const afterOne = computeToken2022NetAmount(grossAmount, activeFee)
  const singleFee = grossAmount > afterOne ? grossAmount - afterOne : 0n
  const totalFee = hops === 1 ? singleFee : singleFee * 2n
  const netAmount = grossAmount > totalFee ? grossAmount - totalFee : 0n
  return {
    netAmount,
    activeTransferFeeBps: Number(activeFee.bps),
    haircutAmount: grossAmount - netAmount,
  }
}

export interface LiveRentSchedule {
  /** Active on-chain `PoolState.vk_id`, or `null` when `PoolState` could not be read/decoded. */
  vkId: number | null
  /** Active on-chain `PoolState.paused` level (`0 = open`, `1 = soft`, `2 = hard_freeze`), or `null` when unavailable. */
  paused: number | null
  nullifierRentLamports: bigint
  nfPageRentPerNfLamports: bigint
  noteRentPerLeafLamports: bigint
  kemRentPerCapsuleLamports: bigint
  ataRentLamports: bigint
  swapBaselineLamports: bigint
  rentVaultReserveLamports: bigint
  bundlePageRentLamports: bigint
  siblingPageRentLamports: bigint
  subrootPageRentLamports: bigint
  memoPageRentLamports: bigint
  kemPageRentLamports: bigint
  nfPageRentLamports: bigint
}

const PAUSED_RENT_CACHE_TTL_MS = 10_000
const RENT_CACHE = new Map<string, { schedule: LiveRentSchedule; expiresAt: number }>()

export function clearRentCache(): void {
  RENT_CACHE.clear()
}

export function getCachedLiveRentSchedule(
  rpcUrl: string,
  programId: string,
  poolId = 0,
): LiveRentSchedule | null {
  const entry = RENT_CACHE.get(`${rpcUrl}|${programId}|${poolId}`)
  if (!entry) return null
  if (Date.now() >= entry.expiresAt) return null
  return entry.schedule
}

function computeSysvarRentMinBalance(
  rentAcc: RpcAccountInfo | null,
  dataLen: number,
): bigint | null {
  if (!rentAcc || rentAcc.owner !== SYSVAR_OWNER_STR || rentAcc.bytes.byteLength !== 17) return null
  const dv = new DataView(rentAcc.bytes.buffer, rentAcc.bytes.byteOffset, rentAcc.bytes.byteLength)
  const lamportsPerByteYear = dv.getBigUint64(0, true)
  const exemptionThreshold = dv.getFloat64(8, true)
  if (!Number.isFinite(exemptionThreshold) || exemptionThreshold < 0) return null
  const totalBytes = 128n + BigInt(Math.max(0, Math.trunc(dataLen)))
  const baseLamports = Number(totalBytes * lamportsPerByteYear)
  if (!Number.isFinite(baseLamports) || baseLamports < 0) return null
  const scaled = baseLamports * exemptionThreshold
  if (!Number.isFinite(scaled) || scaled < 0) return null
  const floored = Math.trunc(scaled)
  if (!Number.isSafeInteger(floored)) return null
  return BigInt(floored)
}

export function applyPoolStateToRentSchedule(
  base: LiveRentSchedule,
  pool: ReturnType<typeof decodePoolState>,
): LiveRentSchedule {
  const divCeil = (a: bigint, b: bigint) => (a + b - 1n) / b
  const livePerNote =
    divCeil(base.bundlePageRentLamports, BigInt(BUNDLES_PER_PAGE)) +
    divCeil(base.siblingPageRentLamports, BigInt(SIBLINGS_PER_PAGE)) +
    divCeil(base.subrootPageRentLamports, SUBROOT_CHUNK_BUNDLES * BigInt(SUBROOTS_PER_PAGE)) +
    divCeil(base.memoPageRentLamports, BigInt(MEMO_NOTES_PER_PAGE))
  const livePerKem = divCeil(base.kemPageRentLamports, BigInt(KEMS_PER_PAGE))
  const livePerNf = divCeil(base.nfPageRentLamports, BigInt(NF_PER_PAGE))

  let noteRentPerLeafLamports: bigint
  let kemRentPerCapsuleLamports: bigint
  let nfPageRentPerNfLamports: bigint
  if (pool.paused !== PAUSE_OPEN) {
    noteRentPerLeafLamports = 0n
    kemRentPerCapsuleLamports = 0n
    nfPageRentPerNfLamports = 0n
  } else {
    noteRentPerLeafLamports =
      pool.noteRentFee > 0n
        ? pool.noteRentFee < livePerNote
          ? pool.noteRentFee
          : livePerNote
        : 0n
    kemRentPerCapsuleLamports =
      pool.kemRentFee > 0n
        ? pool.kemRentFee < livePerKem
          ? pool.kemRentFee
          : livePerKem
        : 0n
    nfPageRentPerNfLamports = pool.nfRentFee < livePerNf ? pool.nfRentFee : livePerNf
  }
  const swapBaselineLamports =
    2n * (base.nullifierRentLamports + nfPageRentPerNfLamports) +
    2n * noteRentPerLeafLamports +
    20_000n
  return {
    ...base,
    vkId: pool.vkId,
    paused: pool.paused,
    noteRentPerLeafLamports,
    kemRentPerCapsuleLamports,
    nfPageRentPerNfLamports,
    swapBaselineLamports,
  }
}

export async function fetchLiveRentSchedule(
  rpcUrl: string,
  programId: string,
  poolId = 0,
): Promise<LiveRentSchedule> {
  const key = `${rpcUrl}|${programId}|${poolId}`
  const now = Date.now()
  const cached = RENT_CACHE.get(key)
  if (cached && now < cached.expiresAt) return cached.schedule

  const divCeil = (a: bigint, b: bigint) => (a + b - 1n) / b
  const poolPdaB58 = base58Encode(derivePoolPda(poolId, programId).address)

  // Fetch SysvarRent + PoolState in a single getMultipleAccounts RPC call (avoids 8 parallel HTTP
  // requests that trip Cloudflare's 6-connection cap and public Solana RPC burst rate limits).
  let rentAcc: RpcAccountInfo | null = null
  let poolAcc: RpcAccountInfo | null = null
  try {
    const [rAcc, pAcc] = await fetchMultipleAccounts(rpcUrl, [SYSVAR_RENT_PUBKEY_STR, poolPdaB58])
    rentAcc = rAcc ?? null
    poolAcc = pAcc ?? null
  } catch {
    // Fall back to getMinimumBalanceForRentExemption below
  }

  let nfRent: bigint | null = computeSysvarRentMinBalance(rentAcc, 0)
  let ataRent: bigint | null = computeSysvarRentMinBalance(rentAcc, CLASSIC_SPL_ATA_LEN)
  let sentinelRent: bigint | null = computeSysvarRentMinBalance(rentAcc, 16)
  let bundleRent: bigint | null = computeSysvarRentMinBalance(rentAcc, BUNDLE_PAGE_LEN)
  let siblingRent: bigint | null = computeSysvarRentMinBalance(rentAcc, SIBLING_PAGE_LEN)
  let srRent: bigint | null = computeSysvarRentMinBalance(rentAcc, SUBROOT_PAGE_LEN)
  let memoRent: bigint | null = computeSysvarRentMinBalance(rentAcc, MEMO_PAGE_LEN)
  let kemRent: bigint | null = computeSysvarRentMinBalance(rentAcc, KEM_PAGE_LEN)
  let nfPageRent: bigint | null = computeSysvarRentMinBalance(rentAcc, NF_PAGE_LEN)

  if (
    nfRent === null ||
    ataRent === null ||
    sentinelRent === null ||
    bundleRent === null ||
    siblingRent === null ||
    srRent === null ||
    memoRent === null ||
    kemRent === null ||
    nfPageRent === null
  ) {
    // Fallback for mock RPCs or clusters where SysvarRent wasn't returned; chunked <= 4 concurrent calls.
    const [r0, r1, r2, r3] = await Promise.all([
      rpcCall<string | number>(rpcUrl, 'getMinimumBalanceForRentExemption', [0]),
      rpcCall<string | number>(rpcUrl, 'getMinimumBalanceForRentExemption', [CLASSIC_SPL_ATA_LEN]),
      rpcCall<string | number>(rpcUrl, 'getMinimumBalanceForRentExemption', [16]),
      rpcCall<string | number>(rpcUrl, 'getMinimumBalanceForRentExemption', [BUNDLE_PAGE_LEN]),
    ])
    const [r4, r5, r6] = await Promise.all([
      rpcCall<string | number>(rpcUrl, 'getMinimumBalanceForRentExemption', [MEMO_PAGE_LEN]),
      rpcCall<string | number>(rpcUrl, 'getMinimumBalanceForRentExemption', [KEM_PAGE_LEN]),
      rpcCall<string | number>(rpcUrl, 'getMinimumBalanceForRentExemption', [NF_PAGE_LEN]),
    ])
    nfRent = parseRpcU64Lamports(r0)
    ataRent = parseRpcU64Lamports(r1)
    sentinelRent = parseRpcU64Lamports(r2)
    bundleRent = parseRpcU64Lamports(r3)
    siblingRent = bundleRent // BundlePage, SiblingPage, and SubrootPage are all 10,240 B
    srRent = bundleRent
    memoRent = parseRpcU64Lamports(r4)
    kemRent = parseRpcU64Lamports(r5)
    nfPageRent = parseRpcU64Lamports(r6)
  }

  const clamp1 = (v: bigint) => (v > 0n ? v : 1n)
  const nullifierRentLamports = clamp1(nfRent)
  const ataRentLamports = clamp1(ataRent)
  const rentVaultReserveLamports = clamp1(sentinelRent)
  const bundlePageRentLamports = clamp1(bundleRent)
  const siblingPageRentLamports = clamp1(siblingRent)
  const subrootPageRentLamports = clamp1(srRent)
  const memoPageRentLamports = clamp1(memoRent)
  const kemPageRentLamports = clamp1(kemRent)
  const nfPageRentLamports = clamp1(nfPageRent)

  const livePerNote =
    divCeil(bundlePageRentLamports, BigInt(BUNDLES_PER_PAGE)) +
    divCeil(siblingPageRentLamports, BigInt(SIBLINGS_PER_PAGE)) +
    divCeil(subrootPageRentLamports, SUBROOT_CHUNK_BUNDLES * BigInt(SUBROOTS_PER_PAGE)) +
    divCeil(memoPageRentLamports, BigInt(MEMO_NOTES_PER_PAGE))
  const livePerKem = divCeil(kemPageRentLamports, BigInt(KEMS_PER_PAGE))
  const livePerNf = divCeil(nfPageRentLamports, BigInt(NF_PER_PAGE))

  let noteRentPerLeafLamports = livePerNote
  let kemRentPerCapsuleLamports = livePerKem
  let nfPageRentPerNfLamports = livePerNf
  let vkId: number | null = null
  let paused: number | null = null
  let cacheTtlMs = RENT_CACHE_TTL_MS
  if (poolAcc && poolAcc.owner === programId && poolAcc.bytes.length > 0) {
    try {
      const pool = decodePoolState(poolAcc.bytes)
      vkId = pool.vkId
      paused = pool.paused
      if (pool.paused !== PAUSE_OPEN) {
        // Match on-chain Transact behavior (collect_rent_fee skipped when paused != PAUSE_OPEN)
        // with a short cache TTL so pause -> open transitions refresh promptly.
        noteRentPerLeafLamports = 0n
        kemRentPerCapsuleLamports = 0n
        nfPageRentPerNfLamports = 0n
        cacheTtlMs = PAUSED_RENT_CACHE_TTL_MS
      } else {
        noteRentPerLeafLamports =
          pool.noteRentFee > 0n
            ? pool.noteRentFee < livePerNote
              ? pool.noteRentFee
              : livePerNote
            : 0n
        kemRentPerCapsuleLamports =
          pool.kemRentFee > 0n
            ? pool.kemRentFee < livePerKem
              ? pool.kemRentFee
              : livePerKem
            : 0n
        nfPageRentPerNfLamports = pool.nfRentFee < livePerNf ? pool.nfRentFee : livePerNf
      }
    } catch {
      // Keep vkId = null and avoid caching degraded PoolState reads below.
    }
  }

  const swapBaselineLamports =
    2n * (nullifierRentLamports + nfPageRentPerNfLamports) +
    2n * noteRentPerLeafLamports +
    20_000n

  const schedule: LiveRentSchedule = {
    vkId,
    paused,
    nullifierRentLamports,
    nfPageRentPerNfLamports,
    noteRentPerLeafLamports,
    kemRentPerCapsuleLamports,
    ataRentLamports,
    swapBaselineLamports,
    rentVaultReserveLamports,
    bundlePageRentLamports,
    siblingPageRentLamports,
    subrootPageRentLamports,
    memoPageRentLamports,
    kemPageRentLamports,
    nfPageRentLamports,
  }
  // Never cache a degraded schedule whose PoolState / vk_id could not be read.
  if (vkId !== null) {
    RENT_CACHE.set(key, { schedule, expiresAt: now + cacheTtlMs })
  }
  return schedule
}

export interface SimulationAccountState {
  lamports: bigint
  owner: string
  bytes: Uint8Array
}

export interface SimulationResult {
  slot: number | null
  err: unknown
  logs: string[]
  unitsConsumed: number
  accounts: Array<SimulationAccountState | null>
}

export async function simulateV1Transaction(
  rpcUrl: string,
  wireBytes: Uint8Array,
  watchAddresses: string[],
  opts?: { commitment?: 'processed' | 'confirmed' },
): Promise<SimulationResult> {
  const res = await rpcCall<{
    context?: { slot?: number }
    value: {
      err: unknown
      logs?: string[] | null
      unitsConsumed?: number | null
      accounts?: Array<{
        lamports: string | number
        owner: string
        data: [string, string]
      } | null> | null
    }
  }>(rpcUrl, 'simulateTransaction', [
    toBase64(wireBytes),
    {
      encoding: 'base64',
      sigVerify: false,
      replaceRecentBlockhash: false,
      commitment: opts?.commitment ?? 'confirmed',
      ...(watchAddresses.length > 0
        ? {
            accounts: {
              encoding: 'base64',
              addresses: watchAddresses,
            },
          }
        : {}),
    },
  ])
  const val = res?.value
  if (!val || typeof val !== 'object' || Array.isArray(val) || !('err' in val)) {
    throw new Error('Solana RPC simulateTransaction returned incomplete response missing err')
  }
  const accounts = (val.accounts ?? []).map((a) => {
    if (a === null) return null
    if (
      !a ||
      typeof a !== 'object' ||
      Array.isArray(a) ||
      !Array.isArray(a.data) ||
      a.data.length !== 2 ||
      typeof a.data[0] !== 'string' ||
      a.data[1] !== 'base64' ||
      typeof a.owner !== 'string' ||
      a.owner.length < 32 ||
      a.owner.length > 44
    ) {
      throw new Error('Solana RPC simulateTransaction returned malformed account row')
    }
    try {
      if (base58Decode(a.owner, 44).byteLength !== 32) {
        throw new Error('non-32-byte owner')
      }
    } catch {
      throw new Error('Solana RPC simulateTransaction returned malformed account owner pubkey')
    }
    return {
      lamports: parseRpcU64Lamports(a.lamports),
      owner: a.owner,
      bytes: fromBase64(a.data[0]),
    }
  })
  return {
    slot: typeof res.context?.slot === 'number' ? res.context.slot : null,
    err: val.err,
    logs: Array.isArray(val.logs) ? val.logs : [],
    unitsConsumed: typeof val.unitsConsumed === 'number' ? val.unitsConsumed : 0,
    accounts,
  }
}

export async function sendSignedTransaction(
  sendRpcUrl: string,
  wireBytes: Uint8Array,
  extraHeaders?: Readonly<Record<string, string>>,
): Promise<string> {
  return rpcCall<string>(
    sendRpcUrl,
    'sendTransaction',
    [
      toBase64(wireBytes),
      { encoding: 'base64', skipPreflight: false, preflightCommitment: 'processed', maxRetries: 3 },
    ],
    15_000,
    extraHeaders,
  )
}

export type ConfirmOutcome =
  | { status: 'confirmed'; slot: number }
  | { status: 'reverted'; err: unknown; slot: number }
  | { status: 'timeout' }

export async function confirmSignature(
  rpcUrl: string,
  signature: string,
  timeoutMs = CONFIRM_TIMEOUT_MS,
  pollIntervalMs = CONFIRM_POLL_INTERVAL_MS,
): Promise<ConfirmOutcome> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const remainingBeforeSleep = deadline - Date.now()
    if (remainingBeforeSleep <= 0) break
    await new Promise((r) => setTimeout(r, Math.min(pollIntervalMs, remainingBeforeSleep)))
    const remainingForRpc = deadline - Date.now()
    if (remainingForRpc <= 0) break
    try {
      const st = await rpcCall<{
        value: Array<{ confirmationStatus?: string | null; err?: unknown; slot?: number } | null>
      }>(
        rpcUrl,
        'getSignatureStatuses',
        [[signature], { searchTransactionHistory: true }],
        Math.min(5_000, remainingForRpc),
      )
      if (Date.now() > deadline) break
      const cur = st.value?.[0]
      if (!cur || typeof cur !== 'object' || Array.isArray(cur)) continue
      const isConfirmed =
        cur.confirmationStatus === 'confirmed' || cur.confirmationStatus === 'finalized'
      if (isConfirmed) {
        if (
          !('err' in cur) ||
          typeof cur.slot !== 'number' ||
          !Number.isSafeInteger(cur.slot) ||
          cur.slot <= 0
        ) {
          continue
        }
        if (cur.err !== null) {
          return { status: 'reverted', err: cur.err, slot: cur.slot }
        }
        return { status: 'confirmed', slot: cur.slot }
      }
    } catch {
      // retry transient status poll error
    }
  }
  return { status: 'timeout' }
}
