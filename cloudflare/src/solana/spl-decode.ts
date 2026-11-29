import {
  CLASSIC_TOKEN_PROGRAM_ID_STR,
  SYSTEM_PROGRAM_ID_STR,
  TOKEN_2022_PROGRAM_ID_STR,
  base58Encode,
  readU32le,
} from './codec'
import { fetchMultipleAccounts } from './rpc'

/**
 * Maximum external SPL/Token-2022 candidate accounts watched during simulation to decode
 * their `owner`, `delegate`, and `closeAuthority` pubkeys for `onBeforeBroadcast` screening.
 * Matches `SOLANA_TX_V1_MAX_ACCOUNTS` (`64`), fitting in a single 100-account RPC batch.
 */
export const MAX_SPL_SCREENING_WATCH_ACCOUNTS = 64

const SPL_ACCOUNT_MIN_LEN = 165

export interface DecodedSplAccountAuthorities {
  mint: string
  owner: string
  delegate: string | null
  closeAuthority: string | null
}

/**
 * Decode standard 165-byte SPL Token / Token-2022 account layout:
 *   [0..32]   mint
 *   [32..64]  owner
 *   [64..72]  amount
 *   [72..76]  delegate COption tag (0 or 1)
 *   [76..108] delegate pubkey
 *   [108]     state (1=Initialized, 2=Frozen)
 *   [129..133] close_authority COption tag (0 or 1)
 *   [133..165] close_authority pubkey
 */
export function decodeSplTokenAccountAuthorities(
  ownerProgram: string,
  bytes: Uint8Array | null | undefined,
): DecodedSplAccountAuthorities | null {
  if (
    (ownerProgram !== CLASSIC_TOKEN_PROGRAM_ID_STR && ownerProgram !== TOKEN_2022_PROGRAM_ID_STR) ||
    !bytes ||
    bytes.byteLength < SPL_ACCOUNT_MIN_LEN
  ) {
    return null
  }
  const state = bytes[108]!
  if (state !== 1 && state !== 2) return null

  const mint = base58Encode(bytes.subarray(0, 32))
  const owner = base58Encode(bytes.subarray(32, 64))
  const delegateOpt = readU32le(bytes, 72)
  const delegate = delegateOpt === 1 ? base58Encode(bytes.subarray(76, 108)) : null
  const closeOpt = readU32le(bytes, 129)
  const closeAuthority = closeOpt === 1 ? base58Encode(bytes.subarray(133, 165)) : null

  return { mint, owner, delegate, closeAuthority }
}

export interface SplScreeningFilterResult {
  watched: string[]
  overflowed: boolean
}

/**
 * Pre-simulation `dataSlice(0, 0)` filter selecting up to 64 SPL/Token-2022 (and uninitialized
 * writable accounts that may be created during execution) among candidate external addresses
 * so simulation watches them and decodes their real wallet owners (`owner`/`delegate`/`closeAuthority`)
 * before `onBeforeBroadcast` screening runs.
 */
export async function filterSplAccountsForScreening(params: {
  rpcUrl: string
  candidates: readonly string[]
  writableCandidates?: ReadonlySet<string>
  excluded: ReadonlySet<string>
  alwaysWatch?: readonly string[]
}): Promise<SplScreeningFilterResult> {
  const result: string[] = []
  const seen = new Set<string>()
  let overflowed = false
  const addWatched = (addr: string) => {
    if (seen.has(addr)) return
    if (result.length >= MAX_SPL_SCREENING_WATCH_ACCOUNTS) {
      overflowed = true
      return
    }
    seen.add(addr)
    result.push(addr)
  }
  for (const a of params.alwaysWatch ?? []) {
    if (a && !params.excluded.has(a)) addWatched(a)
  }
  const toProbe: string[] = []
  for (const c of params.candidates) {
    if (
      !c ||
      seen.has(c) ||
      params.excluded.has(c) ||
      c === SYSTEM_PROGRAM_ID_STR ||
      c === CLASSIC_TOKEN_PROGRAM_ID_STR ||
      c === TOKEN_2022_PROGRAM_ID_STR
    ) {
      continue
    }
    if (!toProbe.includes(c)) toProbe.push(c)
    if (toProbe.length >= 100) {
      overflowed = true
      break
    }
  }
  if (toProbe.length === 0) {
    return { watched: result, overflowed }
  }
  try {
    const metas = await fetchMultipleAccounts(params.rpcUrl, toProbe, {
      dataSlice: { offset: 0, length: 0 },
    })
    toProbe.forEach((addr, idx) => {
      const acc = metas[idx]
      const isSpl =
        acc &&
        (acc.owner === CLASSIC_TOKEN_PROGRAM_ID_STR || acc.owner === TOKEN_2022_PROGRAM_ID_STR)
      // Watch existing SPL/Token-2022 accounts AND every non-excluded writable external candidate
      // (including 1-lamport SystemProgram pre-funded accounts that CPI/preIx could Assign+InitializeAccount3)
      const isWritableCandidate = params.writableCandidates?.has(addr) ?? false
      if (isSpl || isWritableCandidate) {
        addWatched(addr)
      }
    })
  } catch {
    for (const addr of toProbe) {
      addWatched(addr)
    }
  }
  return { watched: result, overflowed }
}

/**
 * Expand raw involved addresses with decoded SPL/Token-2022 `owner`, `delegate`, and
 * `closeAuthority` pubkeys from post-simulation account states, returning a frozen sorted array.
 */
export function buildInvolvedAddresses(params: {
  directAddresses: readonly string[]
  watchedAccounts: ReadonlyArray<{
    address: string
    owner: string | null | undefined
    bytes: Uint8Array | null | undefined
  }>
  excluded?: ReadonlySet<string>
}): readonly string[] {
  const out = new Set<string>()
  const add = (addr: string | null | undefined) => {
    if (!addr || params.excluded?.has(addr)) return
    out.add(addr)
  }
  for (const a of params.directAddresses) add(a)
  for (const w of params.watchedAccounts) {
    add(w.address)
    if (w.owner && w.bytes) {
      const decoded = decodeSplTokenAccountAuthorities(w.owner, w.bytes)
      if (decoded) {
        add(decoded.owner)
        add(decoded.delegate)
        add(decoded.closeAuthority)
      }
    }
  }
  return Object.freeze(Array.from(out).sort())
}
