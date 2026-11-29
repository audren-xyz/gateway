import type { SolanaInstruction } from '../types'
import { base58Encode } from './codec'
import {
  DEFAULT_AUDREN_PROGRAM_ID_STR,
  MEMO_NOTES_PER_PAGE,
  NF_PER_PAGE,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SUBROOT,
  OPEN_PAGE_KIND_SUBTREE,
  OPEN_PAGE_MEMO_LOOKAHEAD_SLOT,
  OPEN_PAGE_WIRE_LEN,
  SUBROOTS_PER_PAGE,
  SUBTREE_LEAVES,
  buildOpenPageSolanaIx,
  computeOpenPageIxCuLimit,
  decodeLaneHeader,
  deriveLanePda,
  deriveLaneRentVaultPda,
  deriveMemoPda,
  deriveNfPagePda,
  deriveSubrootPda,
  deriveSubtreePda,
  listReferencedPageSlots,
  planAutoOpenPages,
  type DecodedLaneHeader,
  type PageSlotEntry,
  type ParsedPageAccounts,
} from './audren'
import { fetchMultipleAccounts } from './rpc'

export const PROACTIVE_OPEN_PAGE_WIRE_BYTES = 70

export interface FetchedAccountMeta {
  bytes: Uint8Array
  owner: string
}

export type MissingPagePlanResult =
  | { ok: true; openPageIxs: SolanaInstruction[] }
  | { ok: false; error: string }

function isInitializedAudrenPage(
  acc: FetchedAccountMeta | null | undefined,
  programId: string,
): boolean {
  return Boolean(acc && acc.owner === programId && acc.bytes.length > 0)
}

export function withOpenPageMaxPayerDeficit(
  ix: SolanaInstruction,
  maxPayerDeficit: bigint,
): SolanaInstruction {
  if (ix.data.length !== OPEN_PAGE_WIRE_LEN) return ix
  const data = new Uint8Array(ix.data)
  new DataView(data.buffer, data.byteOffset, data.byteLength).setBigUint64(15, maxPayerDeficit, true)
  return { ...ix, data }
}

export function planMissingOpenPageIxs(params: {
  payerB58: string
  poolId: number
  outLaneId: number
  laneAcc: FetchedAccountMeta | null | undefined
  pages: ParsedPageAccounts
  pageSlots: PageSlotEntry[]
  pageAccs: Array<FetchedAccountMeta | null | undefined>
  programId?: string
  outputCount?: number
  nullifierCount?: number
  laneCounters?: { nextLeaf: bigint; nfCount: bigint }
  alreadyScheduledPdas?: Set<string>
  maxPayerDeficit?: bigint
}): MissingPagePlanResult {
  const {
    payerB58,
    poolId,
    outLaneId,
    laneAcc,
    pages,
    pageSlots,
    pageAccs,
    programId = DEFAULT_AUDREN_PROGRAM_ID_STR,
    outputCount = 3,
    nullifierCount = 2,
    laneCounters,
    alreadyScheduledPdas,
  } = params

  const missing: PageSlotEntry[] = []
  for (let i = 0; i < pageSlots.length; i++) {
    const slot = pageSlots[i]!
    if (!isInitializedAudrenPage(pageAccs[i], programId) && !alreadyScheduledPdas?.has(slot.pda)) {
      missing.push(slot)
    }
  }
  if (missing.length === 0) return { ok: true, openPageIxs: [] }

  let nextLeaf: bigint
  let nfCount: bigint
  if (laneCounters) {
    nextLeaf = laneCounters.nextLeaf
    nfCount = laneCounters.nfCount
  } else {
    if (!laneAcc || laneAcc.owner !== programId || laneAcc.bytes.length === 0) {
      return {
        ok: false,
        error: `Cannot open missing page(s): LaneTreeState for pool ${poolId} lane ${outLaneId} is not initialized`,
      }
    }
    let hdr: DecodedLaneHeader
    try {
      hdr = decodeLaneHeader(laneAcc.bytes)
    } catch {
      return {
        ok: false,
        error: `Cannot open missing page(s): invalid LaneTreeState for pool ${poolId} lane ${outLaneId}`,
      }
    }
    if (hdr.poolId !== poolId || hdr.laneId !== outLaneId) {
      return { ok: false, error: `LaneTreeState header mismatch for pool ${poolId} lane ${outLaneId}` }
    }
    nextLeaf = hdr.nextLeaf
    nfCount = hdr.nfCount
  }

  const curSub = nextLeaf / BigInt(SUBTREE_LEAVES)
  const curRoot = curSub / BigInt(SUBROOTS_PER_PAGE)
  const curMemo = nextLeaf / BigInt(MEMO_NOTES_PER_PAGE)
  const curNf = nfCount / BigInt(NF_PER_PAGE)

  const deriveKindPda = (pageKind: number, seq: bigint): string => {
    if (pageKind === OPEN_PAGE_KIND_SUBTREE) {
      return base58Encode(deriveSubtreePda(poolId, outLaneId, seq, programId).address)
    }
    if (pageKind === OPEN_PAGE_KIND_SUBROOT) {
      return base58Encode(deriveSubrootPda(poolId, outLaneId, seq, programId).address)
    }
    if (pageKind === OPEN_PAGE_KIND_MEMO) {
      return base58Encode(deriveMemoPda(poolId, outLaneId, seq, programId).address)
    }
    return base58Encode(deriveNfPagePda(poolId, outLaneId, seq, programId).address)
  }

  const seenOpened = alreadyScheduledPdas ?? new Set<string>()
  const openPageIxs: SolanaInstruction[] = []

  for (const item of missing) {
    let pageKind: number
    let expectedSeq: bigint

    if (item.slot === 'outSub') {
      pageKind = OPEN_PAGE_KIND_SUBTREE
      expectedSeq = curSub
    } else if (item.slot === 'outRoot') {
      pageKind = OPEN_PAGE_KIND_SUBROOT
      expectedSeq = curRoot
    } else if (item.slot === 'outMemo') {
      pageKind = OPEN_PAGE_KIND_MEMO
      expectedSeq = curMemo
    } else if (item.slot === 'nfPage') {
      pageKind = OPEN_PAGE_KIND_NULLIFIER
      expectedSeq = curNf
    } else if (item.slot === 'nextSub') {
      pageKind = OPEN_PAGE_KIND_SUBTREE
      expectedSeq =
        curSub > 0n && pages.outSub === deriveKindPda(OPEN_PAGE_KIND_SUBTREE, curSub - 1n)
          ? curSub
          : curSub + 1n
    } else if (item.slot === 'nextMemo') {
      pageKind = OPEN_PAGE_KIND_MEMO
      expectedSeq =
        curMemo > 0n && pages.outMemo === deriveKindPda(OPEN_PAGE_KIND_MEMO, curMemo - 1n)
          ? curMemo
          : curMemo + 1n
    } else {
      pageKind = OPEN_PAGE_KIND_NULLIFIER
      expectedSeq =
        curNf > 0n && pages.nfPage === deriveKindPda(OPEN_PAGE_KIND_NULLIFIER, curNf - 1n)
          ? curNf
          : curNf + 1n
    }

    const expectedPda = deriveKindPda(pageKind, expectedSeq)
    if (item.pda !== expectedPda) {
      return {
        ok: false,
        error: `Unopened ${item.slot} PDA (${item.pda}) does not match expected canonical PDA (${expectedPda})`,
      }
    }

    const clampedOut = Math.max(0, Math.min(3, Math.trunc(outputCount)))
    const clampedNf = Math.max(0, Math.min(2, Math.trunc(nullifierCount)))
    if (
      clampedOut === 0 &&
      (item.slot === 'outSub' ||
        item.slot === 'outRoot' ||
        item.slot === 'outMemo' ||
        item.slot === 'nextSub' ||
        item.slot === 'nextMemo')
    ) {
      continue
    }

    if (item.slot === 'nextSub' && expectedSeq > curSub) {
      const subSlot = Number(nextLeaf % BigInt(SUBTREE_LEAVES))
      if (subSlot + clampedOut < SUBTREE_LEAVES - 12) {
        return {
          ok: false,
          error: `Premature rollover OpenPage rejected for nextSub (offset ${subSlot}/${SUBTREE_LEAVES})`,
        }
      }
    } else if (item.slot === 'nextMemo' && expectedSeq > curMemo) {
      const memoSlot = Number(nextLeaf % BigInt(MEMO_NOTES_PER_PAGE))
      if (memoSlot < Number(OPEN_PAGE_MEMO_LOOKAHEAD_SLOT)) {
        return {
          ok: false,
          error: `Premature rollover OpenPage rejected for nextMemo (offset ${memoSlot}/${MEMO_NOTES_PER_PAGE})`,
        }
      }
    } else if (item.slot === 'nextNf' && expectedSeq > curNf) {
      const nfSlot = Number(nfCount % BigInt(NF_PER_PAGE))
      if (nfSlot + clampedNf < NF_PER_PAGE - 8) {
        return {
          ok: false,
          error: `Premature rollover OpenPage rejected for nextNf (offset ${nfSlot}/${NF_PER_PAGE})`,
        }
      }
    } else if (pageKind === OPEN_PAGE_KIND_SUBROOT && expectedSeq > curRoot) {
      const subrootSlot = Number(curSub % BigInt(SUBROOTS_PER_PAGE))
      if (subrootSlot < 280) {
        return {
          ok: false,
          error: `Premature OpenPage rejected for outRoot (subroot slot ${subrootSlot}/${SUBROOTS_PER_PAGE})`,
        }
      }
    }

    if (!seenOpened.has(expectedPda)) {
      seenOpened.add(expectedPda)
      openPageIxs.push(
        buildOpenPageSolanaIx({
          payer: payerB58,
          pageKind,
          poolId,
          laneId: outLaneId,
          pageSeq: expectedSeq,
          maxPayerDeficit: params.maxPayerDeficit,
          programId,
        }),
      )
    }
  }

  return { ok: true, openPageIxs }
}

export function planBatchMissingOpenPageIxs(params: {
  payerB58: string
  programId?: string
  entries: Array<{
    poolId: number
    outLaneId: number
    outputCount: number
    nullifierCount: number
    pages: ParsedPageAccounts
  }>
  fetchedAccounts: Map<string, FetchedAccountMeta | null>
  maxPayerDeficit?: bigint
}): MissingPagePlanResult {
  const { payerB58, entries, fetchedAccounts, programId = DEFAULT_AUDREN_PROGRAM_ID_STR } = params
  const laneCountersByKey = new Map<string, { nextLeaf: bigint; nfCount: bigint }>()
  const alreadyScheduledPdas = new Set<string>()
  const openPageIxs: SolanaInstruction[] = []

  for (const entry of entries) {
    const laneKey = `${entry.poolId}:${entry.outLaneId}`
    const lanePda = base58Encode(deriveLanePda(entry.poolId, entry.outLaneId, programId).address)
    const laneAcc = fetchedAccounts.get(lanePda) ?? null
    const pageSlots = listReferencedPageSlots(entry.pages)
    const pageAccs = pageSlots.map((s) => fetchedAccounts.get(s.pda) ?? null)

    let counters = laneCountersByKey.get(laneKey)
    if (!counters && laneAcc && laneAcc.owner === programId && laneAcc.bytes.length > 0) {
      try {
        const hdr = decodeLaneHeader(laneAcc.bytes)
        if (hdr.poolId === entry.poolId && hdr.laneId === entry.outLaneId) {
          counters = { nextLeaf: hdr.nextLeaf, nfCount: hdr.nfCount }
          laneCountersByKey.set(laneKey, counters)
        }
      } catch {
        // Handled cleanly inside planMissingOpenPageIxs when any page is missing
      }
    }

    const res = planMissingOpenPageIxs({
      payerB58,
      poolId: entry.poolId,
      outLaneId: entry.outLaneId,
      laneAcc,
      pages: entry.pages,
      pageSlots,
      pageAccs,
      programId,
      outputCount: entry.outputCount,
      nullifierCount: entry.nullifierCount,
      laneCounters: counters,
      alreadyScheduledPdas,
      maxPayerDeficit: params.maxPayerDeficit,
    })
    if (!res.ok) return res
    openPageIxs.push(...res.openPageIxs)

    if (counters) {
      counters.nextLeaf += BigInt(entry.outputCount)
      counters.nfCount += BigInt(entry.nullifierCount)
    }
  }

  return { ok: true, openPageIxs }
}

export interface RentFloors {
  laneRentVaultReserveFloor: bigint
  subRentFloor: bigint
  srRentFloor: bigint
  memoRentFloor: bigint
  nfPageRentFloor: bigint
}

export function pageRentForKind(pageKind: number, floors: RentFloors): bigint {
  if (pageKind === OPEN_PAGE_KIND_SUBTREE) return floors.subRentFloor
  if (pageKind === OPEN_PAGE_KIND_SUBROOT) return floors.srRentFloor
  if (pageKind === OPEN_PAGE_KIND_MEMO) return floors.memoRentFloor
  return floors.nfPageRentFloor
}

export function computeOpenPageDeficits(params: {
  exactIxs: SolanaInstruction[]
  proactiveIxs: SolanaInstruction[]
  preAccountInfoMap: Map<string, { bytes: Uint8Array; lamports: number; owner: string } | null>
  floors: RentFloors
  programId?: string
}): {
  exactDeficitFloor: bigint
  proactiveDeficitFloor: bigint
  totalDeficitFloor: bigint
  perExactDeficits: bigint[]
} {
  const { exactIxs, proactiveIxs, preAccountInfoMap, floors, programId = DEFAULT_AUDREN_PROGRAM_ID_STR } = params
  const laneVaultAvail = new Map<string, bigint>()

  const consumeOpenIx = (openIx: SolanaInstruction, subtractExistingLamports: boolean): bigint => {
    const pagePdaB58 = base58Encode(openIx.accounts[4]!.pubkey)
    const pageAcc = preAccountInfoMap.get(pagePdaB58)
    if (pageAcc?.owner === programId && pageAcc.bytes.length > 0) return 0n
    const vaultPdaB58 = base58Encode(openIx.accounts[3]!.pubkey)
    if (!laneVaultAvail.has(vaultPdaB58)) {
      const vaultAcc = preAccountInfoMap.get(vaultPdaB58)
      const rawVault = BigInt(vaultAcc?.lamports ?? 0)
      laneVaultAvail.set(
        vaultPdaB58,
        rawVault > floors.laneRentVaultReserveFloor ? rawVault - floors.laneRentVaultReserveFloor : 0n,
      )
    }
    const pageRent = pageRentForKind(openIx.data[1]!, floors)
    const existingPageLamports = subtractExistingLamports ? BigInt(pageAcc?.lamports ?? 0) : 0n
    const needed = pageRent > existingPageLamports ? pageRent - existingPageLamports : 0n
    const avail = laneVaultAvail.get(vaultPdaB58) ?? 0n
    const subsidy = avail < needed ? avail : needed
    laneVaultAvail.set(vaultPdaB58, avail - subsidy)
    return needed - subsidy
  }

  let exactDeficitFloor = 0n
  const perExactDeficits: bigint[] = []
  for (const ix of exactIxs) {
    const d = consumeOpenIx(ix, true)
    perExactDeficits.push(d)
    exactDeficitFloor += d
  }
  let proactiveDeficitFloor = 0n
  for (const ix of proactiveIxs) {
    proactiveDeficitFloor += consumeOpenIx(ix, false)
  }
  return {
    exactDeficitFloor,
    proactiveDeficitFloor,
    totalDeficitFloor: exactDeficitFloor + proactiveDeficitFloor,
    perExactDeficits,
  }
}

export async function planRolloverOpenPages(params: {
  rpcUrl: string
  payerB58: string
  programId: string
  entries: Array<{
    poolId: number
    outLaneId: number
    outputCount: number
    nullifierCount: number
    pages: ParsedPageAccounts
  }>
  fetchedAccounts: Map<string, FetchedAccountMeta | null>
  preAccountInfoMap: Map<string, { bytes: Uint8Array; lamports: number; owner: string } | null>
  rentFloors: RentFloors
  exactPlan: Extract<MissingPagePlanResult, { ok: true }>
  allowProactive: boolean
  maxExtraAccounts: number
  maxExtraByBytes: number
  maxExtraCu: number
}): Promise<{
  exactOpenPageIxs: SolanaInstruction[]
  exactLaneIds: number[]
  proactiveLaneMap: Map<number, SolanaInstruction[]>
}> {
  const {
    rpcUrl,
    payerB58,
    programId,
    entries,
    fetchedAccounts,
    preAccountInfoMap,
    rentFloors,
    exactPlan,
    allowProactive,
    maxExtraAccounts,
    maxExtraByBytes,
    maxExtraCu,
  } = params

  const exactOpenPageIxs = exactPlan.openPageIxs
  const exactLaneIds = Array.from(new Set(exactOpenPageIxs.map((ix) => ix.data[6]!)))
  const proactiveLaneMap = new Map<number, SolanaInstruction[]>()
  if (!allowProactive || maxExtraAccounts <= 0 || maxExtraByBytes <= 0 || maxExtraCu <= 0) {
    return { exactOpenPageIxs, exactLaneIds, proactiveLaneMap }
  }

  const alreadyScheduledPdas = new Set<string>(
    exactOpenPageIxs.map((ix) => base58Encode(ix.accounts[4]!.pubkey)),
  )
  const totalsByLane = new Map<
    string,
    { poolId: number; laneId: number; numOutputs: number; numNfs: number }
  >()
  for (const e of entries) {
    const k = `${e.poolId}:${e.outLaneId}`
    const prev = totalsByLane.get(k)
    if (prev) {
      prev.numOutputs += e.outputCount
      prev.numNfs += e.nullifierCount
    } else {
      totalsByLane.set(k, {
        poolId: e.poolId,
        laneId: e.outLaneId,
        numOutputs: e.outputCount,
        numNfs: e.nullifierCount,
      })
    }
  }

  const candidates: Array<{
    poolId: number
    laneId: number
    pageKind: number
    pageSeq: bigint
    pda: string
    laneRentVaultPda: string
  }> = []

  for (const lane of totalsByLane.values()) {
    const lanePda = base58Encode(deriveLanePda(lane.poolId, lane.laneId, programId).address)
    const laneAcc = fetchedAccounts.get(lanePda)
    if (!laneAcc || laneAcc.owner !== programId || laneAcc.bytes.length === 0) continue
    let hdr: DecodedLaneHeader
    try {
      hdr = decodeLaneHeader(laneAcc.bytes)
    } catch {
      continue
    }
    if (hdr.poolId !== lane.poolId || hdr.laneId !== lane.laneId) continue
    const targets = planAutoOpenPages({
      programId,
      poolId: lane.poolId,
      laneId: lane.laneId,
      nextLeaf: hdr.nextLeaf,
      nfCount: hdr.nfCount,
      numOutputs: lane.numOutputs,
      numNfs: lane.numNfs,
      existingPages: alreadyScheduledPdas,
    })
    const laneRentVaultPda = base58Encode(
      deriveLaneRentVaultPda(lane.poolId, lane.laneId, programId).address,
    )
    for (const t of targets) {
      if (alreadyScheduledPdas.has(t.pda)) continue
      const existing = fetchedAccounts.get(t.pda)
      if (isInitializedAudrenPage(existing, programId)) {
        alreadyScheduledPdas.add(t.pda)
        continue
      }
      alreadyScheduledPdas.add(t.pda)
      candidates.push({
        poolId: lane.poolId,
        laneId: lane.laneId,
        pageKind: t.pageKind,
        pageSeq: t.pageSeq,
        pda: t.pda,
        laneRentVaultPda,
      })
    }
  }

  if (candidates.length === 0) return { exactOpenPageIxs, exactLaneIds, proactiveLaneMap }

  const unfetched = candidates.map((c) => c.pda).filter((pda) => !preAccountInfoMap.has(pda))
  if (unfetched.length > 0) {
    try {
      const infos = await fetchMultipleAccounts(rpcUrl, unfetched, {
        dataSlice: { offset: 0, length: 0 },
      })
      unfetched.forEach((pda, idx) => {
        const acc = infos[idx] ?? null
        preAccountInfoMap.set(pda, acc)
        fetchedAccounts.set(pda, acc ? { bytes: acc.bytes, owner: acc.owner } : null)
      })
    } catch {
      return { exactOpenPageIxs, exactLaneIds, proactiveLaneMap }
    }
  }

  // Reserve exact rollover LaneRentVault spend first so proactive opens NEVER starve exact rollovers
  const vaultAvail = new Map<string, bigint>()
  const getVaultAvail = (vaultPda: string): bigint => {
    if (!vaultAvail.has(vaultPda)) {
      const acc = preAccountInfoMap.get(vaultPda)
      const raw = BigInt(acc?.lamports ?? 0)
      vaultAvail.set(
        vaultPda,
        raw > rentFloors.laneRentVaultReserveFloor ? raw - rentFloors.laneRentVaultReserveFloor : 0n,
      )
    }
    return vaultAvail.get(vaultPda)!
  }
  for (const exactIx of exactOpenPageIxs) {
    const vPda = base58Encode(exactIx.accounts[3]!.pubkey)
    const need = pageRentForKind(exactIx.data[1]!, rentFloors)
    const cur = getVaultAvail(vPda)
    vaultAvail.set(vPda, cur > need ? cur - need : 0n)
  }

  let remAccounts = maxExtraAccounts
  let remBytes = maxExtraByBytes
  let remCu = maxExtraCu

  for (const cand of candidates) {
    const existingAcc = preAccountInfoMap.get(cand.pda)
    if (existingAcc && existingAcc.owner === programId) continue
    const rent = pageRentForKind(cand.pageKind, rentFloors)
    const avail = getVaultAvail(cand.laneRentVaultPda)
    if (avail < rent) continue
    const openIx = buildOpenPageSolanaIx({
      payer: payerB58,
      pageKind: cand.pageKind,
      poolId: cand.poolId,
      laneId: cand.laneId,
      pageSeq: cand.pageSeq,
      maxPayerDeficit: 0n,
      programId,
    })
    const ixCu = computeOpenPageIxCuLimit(openIx, programId)
    if (remAccounts < 1 || remBytes < 1 || remCu < ixCu) continue
    vaultAvail.set(cand.laneRentVaultPda, avail - rent)
    remAccounts -= 1
    remBytes -= 1
    remCu -= ixCu
    const list = proactiveLaneMap.get(cand.laneId) ?? []
    list.push(openIx)
    proactiveLaneMap.set(cand.laneId, list)
  }

  return { exactOpenPageIxs, exactLaneIds, proactiveLaneMap }
}
