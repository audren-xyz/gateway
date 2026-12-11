import type { SolanaInstruction } from '../types'
import { base58Encode } from './codec'
import {
  BUNDLES_PER_PAGE,
  DEFAULT_AUDREN_PROGRAM_ID_STR,
  KEMS_PER_PAGE,
  MEMO_NOTES_PER_PAGE,
  NF_PER_PAGE,
  OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT,
  OPEN_PAGE_KEM_LOOKAHEAD_SLOT,
  OPEN_PAGE_KIND_BUNDLE,
  OPEN_PAGE_KIND_KEM,
  OPEN_PAGE_KIND_MEMO,
  OPEN_PAGE_KIND_NULLIFIER,
  OPEN_PAGE_KIND_SIBLING,
  OPEN_PAGE_KIND_SUBROOT,
  OPEN_PAGE_MEMO_LOOKAHEAD_SLOT,
  OPEN_PAGE_NF_LOOKAHEAD_SLOT,
  OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT,
  OPEN_PAGE_WIRE_LEN,
  SIBLINGS_PER_PAGE,
  SUBROOTS_PER_PAGE,
  buildOpenPageSolanaIx,
  computeOpenPageIxCuLimit,
  decodeTreeStateWithOptionalStable,
  deriveBundlePda,
  deriveKemPda,
  deriveMemoPda,
  deriveNfPagePda,
  deriveRentVaultPda,
  deriveSiblingPda,
  deriveSubrootPda,
  deriveTreePda,
  listReferencedPageSlots,
  planAutoOpenPages,
  type PageSlotEntry,
  type ParsedPageAccounts,
  type TreeState,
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
  new DataView(data.buffer, data.byteOffset, data.byteLength).setBigUint64(14, maxPayerDeficit, true)
  const accounts = ix.accounts.map((a, idx) =>
    idx === 0 ? { ...a, isWritable: maxPayerDeficit > 0n } : a,
  )
  return { ...ix, accounts, data }
}

interface TreeCounters {
  nextBundleIndex: bigint
  nextSiblingIndex: bigint
  subrootCount: bigint
  nextMemoIndex: bigint
  nextKemIndex: bigint
  nfCount: bigint
  digits?: Uint8Array
}

export function planMissingOpenPageIxs(params: {
  payerB58: string
  poolId: number
  treeAcc: FetchedAccountMeta | null | undefined
  pages: ParsedPageAccounts
  pageSlots: PageSlotEntry[]
  pageAccs: Array<FetchedAccountMeta | null | undefined>
  programId?: string
  outputCount?: number
  kemCount?: number
  treeCounters?: TreeCounters
  alreadyScheduledPdas?: Set<string>
  maxPayerDeficit?: bigint
}): MissingPagePlanResult {
  const {
    payerB58,
    poolId,
    treeAcc,
    pages,
    pageSlots,
    pageAccs,
    programId = DEFAULT_AUDREN_PROGRAM_ID_STR,
    outputCount = 3,
    kemCount = 0,
    treeCounters,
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

  let counters: TreeCounters
  if (treeCounters) {
    counters = treeCounters
  } else {
    if (!treeAcc || treeAcc.owner !== programId || treeAcc.bytes.length === 0) {
      return {
        ok: false,
        error: `Cannot open missing page(s): TreeState for pool ${poolId} is not initialized`,
      }
    }
    let tree: ReturnType<typeof decodeTreeStateWithOptionalStable>
    try {
      tree = decodeTreeStateWithOptionalStable(treeAcc.bytes)
    } catch {
      return {
        ok: false,
        error: `Cannot open missing page(s): invalid TreeState for pool ${poolId}`,
      }
    }
    if (tree.poolId !== poolId) {
      return { ok: false, error: `TreeState poolId mismatch for pool ${poolId}` }
    }
    counters = {
      nextBundleIndex: tree.nextBundleIndex,
      nextSiblingIndex: tree.nextSiblingIndex,
      subrootCount: tree.subrootCount,
      nextMemoIndex: tree.nextMemoIndex,
      nextKemIndex: tree.nextKemIndex,
      nfCount: tree.nfCount,
    }
  }

  const curBundle = counters.nextBundleIndex / BigInt(BUNDLES_PER_PAGE)
  const curSibling = counters.nextSiblingIndex / BigInt(SIBLINGS_PER_PAGE)
  const curSubroot = counters.subrootCount / BigInt(SUBROOTS_PER_PAGE)
  const curMemo = counters.nextMemoIndex / BigInt(MEMO_NOTES_PER_PAGE)
  const curKem = counters.nextKemIndex / BigInt(KEMS_PER_PAGE)
  const curNf = counters.nfCount / BigInt(NF_PER_PAGE)

  const deriveKindPda = (pageKind: number, seq: bigint): string => {
    if (pageKind === OPEN_PAGE_KIND_BUNDLE) {
      return base58Encode(deriveBundlePda(poolId, seq, programId).address)
    }
    if (pageKind === OPEN_PAGE_KIND_SIBLING) {
      return base58Encode(deriveSiblingPda(poolId, seq, programId).address)
    }
    if (pageKind === OPEN_PAGE_KIND_SUBROOT) {
      return base58Encode(deriveSubrootPda(poolId, seq, programId).address)
    }
    if (pageKind === OPEN_PAGE_KIND_MEMO) {
      return base58Encode(deriveMemoPda(poolId, seq, programId).address)
    }
    if (pageKind === OPEN_PAGE_KIND_KEM) {
      return base58Encode(deriveKemPda(poolId, seq, programId).address)
    }
    return base58Encode(deriveNfPagePda(poolId, seq, programId).address)
  }

  const seenOpened = alreadyScheduledPdas ?? new Set<string>()
  const openPageIxs: SolanaInstruction[] = []

  for (const item of missing) {
    const clampedOut = Math.max(0, Math.min(4, Math.trunc(outputCount)))
    if (
      clampedOut === 0 &&
      (item.slot === 'bundlePage' ||
        item.slot === 'siblingPage' ||
        item.slot === 'subrootPage' ||
        item.slot === 'memoPage' ||
        item.slot === 'kemPage' ||
        item.slot === 'nextBundle' ||
        item.slot === 'nextSibling' ||
        item.slot === 'nextMemo' ||
        item.slot === 'nextKem')
    ) {
      continue
    }
    if (kemCount === 0 && (item.slot === 'kemPage' || item.slot === 'nextKem')) {
      continue
    }

    let pageKind: number
    let expectedSeq: bigint

    if (item.slot === 'bundlePage') {
      pageKind = OPEN_PAGE_KIND_BUNDLE
      expectedSeq = curBundle
    } else if (item.slot === 'siblingPage') {
      pageKind = OPEN_PAGE_KIND_SIBLING
      expectedSeq = curSibling
    } else if (item.slot === 'subrootPage') {
      pageKind = OPEN_PAGE_KIND_SUBROOT
      expectedSeq = curSubroot
    } else if (item.slot === 'memoPage') {
      pageKind = OPEN_PAGE_KIND_MEMO
      expectedSeq = curMemo
    } else if (item.slot === 'kemPage') {
      pageKind = OPEN_PAGE_KIND_KEM
      expectedSeq = curKem
    } else if (item.slot === 'nfPage') {
      pageKind = OPEN_PAGE_KIND_NULLIFIER
      expectedSeq = curNf
    } else if (item.slot === 'nextBundle') {
      pageKind = OPEN_PAGE_KIND_BUNDLE
      expectedSeq =
        curBundle > 0n && pages.bundlePage === deriveKindPda(OPEN_PAGE_KIND_BUNDLE, curBundle - 1n)
          ? curBundle
          : curBundle + 1n
    } else if (item.slot === 'nextSibling') {
      pageKind = OPEN_PAGE_KIND_SIBLING
      expectedSeq =
        curSibling > 0n && pages.siblingPage === deriveKindPda(OPEN_PAGE_KIND_SIBLING, curSibling - 1n)
          ? curSibling
          : curSibling + 1n
    } else if (item.slot === 'nextMemo') {
      pageKind = OPEN_PAGE_KIND_MEMO
      expectedSeq =
        curMemo > 0n && pages.memoPage === deriveKindPda(OPEN_PAGE_KIND_MEMO, curMemo - 1n)
          ? curMemo
          : curMemo + 1n
    } else if (item.slot === 'nextKem') {
      pageKind = OPEN_PAGE_KIND_KEM
      expectedSeq =
        curKem > 0n && pages.kemPage === deriveKindPda(OPEN_PAGE_KIND_KEM, curKem - 1n)
          ? curKem
          : curKem + 1n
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

    if (item.slot === 'nextBundle' && expectedSeq > curBundle) {
      const slotOff = Number(counters.nextBundleIndex % BigInt(BUNDLES_PER_PAGE))
      if (slotOff < Number(OPEN_PAGE_BUNDLE_LOOKAHEAD_SLOT)) {
        return {
          ok: false,
          error: `Premature rollover OpenPage rejected for nextBundle (offset ${slotOff}/${BUNDLES_PER_PAGE})`,
        }
      }
    } else if (item.slot === 'nextSibling' && expectedSeq > curSibling) {
      const slotOff = Number(counters.nextSiblingIndex % BigInt(SIBLINGS_PER_PAGE))
      if (slotOff < Number(OPEN_PAGE_SIBLING_LOOKAHEAD_SLOT)) {
        return {
          ok: false,
          error: `Premature rollover OpenPage rejected for nextSibling (offset ${slotOff}/${SIBLINGS_PER_PAGE})`,
        }
      }
    } else if (item.slot === 'nextMemo' && expectedSeq > curMemo) {
      const slotOff = Number(counters.nextMemoIndex % BigInt(MEMO_NOTES_PER_PAGE))
      if (slotOff < Number(OPEN_PAGE_MEMO_LOOKAHEAD_SLOT)) {
        return {
          ok: false,
          error: `Premature rollover OpenPage rejected for nextMemo (offset ${slotOff}/${MEMO_NOTES_PER_PAGE})`,
        }
      }
    } else if (item.slot === 'nextKem' && expectedSeq > curKem) {
      const slotOff = Number(counters.nextKemIndex % BigInt(KEMS_PER_PAGE))
      if (slotOff < Number(OPEN_PAGE_KEM_LOOKAHEAD_SLOT)) {
        return {
          ok: false,
          error: `Premature rollover OpenPage rejected for nextKem (offset ${slotOff}/${KEMS_PER_PAGE})`,
        }
      }
    } else if (item.slot === 'nextNf' && expectedSeq > curNf) {
      const slotOff = Number(counters.nfCount % BigInt(NF_PER_PAGE))
      if (slotOff < Number(OPEN_PAGE_NF_LOOKAHEAD_SLOT)) {
        return {
          ok: false,
          error: `Premature rollover OpenPage rejected for nextNf (offset ${slotOff}/${NF_PER_PAGE})`,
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
    kemCount?: number
    nullifierCount: number
    pages: ParsedPageAccounts
  }>
  fetchedAccounts: Map<string, FetchedAccountMeta | null>
  maxPayerDeficit?: bigint
}): MissingPagePlanResult {
  const { payerB58, entries, fetchedAccounts, programId = DEFAULT_AUDREN_PROGRAM_ID_STR } = params
  const countersByPool = new Map<number, TreeCounters>()
  const alreadyScheduledPdas = new Set<string>()
  const openPageIxs: SolanaInstruction[] = []

  for (const entry of entries) {
    const treePda = base58Encode(deriveTreePda(entry.poolId, programId).address)
    const treeAcc = fetchedAccounts.get(treePda) ?? null
    const pageSlots = listReferencedPageSlots(entry.pages)
    const pageAccs = pageSlots.map((s) => fetchedAccounts.get(s.pda) ?? null)

    let counters = countersByPool.get(entry.poolId)
    if (!counters && treeAcc && treeAcc.owner === programId && treeAcc.bytes.length > 0) {
      try {
        const tree = decodeTreeStateWithOptionalStable(treeAcc.bytes)
        if (tree.poolId === entry.poolId) {
          counters = {
            nextBundleIndex: tree.nextBundleIndex,
            nextSiblingIndex: tree.nextSiblingIndex,
            subrootCount: tree.subrootCount,
            nextMemoIndex: tree.nextMemoIndex,
            nextKemIndex: tree.nextKemIndex,
            nfCount: tree.nfCount,
            digits: new Uint8Array(tree.digits),
          }
          countersByPool.set(entry.poolId, counters)
        }
      } catch {
        // Handled cleanly inside planMissingOpenPageIxs when any page is missing
      }
    }

    const res = planMissingOpenPageIxs({
      payerB58,
      poolId: entry.poolId,
      treeAcc,
      pages: entry.pages,
      pageSlots,
      pageAccs,
      programId,
      outputCount: entry.outputCount,
      kemCount: entry.kemCount ?? 0,
      treeCounters: counters,
      alreadyScheduledPdas,
      maxPayerDeficit: params.maxPayerDeficit,
    })
    if (!res.ok) return res
    openPageIxs.push(...res.openPageIxs)

    if (counters) {
      if (entry.outputCount > 0) {
        if (counters.digits) {
          // Exact Regular Redundant Binary Forest transition matching program/src/forest.rs:253-302
          const lowestTwo = counters.digits.findIndex((d) => d === 2)
          if (lowestTwo >= 0 && lowestTwo + 1 < counters.digits.length) {
            counters.digits[lowestTwo] = 0
            counters.digits[lowestTwo + 1] = (counters.digits[lowestTwo + 1] ?? 0) + 1
            if (lowestTwo === 7) {
              counters.subrootCount += 1n
            }
          }
          counters.digits[0] = (counters.digits[0] ?? 0) + 1
        }
        counters.nextBundleIndex += 1n
        counters.nextSiblingIndex += 1n
        counters.nextMemoIndex += BigInt(entry.outputCount)
        counters.nextKemIndex += BigInt(entry.kemCount ?? 0)
      }
      counters.nfCount += BigInt(entry.nullifierCount)
    }
  }

  return { ok: true, openPageIxs }
}

export interface RentFloors {
  rentVaultReserveFloor: bigint
  bundleRentFloor: bigint
  siblingRentFloor: bigint
  subrootRentFloor: bigint
  memoRentFloor: bigint
  kemRentFloor: bigint
  nfPageRentFloor: bigint
}

export function pageRentForKind(pageKind: number, floors: RentFloors): bigint {
  if (pageKind === OPEN_PAGE_KIND_BUNDLE) return floors.bundleRentFloor
  if (pageKind === OPEN_PAGE_KIND_SIBLING) return floors.siblingRentFloor
  if (pageKind === OPEN_PAGE_KIND_SUBROOT) return floors.subrootRentFloor
  if (pageKind === OPEN_PAGE_KIND_MEMO) return floors.memoRentFloor
  if (pageKind === OPEN_PAGE_KIND_KEM) return floors.kemRentFloor
  return floors.nfPageRentFloor
}

export function computeOpenPageDeficits(params: {
  exactIxs: SolanaInstruction[]
  proactiveIxs: SolanaInstruction[]
  preAccountInfoMap: Map<string, { bytes: Uint8Array; lamports: bigint; owner: string } | null>
  floors: RentFloors
  programId?: string
}): {
  exactDeficitFloor: bigint
  proactiveDeficitFloor: bigint
  totalDeficitFloor: bigint
  perExactDeficits: bigint[]
  postOpenVaultAvail: Map<string, bigint>
} {
  const { exactIxs, proactiveIxs, preAccountInfoMap, floors, programId = DEFAULT_AUDREN_PROGRAM_ID_STR } = params
  const vaultAvail = new Map<string, bigint>()

  const consumeOpenIx = (openIx: SolanaInstruction, subtractExistingLamports: boolean): bigint => {
    const pagePdaB58 = base58Encode(openIx.accounts[4]!.pubkey)
    const pageAcc = preAccountInfoMap.get(pagePdaB58)
    if (pageAcc?.owner === programId && pageAcc.bytes.length > 0) return 0n
    const vaultPdaB58 = base58Encode(openIx.accounts[3]!.pubkey)
    if (!vaultAvail.has(vaultPdaB58)) {
      const vaultAcc = preAccountInfoMap.get(vaultPdaB58)
      const rawVault = BigInt(vaultAcc?.lamports ?? 0)
      vaultAvail.set(
        vaultPdaB58,
        rawVault > floors.rentVaultReserveFloor ? rawVault - floors.rentVaultReserveFloor : 0n,
      )
    }
    const pageRent = pageRentForKind(openIx.data[1]!, floors)
    const existingPageLamports = subtractExistingLamports ? BigInt(pageAcc?.lamports ?? 0) : 0n
    const needed = pageRent > existingPageLamports ? pageRent - existingPageLamports : 0n
    const avail = vaultAvail.get(vaultPdaB58) ?? 0n
    const subsidy = avail < needed ? avail : needed
    vaultAvail.set(vaultPdaB58, avail - subsidy)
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
    // Codex R12 #18: Subtract existing lamports on prefunded proactive page PDAs just like exact
    // pages and on-chain `program/src/lib.rs:661` so fundable proactive pages are never dropped.
    proactiveDeficitFloor += consumeOpenIx(ix, true)
  }
  return {
    exactDeficitFloor,
    proactiveDeficitFloor,
    totalDeficitFloor: exactDeficitFloor + proactiveDeficitFloor,
    perExactDeficits,
    postOpenVaultAvail: vaultAvail,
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
    kemCount?: number
    nullifierCount: number
    pages: ParsedPageAccounts
  }>
  fetchedAccounts: Map<string, FetchedAccountMeta | null>
  preAccountInfoMap: Map<string, { bytes: Uint8Array; lamports: bigint; owner: string } | null>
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
  const exactLaneIds = exactOpenPageIxs.length > 0 ? [0] : []
  const proactiveLaneMap = new Map<number, SolanaInstruction[]>()
  if (!allowProactive || maxExtraAccounts <= 0 || maxExtraByBytes <= 0 || maxExtraCu <= 0) {
    return { exactOpenPageIxs, exactLaneIds, proactiveLaneMap }
  }

  const alreadyScheduledPdas = new Set<string>(
    exactOpenPageIxs.map((ix) => base58Encode(ix.accounts[4]!.pubkey)),
  )
  const totalsByPool = new Map<
    number,
    { poolId: number; numBundles: number; numSiblings: number; numMemos: number; numKems: number; numNfs: number }
  >()
  for (const e of entries) {
    const hasOut = e.outputCount > 0 ? 1 : 0
    const prev = totalsByPool.get(e.poolId)
    if (prev) {
      prev.numBundles += hasOut
      prev.numSiblings += hasOut
      prev.numMemos += e.outputCount
      prev.numKems += e.kemCount ?? 0
      prev.numNfs += e.nullifierCount
    } else {
      totalsByPool.set(e.poolId, {
        poolId: e.poolId,
        numBundles: hasOut,
        numSiblings: hasOut,
        numMemos: e.outputCount,
        numKems: e.kemCount ?? 0,
        numNfs: e.nullifierCount,
      })
    }
  }

  const candidates: Array<{
    poolId: number
    pageKind: number
    pageSeq: bigint
    pda: string
    rentVaultPda: string
  }> = []

  for (const pool of totalsByPool.values()) {
    const treePda = base58Encode(deriveTreePda(pool.poolId, programId).address)
    const treeAcc = fetchedAccounts.get(treePda)
    if (!treeAcc || treeAcc.owner !== programId || treeAcc.bytes.length === 0) continue
    let tree: ReturnType<typeof decodeTreeStateWithOptionalStable>
    try {
      tree = decodeTreeStateWithOptionalStable(treeAcc.bytes)
    } catch {
      continue
    }
    if (tree.poolId !== pool.poolId) continue
    const targets = planAutoOpenPages({
      programId,
      poolId: pool.poolId,
      tree,
      numBundles: pool.numBundles,
      numSiblings: pool.numSiblings,
      numMemos: pool.numMemos,
      numKems: pool.numKems,
      numNfs: pool.numNfs,
      existingPages: alreadyScheduledPdas,
    })
    const rentVaultPda = base58Encode(deriveRentVaultPda(pool.poolId, programId).address)
    for (const t of targets) {
      if (alreadyScheduledPdas.has(t.pda)) continue
      const existing = fetchedAccounts.get(t.pda)
      if (isInitializedAudrenPage(existing, programId)) {
        alreadyScheduledPdas.add(t.pda)
        continue
      }
      alreadyScheduledPdas.add(t.pda)
      candidates.push({
        poolId: pool.poolId,
        pageKind: t.pageKind,
        pageSeq: t.pageSeq,
        pda: t.pda,
        rentVaultPda,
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

  // Reserve exact rollover RentVault spend first so proactive opens NEVER starve exact rollovers
  const vaultAvail = new Map<string, bigint>()
  const getVaultAvail = (vaultPda: string): bigint => {
    if (!vaultAvail.has(vaultPda)) {
      const acc = preAccountInfoMap.get(vaultPda)
      const raw = BigInt(acc?.lamports ?? 0)
      vaultAvail.set(
        vaultPda,
        raw > rentFloors.rentVaultReserveFloor ? raw - rentFloors.rentVaultReserveFloor : 0n,
      )
    }
    return vaultAvail.get(vaultPda)!
  }
  for (const exactIx of exactOpenPageIxs) {
    const vPda = base58Encode(exactIx.accounts[3]!.pubkey)
    const pPda = base58Encode(exactIx.accounts[4]!.pubkey)
    const existingExact = preAccountInfoMap.get(pPda)
    const existingExactLamports = BigInt(existingExact?.lamports ?? 0)
    const fullRent = pageRentForKind(exactIx.data[1]!, rentFloors)
    const need = fullRent > existingExactLamports ? fullRent - existingExactLamports : 0n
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
    // Codex R11 #15: On-chain `OpenPage` charges only the remaining rent deficit above any
    // lamports already held by a prefunded System-owned page PDA (`program/src/lib.rs:659`).
    const existingLamports = BigInt(existingAcc?.lamports ?? 0)
    const deficit = rent > existingLamports ? rent - existingLamports : 0n
    const avail = getVaultAvail(cand.rentVaultPda)
    if (avail < deficit) continue
    const openIx = buildOpenPageSolanaIx({
      payer: payerB58,
      pageKind: cand.pageKind,
      poolId: cand.poolId,
      pageSeq: cand.pageSeq,
      maxPayerDeficit: 0n,
      programId,
    })
    const ixCu = computeOpenPageIxCuLimit(openIx, programId)
    if (remAccounts < 1 || remBytes < 1 || remCu < ixCu) continue
    vaultAvail.set(cand.rentVaultPda, avail - deficit)
    remAccounts -= 1
    remBytes -= 1
    remCu -= ixCu
    const list = proactiveLaneMap.get(0) ?? []
    list.push(openIx)
    proactiveLaneMap.set(0, list)
  }

  return { exactOpenPageIxs, exactLaneIds, proactiveLaneMap }
}
